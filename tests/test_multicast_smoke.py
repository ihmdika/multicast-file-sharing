#!/usr/bin/env python3
"""Process-level E2E smoke tests for Go UDP multicast transport.

Builds and drives the minimal Go transport probe, verifying single-datagram
delivery and multiple local listeners seeing the same multicast datagram
over local loopback with actual subprocess timeouts and process cleanup.
"""

import os
import selectors
import socket
import subprocess
import tempfile
import time
import unittest
import uuid
from pathlib import Path


def find_free_port() -> int:
    """Find an available UDP port on localhost."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestMulticastSmoke(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Locate git repo root
        current_dir = Path(__file__).resolve().parent
        cls.repo_root = current_dir.parent
        build_dir = tempfile.TemporaryDirectory(prefix="mcast_smoke_test_")
        cls.addClassCleanup(build_dir.cleanup)
        cls.probe_bin = os.path.join(build_dir.name, "mcastprobe")

        # Build Go probe binary with timeout
        cmd = ["go", "build", "-o", cls.probe_bin, "./internal/transport/probe"]
        res = subprocess.run(cmd, cwd=str(cls.repo_root), capture_output=True, text=True, timeout=30)
        if res.returncode != 0:
            raise RuntimeError(f"go build failed ({res.returncode}):\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}")

        if not os.path.exists(cls.probe_bin):
            raise FileNotFoundError(f"Compiled probe binary not found at {cls.probe_bin}")

    def setUp(self):
        self._procs = []

    def tearDown(self):
        # Ensure all spawned subprocesses are terminated and cleaned up
        for proc in self._procs:
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=1.0)
                except Exception:
                    try:
                        proc.kill()
                        proc.wait(timeout=1.0)
                    except Exception:
                        pass
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

    def _wait_for_ready(self, proc: subprocess.Popen, timeout: float = 5.0):
        deadline = time.monotonic() + timeout
        token = bytearray()
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ)
            while selector.select(max(0, deadline - time.monotonic())):
                byte = os.read(proc.stdout.fileno(), 1)
                if byte == b"\n":
                    self.assertEqual(token, b"READY")
                    return
                if not byte:
                    _, stderr = proc.communicate(timeout=1.0)
                    self.fail(f"Receiver exited before READY: {stderr}")
                token.extend(byte)
                if time.monotonic() >= deadline:
                    break
        self.fail(f"Receiver did not signal READY within {timeout}s")

    def test_single_sender_single_receiver(self):
        """Verify datagram transfer between 1 sender and 1 receiver process."""
        port = find_free_port()
        group = f"239.255.42.1:{port}"
        test_msg = f"smoke-single-{uuid.uuid4()}"

        # Start receiver process
        rcv_proc = subprocess.Popen(
            [self.probe_bin, "-mode=recv", f"-group={group}", "-iface=loopback", "-timeout=5s"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self._procs.append(rcv_proc)

        # Wait for receiver to bind and join group
        self._wait_for_ready(rcv_proc, timeout=5.0)

        # Start sender process
        send_res = subprocess.run(
            [self.probe_bin, "-mode=send", f"-group={group}", "-iface=loopback", f"-msg={test_msg}"],
            capture_output=True,
            text=True,
            timeout=5.0,
        )
        self.assertEqual(send_res.returncode, 0, f"Sender failed: {send_res.stderr}")
        self.assertIn(f"SENT:{test_msg}", send_res.stdout)

        # Wait for receiver to finish
        rcv_stdout, rcv_stderr = rcv_proc.communicate(timeout=5.0)
        self.assertEqual(rcv_proc.returncode, 0, f"Receiver failed with code {rcv_proc.returncode}: {rcv_stderr}")
        self.assertIn(f"RECEIVED:{test_msg}", rcv_stdout)

    def test_multiple_local_listeners_see_same_datagram(self):
        """Verify multiple local receiver processes each receive the same multicast datagram."""
        port = find_free_port()
        group = f"239.255.42.2:{port}"
        test_msg = f"smoke-multicast-fanout-{uuid.uuid4()}"

        # Spawn receiver 1
        rcv1 = subprocess.Popen(
            [self.probe_bin, "-mode=recv", f"-group={group}", "-iface=loopback", "-timeout=5s"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self._procs.append(rcv1)

        # Spawn receiver 2
        rcv2 = subprocess.Popen(
            [self.probe_bin, "-mode=recv", f"-group={group}", "-iface=loopback", "-timeout=5s"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self._procs.append(rcv2)

        # Ensure both receivers are ready
        self._wait_for_ready(rcv1, timeout=5.0)
        self._wait_for_ready(rcv2, timeout=5.0)

        # Send multicast datagram
        send_res = subprocess.run(
            [self.probe_bin, "-mode=send", f"-group={group}", "-iface=loopback", f"-msg={test_msg}"],
            capture_output=True,
            text=True,
            timeout=5.0,
        )
        self.assertEqual(send_res.returncode, 0, f"Sender failed: {send_res.stderr}")

        # Both receivers must receive the exact datagram
        out1, err1 = rcv1.communicate(timeout=5.0)
        out2, err2 = rcv2.communicate(timeout=5.0)

        self.assertEqual(rcv1.returncode, 0, f"Receiver 1 failed: {err1}")
        self.assertEqual(rcv2.returncode, 0, f"Receiver 2 failed: {err2}")

        self.assertIn(f"RECEIVED:{test_msg}", out1)
        self.assertIn(f"RECEIVED:{test_msg}", out2)

    def test_receiver_idle_timeout(self):
        """Verify receiver times out cleanly when no multicast traffic is present."""
        port = find_free_port()
        group = f"239.255.42.3:{port}"

        rcv = subprocess.Popen(
            [self.probe_bin, "-mode=recv", f"-group={group}", "-iface=loopback", "-timeout=1s"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self._procs.append(rcv)

        self._wait_for_ready(rcv, timeout=5.0)

        # Expect exit with error code 2 due to read timeout
        stdout, stderr = rcv.communicate(timeout=4.0)
        self.assertEqual(rcv.returncode, 2, f"Expected timeout exit code 2, got {rcv.returncode}\nStderr: {stderr}")
        self.assertIn("probe recv error", stderr)


if __name__ == "__main__":
    unittest.main()
