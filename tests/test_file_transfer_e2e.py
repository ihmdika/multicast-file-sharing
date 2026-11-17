#!/usr/bin/env python3
"""E2E integration tests for reliable multicast file transfer.

Compiles real sender and receiver binaries and executes full multicast distribution
of empty, text, and binary files to two concurrent receiver instances over loopback.
Verifies readiness markers, original/verified SHA-256 prints, and exact byte-for-byte
reconstruction at all receivers with bounded timeouts and robust cleanup.
"""

import hashlib
import os
import selectors
import socket
import subprocess
import sys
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


def parse_stats(line: str) -> dict[str, str]:
    """Parse key=value tokens from a statistics log line."""
    parts = line.strip().split()
    stats = {}
    for part in parts[1:]:
        if "=" in part:
            k, v = part.split("=", 1)
            stats[k] = v
    return stats


def collect_remaining_lines(proc: subprocess.Popen, timeout: float = 2.0) -> list[str]:
    deadline = time.monotonic() + timeout
    out = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(proc.stdout, selectors.EVENT_READ)
        while time.monotonic() < deadline:
            events = selector.select(max(0.05, deadline - time.monotonic()))
            if not events:
                if proc.poll() is not None:
                    break
                continue
            try:
                chunk = os.read(proc.stdout.fileno(), 4096)
                if not chunk:
                    break
                out.extend(chunk)
            except OSError:
                break
    return [l.strip() for l in out.decode("utf-8", errors="replace").splitlines() if l.strip()]


class TestFileTransferE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        current_dir = Path(__file__).resolve().parent
        cls.repo_root = current_dir.parent
        cls.build_dir = tempfile.TemporaryDirectory(prefix="mcast_file_transfer_build_")

        cls.sender_bin = os.path.join(cls.build_dir.name, "sender")
        cls.receiver_bin = os.path.join(cls.build_dir.name, "receiver")

        # Compile sender binary
        res_sender = subprocess.run(
            ["go", "build", "-o", cls.sender_bin, "./cmd/sender"],
            cwd=str(cls.repo_root),
            capture_output=True,
            text=True,
            timeout=30,
        )
        if res_sender.returncode != 0:
            raise RuntimeError(f"Failed to build sender:\n{res_sender.stderr}")

        # Compile receiver binary
        res_rcv = subprocess.run(
            ["go", "build", "-o", cls.receiver_bin, "./cmd/receiver"],
            cwd=str(cls.repo_root),
            capture_output=True,
            text=True,
            timeout=30,
        )
        if res_rcv.returncode != 0:
            raise RuntimeError(f"Failed to build receiver:\n{res_rcv.stderr}")

    @classmethod
    def tearDownClass(cls):
        cls.build_dir.cleanup()

    def setUp(self):
        self._procs = []
        self._test_dir = tempfile.TemporaryDirectory(prefix="mcast_e2e_data_")

    def tearDown(self):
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
        self._test_dir.cleanup()

    def _wait_for_ready(self, proc: subprocess.Popen, timeout: float = 5.0):
        deadline = time.monotonic() + timeout
        token = bytearray()
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ)
            while selector.select(max(0, deadline - time.monotonic())):
                byte = os.read(proc.stdout.fileno(), 1)
                if byte == b"\n":
                    if token.strip() == b"READY":
                        return
                    token.clear()
                    continue
                if not byte:
                    _, stderr = proc.communicate(timeout=1.0)
                    self.fail(f"Process exited before READY: {stderr}")
                token.extend(byte)
                if time.monotonic() >= deadline:
                    break
        self.fail(f"Process did not signal READY within {timeout}s")

    def _wait_for_line(self, proc: subprocess.Popen, target: str, timeout: float = 5.0):
        deadline = time.monotonic() + timeout
        token = bytearray()
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ)
            while time.monotonic() < deadline:
                events = selector.select(max(0.05, deadline - time.monotonic()))
                if not events:
                    if proc.poll() is not None:
                        break
                    continue
                byte = os.read(proc.stdout.fileno(), 1)
                if not byte:
                    break
                if byte == b"\n":
                    if token.strip().decode("utf-8", errors="replace") == target:
                        return
                    token.clear()
                    continue
                token.extend(byte)
        self.fail(f"Process did not signal {target} within {timeout}s")

    def _collect_until_all_complete(self, proc: subprocess.Popen, timeout: float = 10.0) -> list[str]:
        deadline = time.monotonic() + timeout
        lines = []
        cur_line = bytearray()
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ)
            while time.monotonic() < deadline:
                events = selector.select(max(0.05, deadline - time.monotonic()))
                if not events:
                    continue
                byte = os.read(proc.stdout.fileno(), 1)
                if not byte:
                    break
                if byte == b"\n":
                    line_str = cur_line.decode("utf-8", errors="replace").strip()
                    lines.append(line_str)
                    cur_line.clear()
                    if line_str == "ALL_COMPLETE":
                        return lines
                else:
                    cur_line.extend(byte)
        return lines

    def _start_transfer_process(self, binary, group, *args, env=None):
        proc = subprocess.Popen(
            [binary, "-group", group, "-iface", "loopback", *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            env=env,
        )
        self._procs.append(proc)
        self._wait_for_ready(proc)
        return proc

    @unittest.skipUnless(os.name == "posix", "requires POSIX file size limits")
    def test_receiver_exits_on_write_failure(self):
        root = Path(self._test_dir.name)
        source = root / "input.bin"
        source.write_bytes(bytes(2048))
        output_dir = root / "received"
        group = f"239.255.43.17:{find_free_port()}"
        # Limit only the receiver's files, leaving stdout/stderr pipes unrestricted.
        receiver = subprocess.Popen(
            [sys.executable, "-c",
             "import os, resource, signal, sys; "
             "signal.signal(signal.SIGXFSZ, signal.SIG_IGN); "
             "resource.setrlimit(resource.RLIMIT_FSIZE, (512, 512)); "
             "os.execv(sys.argv[1], sys.argv[1:])",
             self.receiver_bin, "-group", group, "-iface", "loopback",
             "-out", str(output_dir), "-exit-on-complete", "-timeout=1s"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0,
        )
        self._procs.append(receiver)
        self._wait_for_ready(receiver)
        self._start_transfer_process(self.sender_bin, group, "-c=512", source)
        output, error = receiver.communicate(timeout=3)
        self.assertEqual(receiver.returncode, 1, error)
        self.assertIn(b"write chunk failed", error)
        self.assertNotIn(b"ALL_COMPLETE", output)
        self.assertEqual(list(output_dir.iterdir()), [])

    def test_multifile_late_join_bounds_recovery_requests(self):
        root = Path(self._test_dir.name)
        sources = []
        for index in range(8):
            source = root / f"file{index}.bin"
            source.write_bytes(bytes([index]) * 128 * 512)
            sources.append(source)
        group = f"239.255.43.18:{find_free_port()}"
        sender = self._start_transfer_process(self.sender_bin, group, "-c=512", *sources)
        self._wait_for_line(sender, "COMPLETE", timeout=10)
        output_dir = root / "received"
        receiver = self._start_transfer_process(
            self.receiver_bin, group, "-out", output_dir, "-exit-on-complete", "-timeout=5s"
        )
        output, error = receiver.communicate(timeout=15)
        self.assertEqual(receiver.returncode, 0, error)
        stats = next(parse_stats(line) for line in output.decode().splitlines()
                     if line.startswith("RECEIVER_STATS status=complete"))
        self.assertEqual(int(stats["recovered_chunks"]), 1024)
        self.assertLessEqual(int(stats["requested_chunks"]), 1536)
        for source in sources:
            self.assertEqual((output_dir / source.name).read_bytes(), source.read_bytes())

    def test_sender_terminates_during_initial_pass(self):
        root = Path(self._test_dir.name)
        source = root / "large.bin"
        source.write_bytes(bytes(2 * 1024 * 1024))
        group = f"239.255.43.14:{find_free_port()}"
        sender = self._start_transfer_process(
            self.sender_bin, group, source, env={**os.environ, "TMPDIR": str(root)}
        )

        sender.terminate()
        output, error = sender.communicate(timeout=2)
        self.assertEqual(sender.returncode, 0, error)
        self.assertNotIn(b"COMPLETE", output)
        self.assertIn(b"SENDER_STATS pass=final", output)
        self.assertEqual(list(root.glob("mcast-sender-*")), [])

    def test_receiver_fails_promptly_on_destination_conflict(self):
        root = Path(self._test_dir.name)
        source = root / "data.txt"
        source.write_bytes(b"new data")
        destination = root / "out" / source.name
        destination.parent.mkdir()
        destination.write_bytes(b"existing data")
        group = f"239.255.43.15:{find_free_port()}"
        receiver = self._start_transfer_process(
            self.receiver_bin, group, "-out", destination.parent, "-exit-on-complete"
        )
        self._start_transfer_process(self.sender_bin, group, source)

        output, error = receiver.communicate(timeout=2)
        self.assertEqual(receiver.returncode, 1, error)
        self.assertIn(b"unusable destination", error)
        self.assertNotIn(b"ALL_COMPLETE", output)
        self.assertEqual(destination.read_bytes(), b"existing data")
        self.assertEqual(list(destination.parent.iterdir()), [destination])

    def test_late_receiver_gets_snapshot_after_source_changes(self):
        root = Path(self._test_dir.name)
        source = root / "data.bin"
        original = bytes(range(256)) * 32
        source.write_bytes(original)
        group = f"239.255.43.16:{find_free_port()}"
        sender = self._start_transfer_process(self.sender_bin, group, source)
        self._wait_for_line(sender, "COMPLETE")
        source.write_bytes(b"x" * len(original))

        out = root / "out"
        receiver = self._start_transfer_process(
            self.receiver_bin, group, "-out", out, "-exit-on-complete"
        )
        output, error = receiver.communicate(timeout=6)
        self.assertEqual(receiver.returncode, 0, error)
        self.assertIn(b"ALL_COMPLETE", output)
        self.assertIn(hashlib.sha256(original).hexdigest().encode(), output)
        self.assertEqual((out / source.name).read_bytes(), original)

    def test_sender_rejects_duplicate_output_filenames(self):
        root = Path(self._test_dir.name)
        sources = [root / "first" / "same.txt", root / "second" / "same.txt"]
        for source in sources:
            source.parent.mkdir()
            source.write_text(str(source.parent))
        result = subprocess.run([self.sender_bin, *sources], capture_output=True, timeout=3)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn(b'duplicate output filename "same.txt"', result.stderr)
        self.assertNotIn(b"READY", result.stdout)

    def test_multicast_file_transfer_two_receivers(self):
        """Verify reliable multicast distribution of empty, text, and binary files to 2 receivers."""
        port = find_free_port()
        group = f"239.255.43.10:{port}"

        src_dir = os.path.join(self._test_dir.name, "src")
        out_dir1 = os.path.join(self._test_dir.name, "rcv1")
        out_dir2 = os.path.join(self._test_dir.name, "rcv2")
        os.makedirs(src_dir, exist_ok=True)
        os.makedirs(out_dir1, exist_ok=True)
        os.makedirs(out_dir2, exist_ok=True)

        # 1. Empty file
        empty_file = os.path.join(src_dir, "empty.txt")
        with open(empty_file, "wb") as f:
            pass
        empty_hash = hashlib.sha256(b"").hexdigest()

        # 2. Text file (smaller than default chunk size 1024)
        text_file = os.path.join(src_dir, "message.txt")
        text_content = b"Reliable multicast file transfer protocol testing.\n" * 5
        with open(text_file, "wb") as f:
            f.write(text_content)
        text_hash = hashlib.sha256(text_content).hexdigest()

        # 3. Binary file (multi-chunk with arbitrary bytes, zeros, high bytes)
        bin_file = os.path.join(src_dir, "data.bin")
        # 4500 bytes with chunk size 1024 gives 5 chunks
        bin_content = bytes((i * 37) % 256 for i in range(4500))
        with open(bin_file, "wb") as f:
            f.write(bin_content)
        bin_hash = hashlib.sha256(bin_content).hexdigest()

        # Start Receiver 1
        rcv1 = subprocess.Popen(
            [self.receiver_bin, f"-group={group}", "-iface=loopback", f"-out={out_dir1}", "-exit-on-complete"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        self._procs.append(rcv1)

        # Start Receiver 2
        rcv2 = subprocess.Popen(
            [self.receiver_bin, f"-group={group}", "-iface=loopback", f"-out={out_dir2}", "-exit-on-complete"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        self._procs.append(rcv2)

        # Wait for both receivers to bind and join
        self._wait_for_ready(rcv1, timeout=5.0)
        self._wait_for_ready(rcv2, timeout=5.0)

        # Start Sender
        snd = subprocess.Popen(
            [
                self.sender_bin,
                f"-group={group}",
                "-iface=loopback",
                "-c=1024",
                empty_file,
                text_file,
                bin_file,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        self._procs.append(snd)

        # Wait for sender READY
        self._wait_for_ready(snd, timeout=5.0)

        # Collect output until ALL_COMPLETE from both receivers
        lines1 = self._collect_until_all_complete(rcv1, timeout=10.0)
        lines2 = self._collect_until_all_complete(rcv2, timeout=10.0)

        self.assertIn("ALL_COMPLETE", lines1, f"Receiver 1 output missing ALL_COMPLETE: {lines1}")
        self.assertIn("ALL_COMPLETE", lines2, f"Receiver 2 output missing ALL_COMPLETE: {lines2}")

        # Verify stdout verified SHA256 markers
        self.assertIn(f"VERIFIED_SHA256 empty.txt {empty_hash}", lines1)
        self.assertIn(f"VERIFIED_SHA256 message.txt {text_hash}", lines1)
        self.assertIn(f"VERIFIED_SHA256 data.bin {bin_hash}", lines1)

        self.assertIn(f"VERIFIED_SHA256 empty.txt {empty_hash}", lines2)
        self.assertIn(f"VERIFIED_SHA256 message.txt {text_hash}", lines2)
        self.assertIn(f"VERIFIED_SHA256 data.bin {bin_hash}", lines2)

        # Verify disk contents at Receiver 1
        rcv1_empty = os.path.join(out_dir1, "empty.txt")
        rcv1_text = os.path.join(out_dir1, "message.txt")
        rcv1_bin = os.path.join(out_dir1, "data.bin")

        self.assertTrue(os.path.exists(rcv1_empty), "Receiver 1 empty.txt missing")
        self.assertEqual(os.path.getsize(rcv1_empty), 0)
        with open(rcv1_empty, "rb") as f:
            self.assertEqual(f.read(), b"")

        self.assertTrue(os.path.exists(rcv1_text), "Receiver 1 message.txt missing")
        with open(rcv1_text, "rb") as f:
            self.assertEqual(f.read(), text_content)

        self.assertTrue(os.path.exists(rcv1_bin), "Receiver 1 data.bin missing")
        with open(rcv1_bin, "rb") as f:
            self.assertEqual(f.read(), bin_content)

        # Verify disk contents at Receiver 2
        rcv2_empty = os.path.join(out_dir2, "empty.txt")
        rcv2_text = os.path.join(out_dir2, "message.txt")
        rcv2_bin = os.path.join(out_dir2, "data.bin")

        self.assertTrue(os.path.exists(rcv2_empty), "Receiver 2 empty.txt missing")
        self.assertEqual(os.path.getsize(rcv2_empty), 0)
        with open(rcv2_empty, "rb") as f:
            self.assertEqual(f.read(), b"")

        self.assertTrue(os.path.exists(rcv2_text), "Receiver 2 message.txt missing")
        with open(rcv2_text, "rb") as f:
            self.assertEqual(f.read(), text_content)

        self.assertTrue(os.path.exists(rcv2_bin), "Receiver 2 data.bin missing")
        with open(rcv2_bin, "rb") as f:
            self.assertEqual(f.read(), bin_content)

        # Verify receiver statistics
        rcv1_stats_lines = [l for l in lines1 if l.startswith("RECEIVER_STATS")]
        rcv2_stats_lines = [l for l in lines2 if l.startswith("RECEIVER_STATS")]
        self.assertEqual(len(rcv1_stats_lines), 1, f"Expected 1 RECEIVER_STATS line, got: {rcv1_stats_lines}")
        self.assertEqual(len(rcv2_stats_lines), 1, f"Expected 1 RECEIVER_STATS line, got: {rcv2_stats_lines}")

        s1 = parse_stats(rcv1_stats_lines[0])
        s2 = parse_stats(rcv2_stats_lines[0])
        expected_bytes = len(text_content) + len(bin_content)

        for s in (s1, s2):
            self.assertEqual(s["status"], "complete")
            self.assertEqual(int(s["verified_files"]), 3)
            self.assertEqual(int(s["verified_bytes"]), expected_bytes)
            self.assertEqual(int(s["recovered_chunks"]), 0)
            self.assertEqual(int(s["dropped_chunks"]), 0)
            self.assertEqual(int(s["corrupt_chunks"]), 0)
            self.assertEqual(int(s["request_pkts"]), 0)
            self.assertEqual(int(s["requested_chunks"]), 0)
            self.assertGreater(int(s["received_pkts"]), 0)
            self.assertGreater(float(s["elapsed_s"]), 0)
            self.assertEqual(s["scope"], "receiver_local")

        # Wait for sender initial pass to announce COMPLETE
        self._wait_for_line(snd, "COMPLETE", timeout=5.0)

        # Terminate sender and verify sender initial and final statistics
        self.assertIsNone(snd.poll(), "Sender should remain running until termination")
        snd.terminate()
        try:
            snd.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            snd.kill()
        snd_lines = collect_remaining_lines(snd, timeout=2.0)
        snd_stats = [parse_stats(l) for l in snd_lines if l.startswith("SENDER_STATS")]
        self.assertEqual(len(snd_stats), 2, f"Expected 2 SENDER_STATS lines, got: {snd_stats}")

        initial_stats, final_stats = snd_stats[0], snd_stats[1]
        self.assertEqual(initial_stats["pass"], "initial")
        self.assertEqual(int(initial_stats["orig_pkts"]), 6)  # 0 empty, 1 text, 5 bin
        self.assertEqual(int(initial_stats["orig_bytes"]), expected_bytes)
        self.assertEqual(int(initial_stats["recovery_pkts"]), 0)
        self.assertEqual(int(initial_stats["recovery_bytes"]), 0)
        self.assertGreaterEqual(int(initial_stats["ctrl_pkts"]), 12)
        self.assertEqual(initial_stats["scope"], "sender_initial_pass")

        self.assertEqual(final_stats["pass"], "final")
        self.assertEqual(int(final_stats["orig_pkts"]), 6)
        self.assertEqual(int(final_stats["recovery_pkts"]), 0)
        self.assertEqual(int(final_stats["nack_pkts"]), 0)
        self.assertEqual(final_stats["scope"], "sender_session_total")



    def test_loss_recovery_with_drop_every(self):
        """Verify configured original packet loss (-drop-every) and successful recovery."""
        port = find_free_port()
        group = f"239.255.43.11:{port}"

        src_dir = os.path.join(self._test_dir.name, "loss_src")
        out_dir = os.path.join(self._test_dir.name, "loss_rcv")
        os.makedirs(src_dir, exist_ok=True)
        os.makedirs(out_dir, exist_ok=True)

        text_file = os.path.join(src_dir, "loss_msg.txt")
        text_content = b"Testing reliable loss recovery with drop-every flag.\n" * 10
        with open(text_file, "wb") as f:
            f.write(text_content)
        text_hash = hashlib.sha256(text_content).hexdigest()

        bin_file = os.path.join(src_dir, "loss_data.bin")
        # 6000 bytes with chunk size 1024 gives 6 chunks
        bin_content = bytes((i * 43) % 256 for i in range(6000))
        with open(bin_file, "wb") as f:
            f.write(bin_content)
        bin_hash = hashlib.sha256(bin_content).hexdigest()

        # Start Receiver configured to drop every 2nd original chunk
        rcv = subprocess.Popen(
            [
                self.receiver_bin,
                f"-group={group}",
                "-iface=loopback",
                f"-out={out_dir}",
                "-drop-every=2",
                "-exit-on-complete",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        self._procs.append(rcv)
        self._wait_for_ready(rcv, timeout=5.0)

        # Start Sender
        snd = subprocess.Popen(
            [
                self.sender_bin,
                f"-group={group}",
                "-iface=loopback",
                "-c=1024",
                text_file,
                bin_file,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        self._procs.append(snd)
        self._wait_for_ready(snd, timeout=5.0)

        lines = self._collect_until_all_complete(rcv, timeout=10.0)
        self.assertIn("ALL_COMPLETE", lines, f"Receiver output missing ALL_COMPLETE: {lines}")

        # Check required logs
        dropped_logs = [l for l in lines if l.startswith("DROPPED")]
        missing_logs = [l for l in lines if l.startswith("MISSING")]
        recovered_logs = [l for l in lines if l.startswith("RECOVERED")]

        self.assertTrue(len(dropped_logs) > 0, f"Expected DROPPED logs, got: {lines}")
        self.assertTrue(len(missing_logs) > 0, f"Expected MISSING logs, got: {lines}")
        self.assertTrue(len(recovered_logs) > 0, f"Expected RECOVERED logs, got: {lines}")

        # Verify hashes
        self.assertIn(f"VERIFIED_SHA256 loss_msg.txt {text_hash}", lines)
        self.assertIn(f"VERIFIED_SHA256 loss_data.bin {bin_hash}", lines)

        # Exact file comparisons
        rcv_text = os.path.join(out_dir, "loss_msg.txt")
        rcv_bin = os.path.join(out_dir, "loss_data.bin")
        with open(rcv_text, "rb") as f:
            self.assertEqual(f.read(), text_content)
        with open(rcv_bin, "rb") as f:
            self.assertEqual(f.read(), bin_content)

        # Verify receiver statistics for loss and recovery
        rcv_stats_lines = [l for l in lines if l.startswith("RECEIVER_STATS")]
        self.assertEqual(len(rcv_stats_lines), 1, f"Expected 1 RECEIVER_STATS line, got: {rcv_stats_lines}")
        s = parse_stats(rcv_stats_lines[0])
        expected_bytes = len(text_content) + len(bin_content)

        self.assertEqual(s["status"], "complete")
        self.assertEqual(int(s["verified_files"]), 2)
        self.assertEqual(int(s["verified_bytes"]), expected_bytes)
        self.assertEqual(int(s["dropped_chunks"]), len(dropped_logs))
        self.assertEqual(int(s["recovered_chunks"]), len(recovered_logs))
        self.assertEqual(int(s["dropped_chunks"]), int(s["recovered_chunks"]))
        self.assertEqual(int(s["corrupt_chunks"]), 0)
        self.assertGreaterEqual(int(s["request_pkts"]), 1)
        self.assertGreaterEqual(int(s["requested_chunks"]), len(missing_logs))
        self.assertEqual(s["scope"], "receiver_local")

        # Terminate sender and verify sender recovery counters match receiver
        self.assertIsNone(snd.poll(), "Sender should remain running until termination")
        snd.terminate()
        try:
            snd.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            snd.kill()
        snd_lines = collect_remaining_lines(snd, timeout=2.0)
        snd_stats = [parse_stats(l) for l in snd_lines if l.startswith("SENDER_STATS")]
        final_stats = [st for st in snd_stats if st.get("pass") == "final"][0]
        self.assertEqual(int(final_stats["recovery_pkts"]), int(s["recovered_chunks"]))
        self.assertGreater(int(final_stats["recovery_bytes"]), 0)
        self.assertGreaterEqual(int(final_stats["nack_pkts"]), 1)
        self.assertGreaterEqual(int(final_stats["nack_chunks"]), int(s["recovered_chunks"]))

    def test_late_join_mid_transfer(self):
        """Verify late-joining receiver mid-transfer reliably recovers missing chunks and finishes."""
        port = find_free_port()
        group = f"239.255.43.12:{port}"

        src_dir = os.path.join(self._test_dir.name, "late_src")
        out_dir1 = os.path.join(self._test_dir.name, "late_rcv1")
        out_dir2 = os.path.join(self._test_dir.name, "late_rcv2")
        os.makedirs(src_dir, exist_ok=True)
        os.makedirs(out_dir1, exist_ok=True)
        os.makedirs(out_dir2, exist_ok=True)

        bin_file = os.path.join(src_dir, "large.bin")
        chunk_count = 256
        bin_content = bytes(range(256)) * (chunk_count * 2)
        with open(bin_file, "wb") as f:
            f.write(bin_content)
        bin_hash = hashlib.sha256(bin_content).hexdigest()

        # Start Receiver 1 first
        rcv1 = subprocess.Popen(
            [self.receiver_bin, f"-group={group}", "-iface=loopback", f"-out={out_dir1}", "-exit-on-complete"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        self._procs.append(rcv1)
        self._wait_for_ready(rcv1, timeout=5.0)

        # Start Sender
        snd = subprocess.Popen(
            [self.sender_bin, f"-group={group}", "-iface=loopback", "-c=512", bin_file],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        self._procs.append(snd)
        self._wait_for_ready(snd, timeout=5.0)

        # The 2 ms original pacing leaves time to join after several batches.
        time.sleep(0.2)

        # Start Receiver 2 mid-transfer (late joiner)
        rcv2 = subprocess.Popen(
            [self.receiver_bin, f"-group={group}", "-iface=loopback", f"-out={out_dir2}", "-exit-on-complete"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        self._procs.append(rcv2)
        self._wait_for_ready(rcv2, timeout=5.0)

        lines1 = self._collect_until_all_complete(rcv1, timeout=10.0)
        lines2 = self._collect_until_all_complete(rcv2, timeout=10.0)

        self.assertIn("ALL_COMPLETE", lines1, f"Receiver 1 output missing ALL_COMPLETE: {lines1}")
        self.assertIn("ALL_COMPLETE", lines2, f"Receiver 2 output missing ALL_COMPLETE: {lines2}")

        # Late joiner should report JOIN, MISSING, and RECOVERED
        self.assertTrue(any(l.startswith("JOIN") for l in lines2), f"Missing JOIN log in rcv2: {lines2}")
        missing_count = sum(line.startswith("MISSING") for line in lines2)
        self.assertGreater(missing_count, 64)
        self.assertLessEqual(missing_count, chunk_count * 2)
        self.assertTrue(any(l.startswith("RECOVERED") for l in lines2), f"Missing RECOVERED log in rcv2: {lines2}")

        # Exact file comparisons
        rcv1_bin = os.path.join(out_dir1, "large.bin")
        rcv2_bin = os.path.join(out_dir2, "large.bin")
        with open(rcv1_bin, "rb") as f:
            self.assertEqual(f.read(), bin_content)
        with open(rcv2_bin, "rb") as f:
            self.assertEqual(f.read(), bin_content)

        self.assertIsNone(snd.poll(), "Sender should remain running until termination")

    def test_receiver_failure_and_restart(self):
        """Verify terminating one receiver allows peer to finish and restarted receiver to recover."""
        port = find_free_port()
        group = f"239.255.43.13:{port}"

        src_dir = os.path.join(self._test_dir.name, "fail_src")
        out_dir1 = os.path.join(self._test_dir.name, "fail_rcv1")
        out_dir2 = os.path.join(self._test_dir.name, "fail_rcv2")
        os.makedirs(src_dir, exist_ok=True)
        os.makedirs(out_dir1, exist_ok=True)
        os.makedirs(out_dir2, exist_ok=True)

        text_file = os.path.join(src_dir, "status.txt")
        text_content = b"Receiver failure resilience test string.\n" * 20
        with open(text_file, "wb") as f:
            f.write(text_content)

        bin_file = os.path.join(src_dir, "payload.bin")
        bin_content = bytes((i * 19) % 256 for i in range(8000))
        with open(bin_file, "wb") as f:
            f.write(bin_content)

        # Start Receiver 1 (will be killed mid-transfer)
        rcv1 = subprocess.Popen(
            [self.receiver_bin, f"-group={group}", "-iface=loopback", f"-out={out_dir1}", "-exit-on-complete"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        self._procs.append(rcv1)

        # Start Receiver 2 (peer receiver)
        rcv2 = subprocess.Popen(
            [self.receiver_bin, f"-group={group}", "-iface=loopback", f"-out={out_dir2}", "-exit-on-complete"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        self._procs.append(rcv2)

        self._wait_for_ready(rcv1, timeout=5.0)
        self._wait_for_ready(rcv2, timeout=5.0)

        # Start Sender
        snd = subprocess.Popen(
            [self.sender_bin, f"-group={group}", "-iface=loopback", "-c=512", text_file, bin_file],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        self._procs.append(snd)
        self._wait_for_ready(snd, timeout=5.0)

        # Kill Receiver 1 mid-transfer with SIGTERM
        time.sleep(0.02)
        rcv1.terminate()
        try:
            rcv1.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            rcv1.kill()
        rcv1_lines = collect_remaining_lines(rcv1, timeout=1.0)
        rcv1_term_stats = [parse_stats(l) for l in rcv1_lines if l.startswith("RECEIVER_STATS")]
        if rcv1_term_stats:
            self.assertEqual(rcv1_term_stats[0]["status"], "terminated")
            self.assertEqual(rcv1_term_stats[0]["scope"], "receiver_local")

        # Peer receiver 2 must successfully complete despite receiver 1 failure
        lines2 = self._collect_until_all_complete(rcv2, timeout=10.0)
        self.assertIn("ALL_COMPLETE", lines2, f"Peer receiver 2 failed to complete: {lines2}")

        # Peer receiver 2 has exact files
        with open(os.path.join(out_dir2, "status.txt"), "rb") as f:
            self.assertEqual(f.read(), text_content)
        with open(os.path.join(out_dir2, "payload.bin"), "rb") as f:
            self.assertEqual(f.read(), bin_content)

        # Sender must still be alive
        self.assertIsNone(snd.poll(), "Sender died after receiver 1 termination")

        # Now restart Receiver 1 in the SAME output directory
        rcv1_restart = subprocess.Popen(
            [self.receiver_bin, f"-group={group}", "-iface=loopback", f"-out={out_dir1}", "-exit-on-complete"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        self._procs.append(rcv1_restart)
        self._wait_for_ready(rcv1_restart, timeout=5.0)

        # Restarted receiver 1 must complete all files
        lines1_restart = self._collect_until_all_complete(rcv1_restart, timeout=10.0)
        self.assertIn("ALL_COMPLETE", lines1_restart, f"Restarted receiver failed to complete: {lines1_restart}")

        # Check restarted receiver statistics (recovers chunks missed during downtime)
        restart_stats_lines = [l for l in lines1_restart if l.startswith("RECEIVER_STATS")]
        self.assertEqual(len(restart_stats_lines), 1, f"Expected 1 RECEIVER_STATS line on restart: {restart_stats_lines}")
        sr = parse_stats(restart_stats_lines[0])
        self.assertEqual(sr["status"], "complete")
        self.assertEqual(int(sr["verified_files"]), 2)
        self.assertEqual(int(sr["verified_bytes"]), len(text_content) + len(bin_content))
        self.assertGreater(int(sr["recovered_chunks"]), 0)  # Successfully recovered chunks missed while offline
        self.assertGreaterEqual(int(sr["request_pkts"]), 1)

        # Now test matching-file reuse on disk: start a receiver on out_dir2 which already has verified files
        rcv2_reuse = subprocess.Popen(
            [self.receiver_bin, f"-group={group}", "-iface=loopback", f"-out={out_dir2}", "-exit-on-complete"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        self._procs.append(rcv2_reuse)
        self._wait_for_ready(rcv2_reuse, timeout=5.0)
        lines2_reuse = self._collect_until_all_complete(rcv2_reuse, timeout=10.0)
        self.assertIn("ALL_COMPLETE", lines2_reuse, f"Reused receiver failed to complete: {lines2_reuse}")
        reuse_stats_lines = [l for l in lines2_reuse if l.startswith("RECEIVER_STATS")]
        self.assertEqual(len(reuse_stats_lines), 1, f"Expected 1 RECEIVER_STATS line on reuse: {reuse_stats_lines}")
        sr2 = parse_stats(reuse_stats_lines[0])
        self.assertEqual(sr2["status"], "complete")
        self.assertEqual(int(sr2["verified_files"]), 2)
        self.assertEqual(int(sr2["verified_bytes"]), len(text_content) + len(bin_content))
        self.assertEqual(int(sr2["recovered_chunks"]), 0)  # Zero chunks downloaded; reused existing verified files
        self.assertEqual(int(sr2["request_pkts"]), 0)
        self.assertEqual(int(sr2["requested_chunks"]), 0)

        # Verify files on disk at restarted receiver
        with open(os.path.join(out_dir1, "status.txt"), "rb") as f:
            self.assertEqual(f.read(), text_content)
        with open(os.path.join(out_dir1, "payload.bin"), "rb") as f:
            self.assertEqual(f.read(), bin_content)

        # Sender still active
        self.assertIsNone(snd.poll(), "Sender should remain active")

if __name__ == "__main__":
    unittest.main()
