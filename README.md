# Multicast File Sharing

One sender distributes files to multiple receivers over IPv4 UDP multicast. Receivers recover missing chunks over unicast NACK requests and verify each file's SHA-256 digest before publishing it.

Requires Go 1.27.1 or newer. The receiver's output filesystem must support hard links.

## Build

```sh
go build -o bin/sender ./cmd/sender
go build -o bin/receiver ./cmd/receiver
```

## Quick start

Start two receivers in separate terminals using fresh output directories:

```sh
./bin/receiver -iface loopback -out /tmp/mcast-a -exit-on-complete
./bin/receiver -iface loopback -out /tmp/mcast-b -exit-on-complete
```

When both receivers print `READY`, run the sender in a third terminal:

```sh
echo "Hello multicast" > /tmp/sample.txt
dd if=/dev/urandom of=/tmp/sample.bin bs=1024 count=4096
./bin/sender -iface loopback /tmp/sample.txt /tmp/sample.bin
```

The sender prints `ORIGINAL_SHA256` for each file. Each receiver prints `VERIFIED_SHA256` with the matching hash, then `ALL_COMPLETE` once every file verifies. The sender stays up to serve recovery requests until you stop it with Ctrl+C. It stages a temporary copy of each input file on disk, and input files need distinct basenames.

Both commands default to `239.0.0.1:5000`; pass `-group IP:port` on every process to change it. Across a LAN, replace `loopback` with the local interface name or IPv4 address on each machine, and allow multicast UDP to the group port plus unicast UDP back to the sender's source port.

## Recovery scenarios

- Late join: start a second receiver after the sender prints `READY` while the first pass is running. It recovers missed chunks and verifies matching hashes.
- Packet loss: pass `-drop-every 20` to a receiver to skip every twentieth original chunk, then check `dropped_chunks` and `recovered_chunks` in its completion statistics.
- Receiver restart: stop one receiver mid-transfer and restart it with the same output directory while the sender is still running. It requests missing chunks and reuses files that already verify on disk.

## Statistics

`SENDER_STATS` reports original, recovery, and control traffic after the first pass and at shutdown. `RECEIVER_STATS` reports received traffic, verified files and bytes, and dropped, corrupt, and recovered chunks. Receiver throughput counts verified bytes per second, including files reused from disk.

## Project layout

- `cmd/sender/`, `cmd/receiver/`: CLI entrypoints for the multicast sender and receiver.
- `internal/transport/`: IPv4 UDP multicast socket setup, interface resolution, and test probe.
- `internal/protocol/`: binary wire framing, checksums, and streaming file reassembly.
- `tests/`: process-level Python smoke and end-to-end tests.

## Protocol

See [PROTOCOL.md](PROTOCOL.md) for the wire format and recovery rules.

## Tests

```sh
go test -race ./...
python3 -m unittest discover -s tests -v
```
