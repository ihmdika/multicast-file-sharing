# Multicast File Sharing protocol

Each UDP datagram carries one frame. Multi-byte integers use big-endian order. The sender multicasts data and announcements. Receivers send missing-chunk requests by unicast to the sender's UDP source address.

## Wire format

Every frame starts with a 16-byte header. In order, it contains the two magic bytes `0x4d 0x46`, a one-byte version (`1`), a one-byte frame type, an eight-byte random nonzero session ID, and a four-byte zero-based file ID.

The table lists fields after the common header, in wire order. Sizes in parentheses are in bytes.

| Type | Frame | Fields |
| --- | --- | --- |
| 1 | File metadata | File count (4), file size (8), chunk size (4), SHA-256 digest (32), name length (2), filename bytes |
| 2 | Original chunk | Chunk index (4), chunk count (4), payload length (4), IEEE CRC32 of the payload (4), payload bytes |
| 3 | Recovery chunk | Same layout as an original chunk |
| 4 | Missing-chunk request (NACK) | Requested count (2), reserved zero (2), up to 64 chunk indices (4 each) |
| 5 | Session announcement | File count (4), flags (4). Bit 0 marks completion of the initial pass. The common header's file ID is zero. |

Chunk indices start at zero. Filenames are basenames of at most 255 bytes. A session supports up to 256 files, each up to 1 GiB and 1,048,576 chunks. The default chunk payload is 1,024 bytes.

## Recovery

The sender sends metadata before the initial file data. After that pass, it repeats the session announcement and metadata every 300 ms and paces recovery packets 2 ms apart.

A receiver accepts data from its active sender and session. Once the sender announces the end of the first pass, the receiver requests one batch at a time. It advances when the batch arrives and retries remaining chunks after 400 ms plus 5 ms per file in the session. The receiver ignores duplicate chunks and saves a file only after its SHA-256 matches the advertised digest.
