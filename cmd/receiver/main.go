package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/ihmdika/multicast-file-sharing/internal/protocol"
	"github.com/ihmdika/multicast-file-sharing/internal/transport"
)

func main() {
	os.Exit(run())
}

func run() int {
	defaultGroup := transport.DefaultGroupIP + ":" + strconv.Itoa(transport.DefaultGroupPort)
	group := flag.String("group", defaultGroup, "Multicast group address (IP:port)")
	iface := flag.String("iface", "", "Network interface name or IP (or 'loopback')")
	outDir := flag.String("out", ".", "Output directory for received files")
	exitOnComplete := flag.Bool("exit-on-complete", false, "Exit cleanly once all session files are verified")
	timeout := flag.Duration("timeout", 0, "Idle receive timeout (e.g. 5s; 0 disables timeout)")
	dropEvery := flag.Int("drop-every", 0, "Test-only: drop every Nth original chunk (0 disables)")

	flag.Parse()

	cleanOutDir := filepath.Clean(*outDir)
	if err := os.MkdirAll(cleanOutDir, 0755); err != nil {
		fmt.Fprintf(os.Stderr, "Error creating output directory %q: %v\n", cleanOutDir, err)
		return 1
	}

	st, err := os.Stat(cleanOutDir)
	if err != nil || !st.IsDir() {
		fmt.Fprintf(os.Stderr, "Error: %q is not a directory\n", cleanOutDir)
		return 1
	}

	cfg := transport.Config{
		Group:     *group,
		Interface: *iface,
	}
	rcv, err := transport.NewReceiver(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error initializing multicast receiver: %v\n", err)
		return 1
	}
	defer rcv.Close()

	assembler := protocol.NewFileAssembler(cleanOutDir)
	defer assembler.Cleanup()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	defer context.AfterFunc(ctx, func() { _ = rcv.Close() })()

	var (
		startTime       time.Time
		receivedPkts    uint64
		receivedBytes   uint64
		verifiedFiles   uint32
		verifiedBytes   uint64
		recoveredChunks uint64
		droppedChunks   uint64
		corruptChunks   uint64
		requestPkts     uint64
		requestedChunks uint64
		statsPrinted    bool
	)

	printStats := func(status string) {
		elapsed := 0.0
		if !startTime.IsZero() {
			elapsed = time.Since(startTime).Seconds()
		}
		var throughputBytesPerSecond float64
		if elapsed > 0 {
			throughputBytesPerSecond = float64(verifiedBytes) / elapsed
		}
		fmt.Printf("RECEIVER_STATS status=%s elapsed_s=%.3f received_pkts=%d received_bytes=%d verified_files=%d verified_bytes=%d recovered_chunks=%d dropped_chunks=%d corrupt_chunks=%d request_pkts=%d requested_chunks=%d throughput_bytes_per_s=%.0f scope=receiver_local\n",
			status, elapsed, receivedPkts, receivedBytes, verifiedFiles, verifiedBytes, recoveredChunks, droppedChunks, corruptChunks, requestPkts, requestedChunks, throughputBytesPerSecond)
		_ = os.Stdout.Sync()
	}

	defer func() {
		if !statsPrinted {
			printStats("terminated")
			statsPrinted = true
		}
	}()

	fmt.Println("READY")
	_ = os.Stdout.Sync()

	buf := make([]byte, 65536)

	var senderAddr *net.UDPAddr
	var initialPassDone bool
	var originalChunkCount int
	type requestWindow struct {
		fileID  uint32
		through uint32
		retryAt time.Time
	}
	var window *requestWindow
	var nextRecoveryCheck time.Time
	lastActivity := time.Now()

	for {
		// Read next datagram with short timeout so we can periodically evaluate recovery & timeouts
		n, fromAddr, err := rcv.ReceiveWithTimeout(buf, 25*time.Millisecond)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				if !statsPrinted {
					printStats("terminated")
					statsPrinted = true
				}
				return 0
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
				goto checkRecovery
			}
			fmt.Fprintf(os.Stderr, "Receiver error: %v\n", err)
			return 1
		}

		receivedPkts++
		receivedBytes += uint64(n)
		if startTime.IsZero() {
			startTime = time.Now()
		}

		if n < protocol.CommonHeaderLen {
			corruptChunks++
			goto checkRecovery
		}

		{
			hdr, err := protocol.ParseHeader(buf[:n])
			if err != nil {
				corruptChunks++
				goto checkRecovery
			}

			if senderAddr == nil && hdr.Type != protocol.TypeMetadata {
				goto checkRecovery
			}
			if senderAddr != nil && (fromAddr == nil || fromAddr.AddrPort() != senderAddr.AddrPort() ||
				hdr.SessionID != assembler.ActiveSessionID()) {
				goto checkRecovery
			}

			switch hdr.Type {
			case protocol.TypeAnnounce:
				ann, err := protocol.UnmarshalAnnounce(buf[:n])
				if err != nil {
					corruptChunks++
					goto checkRecovery
				}
				if ann.FileCount == assembler.TotalFiles() {
					lastActivity = time.Now()
					if ann.InitialPassComplete() {
						initialPassDone = true
					}
				}

			case protocol.TypeMetadata:
				meta, err := protocol.UnmarshalMetadata(buf[:n])
				if err != nil {
					corruptChunks++
					goto checkRecovery
				}
				res, err := assembler.ProcessMetadata(meta)
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error processing metadata for %s: %v\n", meta.Name, err)
					if errors.Is(err, protocol.ErrDestination) {
						return 1
					}
					goto checkRecovery
				}
				lastActivity = time.Now()
				if senderAddr == nil {
					senderAddr = fromAddr
					fmt.Printf("JOIN session %016x at %s\n", meta.SessionID, lastActivity.Format(time.RFC3339Nano))
				}
				if res != nil && res.Status == protocol.StatusCompleted {
					verifiedFiles++
					verifiedBytes += res.Size
					fmt.Printf("VERIFIED_SHA256 %s %x\n", res.Name, res.SHA256)
					fmt.Printf("COMPLETE %s\n", res.Name)
					_ = os.Stdout.Sync()
					if res.IsSessionComplete {
						printStats("complete")
						statsPrinted = true
						fmt.Println("ALL_COMPLETE")
						_ = os.Stdout.Sync()
						if *exitOnComplete {
							return 0
						}
					}
				}

			case protocol.TypeChunk, protocol.TypeRecoveryChunk:
				chunk, err := protocol.UnmarshalChunk(buf[:n])
				if err != nil {
					corruptChunks++
					goto checkRecovery
				}

				lastActivity = time.Now()
				if chunk.Type == protocol.TypeChunk {
					originalChunkCount++
					if *dropEvery > 0 && (originalChunkCount%*dropEvery == 0) {
						droppedChunks++
						fileName := assembler.FileName(chunk.FileID)
						fmt.Printf("DROPPED file %s chunk %d\n", fileName, chunk.ChunkIndex)
						_ = os.Stdout.Sync()
						goto checkRecovery
					}
				}

				res, err := assembler.ProcessChunk(chunk)
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error processing chunk %d for file %d: %v\n", chunk.ChunkIndex, chunk.FileID, err)
					if errors.Is(err, protocol.ErrDestination) {
						return 1
					}
					goto checkRecovery
				}
				if res != nil {
					if chunk.Type == protocol.TypeRecoveryChunk && (res.Status == protocol.StatusInProgress || res.Status == protocol.StatusCompleted) {
						recoveredChunks++
						fmt.Printf("RECOVERED file %s chunk %d\n", res.Name, chunk.ChunkIndex)
						_ = os.Stdout.Sync()
					}
					if res.Status == protocol.StatusCompleted {
						verifiedFiles++
						verifiedBytes += res.Size
						fmt.Printf("VERIFIED_SHA256 %s %x\n", res.Name, res.SHA256)
						fmt.Printf("COMPLETE %s\n", res.Name)
						_ = os.Stdout.Sync()
						if res.IsSessionComplete {
							printStats("complete")
							statsPrinted = true
							fmt.Println("ALL_COMPLETE")
							_ = os.Stdout.Sync()
							if *exitOnComplete {
								return 0
							}
						}
					}
				}
			}
		}

	checkRecovery:
		now := time.Now()
		if *timeout > 0 && now.Sub(lastActivity) > *timeout {
			if assembler.IsSessionComplete() {
				if !statsPrinted {
					printStats("complete")
					statsPrinted = true
				}
				return 0
			}
			if !statsPrinted {
				printStats("terminated")
				statsPrinted = true
			}
			fmt.Fprintf(os.Stderr, "Receiver idle timeout after %v (%d/%d files)\n", *timeout, assembler.CompletedCount(), assembler.TotalFiles())
			return 2
		}
		if senderAddr == nil || !initialPassDone || assembler.IsSessionComplete() || now.Before(nextRecoveryCheck) {
			continue
		}
		nextRecoveryCheck = now.Add(25 * time.Millisecond)
		// Keep one batch outstanding across the session, including retries.
		if window != nil {
			missing := assembler.MissingChunks(window.fileID)
			if len(missing) == 0 || missing[0] > window.through {
				window = nil
			} else if now.Before(window.retryAt) {
				continue
			}
		}
		for _, fileID := range assembler.IncompleteFiles() {
			if window != nil && fileID != window.fileID {
				continue
			}
			missing := assembler.MissingChunks(fileID)
			if len(missing) == 0 {
				continue
			}
			if window != nil {
				for len(missing) > 0 && missing[len(missing)-1] > window.through {
					missing = missing[:len(missing)-1]
				}
			}
			data, err := protocol.MarshalNACK(protocol.NACKFrame{
				SessionID: assembler.ActiveSessionID(), FileID: fileID, ChunkIndices: missing,
			})
			if err == nil {
				err = rcv.SendTo(data, senderAddr)
			}
			// Allow time for a full paced metadata round as well as the reply.
			retryDelay := 400*time.Millisecond + time.Duration(assembler.TotalFiles())*5*time.Millisecond
			window = &requestWindow{fileID: fileID, through: missing[len(missing)-1], retryAt: now.Add(retryDelay)}
			if err != nil {
				fmt.Fprintf(os.Stderr, "Request missing chunks for file %d: %v\n", fileID, err)
				break
			}
			requestPkts++
			requestedChunks += uint64(len(missing))
			for _, idx := range missing {
				fmt.Printf("MISSING file %s chunk %d\n", assembler.FileName(fileID), idx)
			}
			break
		}
	}
}
