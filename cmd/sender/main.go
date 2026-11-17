package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"flag"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ihmdika/multicast-file-sharing/internal/protocol"
	"github.com/ihmdika/multicast-file-sharing/internal/transport"
)

type fileInfo struct {
	name      string
	size      uint64
	sha256    [32]byte
	chunkSize uint32
	file      *os.File
}

type nackRequest struct {
	fileID       uint32
	chunkIndices []uint32
}

func main() {
	os.Exit(run())
}

func run() int {
	defaultGroup := transport.DefaultGroupIP + ":" + strconv.Itoa(transport.DefaultGroupPort)
	group := flag.String("group", defaultGroup, "Multicast group address (IP:port)")
	iface := flag.String("iface", "", "Network interface name or IP (or 'loopback')")
	chunkSize := flag.Int("c", protocol.DefaultChunkSize, "Chunk size in bytes (1 to 65475)")

	flag.Parse()

	files := flag.Args()
	if len(files) == 0 {
		fmt.Fprintf(os.Stderr, "Error: at least one regular file must be provided\n")
		flag.Usage()
		return 1
	}

	if *chunkSize <= 0 || *chunkSize > protocol.MaxChunkSize {
		fmt.Fprintf(os.Stderr, "Error: chunk size must be between 1 and %d bytes\n", protocol.MaxChunkSize)
		return 1
	}

	if len(files) > protocol.MaxFiles {
		fmt.Fprintf(os.Stderr, "Error: at most %d files are supported\n", protocol.MaxFiles)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	snapshotDir, err := os.MkdirTemp("", "mcast-sender-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating snapshot directory: %v\n", err)
		return 1
	}
	defer os.RemoveAll(snapshotDir)

	fileInfos := make([]fileInfo, 0, len(files))
	defer func() {
		for _, fi := range fileInfos {
			_ = fi.file.Close()
		}
	}()
	names := make(map[string]bool, len(files))
	for _, fpath := range files {
		if ctx.Err() != nil {
			return 0
		}
		baseName, err := protocol.CleanBasename(filepath.Base(fpath))
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: unsafe filename %q: %v\n", fpath, err)
			return 1
		}
		if names[baseName] {
			fmt.Fprintf(os.Stderr, "Error: duplicate output filename %q\n", baseName)
			return 1
		}
		names[baseName] = true

		fi, err := snapshotFile(ctx, fpath, snapshotDir)
		if ctx.Err() != nil {
			if err == nil {
				_ = fi.file.Close()
			}
			return 0
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error snapshotting %q: %v\n", fpath, err)
			return 1
		}
		fi.name = baseName
		fi.chunkSize = uint32(*chunkSize)
		fileInfos = append(fileInfos, fi)

		fmt.Printf("ORIGINAL_SHA256 %s %x\n", fi.name, fi.sha256)
		_ = os.Stdout.Sync()
	}

	var sessionID uint64
	for sessionID == 0 {
		_ = binary.Read(rand.Reader, binary.BigEndian, &sessionID)
	}

	cfg := transport.Config{
		Group:     *group,
		Interface: *iface,
	}
	snd, err := transport.NewSender(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error initializing multicast sender: %v\n", err)
		return 1
	}
	defer snd.Close()

	// Pre-marshal metadata for periodic announcements
	metadataBytesList := make([][]byte, len(fileInfos))
	for fileIdx, fi := range fileInfos {
		meta := protocol.MetadataFrame{
			SessionID: sessionID,
			FileID:    uint32(fileIdx),
			FileCount: uint32(len(fileInfos)),
			FileSize:  fi.size,
			ChunkSize: fi.chunkSize,
			SHA256:    fi.sha256,
			Name:      fi.name,
		}
		metaBytes, err := protocol.MarshalMetadata(meta)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error marshaling metadata for %s: %v\n", fi.name, err)
			return 1
		}
		metadataBytesList[fileIdx] = metaBytes
	}

	var (
		origPkts      uint64
		origBytes     uint64
		recoveryPkts  uint64
		recoveryBytes uint64
		ctrlPkts      uint64
		ctrlBytes     uint64
		nackPkts      atomic.Uint64
		nackChunks    atomic.Uint64
	)

	var startTime time.Time

	printFinalStats := func() {
		sessionElapsed := 0.0
		if !startTime.IsZero() {
			sessionElapsed = time.Since(startTime).Seconds()
		}
		var finalThroughput float64
		totalPayload := origBytes + recoveryBytes
		if sessionElapsed > 0 {
			finalThroughput = float64(totalPayload) / sessionElapsed
		}
		nPkts := nackPkts.Load()
		nChunks := nackChunks.Load()
		fmt.Printf("SENDER_STATS pass=final elapsed_s=%.3f orig_pkts=%d orig_bytes=%d recovery_pkts=%d recovery_bytes=%d ctrl_pkts=%d ctrl_bytes=%d nack_pkts=%d nack_chunks=%d throughput_bytes_per_s=%.0f scope=sender_session_total note=sender_unaware_of_receiver_completion\n",
			sessionElapsed, origPkts, origBytes, recoveryPkts, recoveryBytes, ctrlPkts, ctrlBytes, nPkts, nChunks, finalThroughput)
		_ = os.Stdout.Sync()
	}

	defer printFinalStats()
	sendControl := func(data []byte) error {
		if err := snd.Send(data); err != nil {
			return err
		}
		ctrlPkts++
		ctrlBytes += uint64(len(data))
		return nil
	}

	nackCh := make(chan nackRequest, 512)

	go func() {
		buf := make([]byte, 65536)
		for {
			n, _, err := snd.Conn().ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < protocol.NACKHeaderLen {
				continue
			}
			nack, err := protocol.UnmarshalNACK(buf[:n])
			if err != nil {
				continue
			}
			if nack.SessionID != sessionID || int(nack.FileID) >= len(fileInfos) {
				continue
			}
			nackPkts.Add(1)
			nackChunks.Add(uint64(len(nack.ChunkIndices)))
			select {
			case nackCh <- nackRequest{fileID: nack.FileID, chunkIndices: nack.ChunkIndices}:
			default:
				// Bounded queue: drop if saturated to prevent memory exhaustion
			}
		}
	}()

	fmt.Println("READY")
	_ = os.Stdout.Sync()

	const metaPacing = 5 * time.Millisecond
	const chunkPacing = 2 * time.Millisecond

	startTime = time.Now()

	for fileIdx, fi := range fileInfos {
		metaBytes := metadataBytesList[fileIdx]

		for r := 0; r < 3; r++ {
			if ctx.Err() != nil {
				return 0
			}
			if err := sendControl(metaBytes); err != nil {
				fmt.Fprintf(os.Stderr, "Error sending metadata for %s: %v\n", fi.name, err)
				return 1
			}
			time.Sleep(metaPacing)
		}

		expectedChunks := protocol.MetadataFrame{
			FileSize:  fi.size,
			ChunkSize: fi.chunkSize,
		}.ExpectedChunks()

		if expectedChunks > 0 {
			buf := make([]byte, fi.chunkSize)
			for chunkIdx := uint32(0); chunkIdx < expectedChunks; chunkIdx++ {
				if ctx.Err() != nil {
					return 0
				}
				offset := int64(chunkIdx) * int64(fi.chunkSize)
				nr, err := fi.file.ReadAt(buf, offset)
				if err != nil && err != io.EOF {
					fmt.Fprintf(os.Stderr, "Error reading chunk %d of %s: %v\n", chunkIdx, fi.name, err)
					return 1
				}
				if nr != int(min(uint64(fi.chunkSize), fi.size-uint64(offset))) {
					fmt.Fprintf(os.Stderr, "Unexpected end of snapshot for %s\n", fi.name)
					return 1
				}
				chunkPayload := buf[:nr]
				crc := crc32.ChecksumIEEE(chunkPayload)
				chunkFrame := protocol.ChunkFrame{
					Type:       protocol.TypeChunk,
					SessionID:  sessionID,
					FileID:     uint32(fileIdx),
					ChunkIndex: chunkIdx,
					ChunkCount: expectedChunks,
					PayloadLen: uint32(nr),
					CRC32:      crc,
					Payload:    chunkPayload,
				}
				chunkBytes, err := protocol.MarshalChunk(chunkFrame)
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error marshaling chunk %d of %s: %v\n", chunkIdx, fi.name, err)
					return 1
				}
				if err := snd.Send(chunkBytes); err != nil {
					fmt.Fprintf(os.Stderr, "Error sending chunk %d of %s: %v\n", chunkIdx, fi.name, err)
					return 1
				}
				origPkts++
				origBytes += uint64(nr)
				time.Sleep(chunkPacing)
			}
		}
	}

	ann := protocol.AnnounceFrame{
		SessionID: sessionID,
		FileCount: uint32(len(fileInfos)),
		Flags:     protocol.FlagInitialPassComplete,
	}
	announceBytes, err := protocol.MarshalAnnounce(ann)
	if err == nil {
		for r := 0; r < 3; r++ {
			if ctx.Err() != nil {
				return 0
			}
			if err := sendControl(announceBytes); err != nil {
				fmt.Fprintf(os.Stderr, "Error sending announcement: %v\n", err)
			}
			time.Sleep(metaPacing)
		}
	}

	if ctx.Err() != nil {
		return 0
	}
	initialElapsed := time.Since(startTime).Seconds()
	var initialThroughput float64
	if initialElapsed > 0 {
		initialThroughput = float64(origBytes) / initialElapsed
	}

	fmt.Println("COMPLETE")
	fmt.Printf("SENDER_STATS pass=initial elapsed_s=%.3f orig_pkts=%d orig_bytes=%d recovery_pkts=%d recovery_bytes=%d ctrl_pkts=%d ctrl_bytes=%d throughput_bytes_per_s=%.0f scope=sender_initial_pass note=sender_unaware_of_receiver_completion\n",
		initialElapsed, origPkts, origBytes, recoveryPkts, recoveryBytes, ctrlPkts, ctrlBytes, initialThroughput)
	_ = os.Stdout.Sync()

	ticker := time.NewTicker(300 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return 0

		case <-ticker.C:
			// Multicast announcement and metadata for late joiners and restarted receivers
			if announceBytes != nil {
				if err := sendControl(announceBytes); err != nil {
					fmt.Fprintf(os.Stderr, "Error sending announcement: %v\n", err)
				}
			}
			for _, mb := range metadataBytesList {
				if ctx.Err() != nil {
					return 0
				}
				time.Sleep(metaPacing)
				if err := sendControl(mb); err != nil {
					fmt.Fprintf(os.Stderr, "Error sending periodic metadata: %v\n", err)
				}
			}

		case req := <-nackCh:
			fi := fileInfos[req.fileID]
			expectedChunks := protocol.MetadataFrame{
				FileSize:  fi.size,
				ChunkSize: fi.chunkSize,
			}.ExpectedChunks()

			buf := make([]byte, fi.chunkSize)
			for _, chunkIdx := range req.chunkIndices {
				if ctx.Err() != nil {
					return 0
				}

				if chunkIdx >= expectedChunks {
					continue
				}
				offset := int64(chunkIdx) * int64(fi.chunkSize)
				nr, err := fi.file.ReadAt(buf, offset)
				if err != nil && err != io.EOF {
					continue
				}
				if nr <= 0 {
					continue
				}
				chunkPayload := buf[:nr]
				crc := crc32.ChecksumIEEE(chunkPayload)
				chunkFrame := protocol.ChunkFrame{
					Type:       protocol.TypeRecoveryChunk,
					SessionID:  sessionID,
					FileID:     req.fileID,
					ChunkIndex: chunkIdx,
					ChunkCount: expectedChunks,
					PayloadLen: uint32(nr),
					CRC32:      crc,
					Payload:    chunkPayload,
				}
				chunkBytes, err := protocol.MarshalChunk(chunkFrame)
				if err != nil {
					continue
				}
				if err := snd.Send(chunkBytes); err != nil {
					fmt.Fprintf(os.Stderr, "Error sending recovery chunk %d of %s: %v\n", chunkIdx, fi.name, err)
				} else {
					recoveryPkts++
					recoveryBytes += uint64(nr)
				}
				time.Sleep(chunkPacing)
			}
		}
	}
}

func snapshotFile(ctx context.Context, path, dir string) (fileInfo, error) {
	st, err := os.Stat(path)
	if err != nil {
		return fileInfo{}, err
	}
	if !st.Mode().IsRegular() {
		return fileInfo{}, fmt.Errorf("only regular files are supported")
	}
	if st.Size() > protocol.MaxFileSize {
		return fileInfo{}, fmt.Errorf("file exceeds %d bytes", protocol.MaxFileSize)
	}

	src, err := os.Open(path)
	if err != nil {
		return fileInfo{}, err
	}
	defer src.Close()
	defer context.AfterFunc(ctx, func() { _ = src.Close() })()

	snapshot, err := os.CreateTemp(dir, "file-*")
	if err != nil {
		return fileInfo{}, err
	}
	hash := sha256.New()
	size, err := io.Copy(io.MultiWriter(snapshot, hash), io.LimitReader(src, protocol.MaxFileSize+1))
	if err != nil {
		_ = snapshot.Close()
		return fileInfo{}, err
	}
	if size > protocol.MaxFileSize {
		_ = snapshot.Close()
		return fileInfo{}, fmt.Errorf("file exceeds %d bytes", protocol.MaxFileSize)
	}
	return fileInfo{file: snapshot, size: uint64(size), sha256: [sha256.Size]byte(hash.Sum(nil))}, nil
}
