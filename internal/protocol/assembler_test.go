package protocol

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"hash/crc32"
	"os"
	"path/filepath"
	"testing"
)

func TestAssemblerOutOfOrderAndDuplicates(t *testing.T) {
	outDir, err := os.MkdirTemp("", "mcast_assembler_test_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(outDir)

	assembler := NewFileAssembler(outDir)
	defer assembler.Cleanup()

	// 4 chunks of data, total 400 bytes, chunk size 100
	fullData := make([]byte, 400)
	for i := range fullData {
		fullData[i] = byte(i % 251)
	}
	expectedHash := sha256.Sum256(fullData)

	sessionID := uint64(0xABCD1234)
	fileID := uint32(0)

	meta := MetadataFrame{
		SessionID: sessionID,
		FileID:    fileID,
		FileCount: 1,
		FileSize:  uint64(len(fullData)),
		ChunkSize: 100,
		SHA256:    expectedHash,
		Name:      "reorder.bin",
	}

	res, err := assembler.ProcessMetadata(meta)
	if err != nil {
		t.Fatalf("ProcessMetadata failed: %v", err)
	}
	if res.Status != StatusInProgress {
		t.Fatalf("expected StatusInProgress, got %v", res.Status)
	}

	chunks := make([]ChunkFrame, 4)
	for i := 0; i < 4; i++ {
		payload := fullData[i*100 : (i+1)*100]
		chunks[i] = ChunkFrame{
			SessionID:  sessionID,
			FileID:     fileID,
			ChunkIndex: uint32(i),
			ChunkCount: 4,
			PayloadLen: 100,
			CRC32:      crc32.ChecksumIEEE(payload),
			Payload:    payload,
		}
	}

	// Feed chunks out of order with duplicates: [2, 0, 2 (dup mid-flight), 3, 1 (completes), 0 (dup after complete)]
	feedOrder := []int{2, 0, 2, 3, 1, 0}
	var completedSeen bool
	var dupAfterCompleteSeen bool

	for _, idx := range feedOrder {
		r, err := assembler.ProcessChunk(chunks[idx])
		if err != nil {
			t.Fatalf("ProcessChunk(%d) failed: %v", idx, err)
		}
		if r != nil {
			if r.Status == StatusCompleted {
				completedSeen = true
			} else if r.Status == StatusAlreadyCompleted {
				dupAfterCompleteSeen = true
			}
		}
	}

	if !completedSeen {
		t.Fatalf("expected file to complete during feed")
	}
	if !dupAfterCompleteSeen {
		t.Fatalf("expected duplicate chunk after completion to yield StatusAlreadyCompleted")
	}
	if !assembler.IsSessionComplete() {
		t.Fatalf("expected session to be complete")
	}

	publishedPath := filepath.Join(outDir, "reorder.bin")
	diskData, err := os.ReadFile(publishedPath)
	if err != nil {
		t.Fatalf("failed to read published file: %v", err)
	}
	if !bytes.Equal(diskData, fullData) {
		t.Fatalf("published data does not match original data")
	}
}

func TestAssemblerEarlyChunksBeforeMetadata(t *testing.T) {
	outDir, err := os.MkdirTemp("", "mcast_assembler_early_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(outDir)

	assembler := NewFileAssembler(outDir)
	defer assembler.Cleanup()

	fullData := []byte("early chunk data testing")
	expectedHash := sha256.Sum256(fullData)

	sessionID := uint64(999)
	fileID := uint32(0)

	chunk := ChunkFrame{
		SessionID:  sessionID,
		FileID:     fileID,
		ChunkIndex: 0,
		ChunkCount: 1,
		PayloadLen: uint32(len(fullData)),
		CRC32:      crc32.ChecksumIEEE(fullData),
		Payload:    bytes.Clone(fullData),
	}

	// Deliver chunk BEFORE metadata
	resChunk, err := assembler.ProcessChunk(chunk)
	if err != nil {
		t.Fatalf("ProcessChunk failed: %v", err)
	}
	if resChunk.Status != StatusBufferedEarly {
		t.Fatalf("expected StatusBufferedEarly, got %v", resChunk.Status)
	}

	clear(chunk.Payload) // Reuse of the network receive buffer must not change retained bytes.

	// Now deliver metadata
	meta := MetadataFrame{
		SessionID: sessionID,
		FileID:    fileID,
		FileCount: 1,
		FileSize:  uint64(len(fullData)),
		ChunkSize: 1024,
		SHA256:    expectedHash,
		Name:      "early.txt",
	}

	resMeta, err := assembler.ProcessMetadata(meta)
	if err != nil {
		t.Fatalf("ProcessMetadata failed: %v", err)
	}
	if resMeta.Status != StatusCompleted {
		t.Fatalf("expected StatusCompleted upon metadata processing early chunk, got %v", resMeta.Status)
	}

	diskData, err := os.ReadFile(filepath.Join(outDir, "early.txt"))
	if err != nil {
		t.Fatalf("failed to read published file: %v", err)
	}
	if !bytes.Equal(diskData, fullData) {
		t.Fatalf("content mismatch")
	}
}

func TestAssemblerEmptyFile(t *testing.T) {
	outDir, err := os.MkdirTemp("", "mcast_assembler_empty_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(outDir)

	assembler := NewFileAssembler(outDir)
	defer assembler.Cleanup()

	emptyHash := sha256.Sum256(nil)
	meta := MetadataFrame{
		SessionID: 100,
		FileID:    0,
		FileCount: 1,
		FileSize:  0,
		ChunkSize: 1024,
		SHA256:    emptyHash,
		Name:      "empty.dat",
	}

	res, err := assembler.ProcessMetadata(meta)
	if err != nil {
		t.Fatalf("ProcessMetadata empty failed: %v", err)
	}
	if res.Status != StatusCompleted {
		t.Fatalf("expected StatusCompleted, got %v", res.Status)
	}

	diskData, err := os.ReadFile(filepath.Join(outDir, "empty.dat"))
	if err != nil {
		t.Fatalf("read empty file failed: %v", err)
	}
	if len(diskData) != 0 {
		t.Fatalf("expected empty file on disk, got %d bytes", len(diskData))
	}
}

func TestAssemblerNoClobber(t *testing.T) {
	outDir, err := os.MkdirTemp("", "mcast_assembler_noclobber_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(outDir)

	// Simulate a destination appearing after metadata is accepted.
	destFile := filepath.Join(outDir, "protect.txt")
	originalSecret := []byte("do-not-overwrite-me")

	assembler := NewFileAssembler(outDir)
	defer assembler.Cleanup()

	newData := []byte("attacker-content")
	newHash := sha256.Sum256(newData)
	sessionID := uint64(555)
	fileID := uint32(0)

	meta := MetadataFrame{
		SessionID: sessionID,
		FileID:    fileID,
		FileCount: 1,
		FileSize:  uint64(len(newData)),
		ChunkSize: 1024,
		SHA256:    newHash,
		Name:      "protect.txt",
	}

	if _, err := assembler.ProcessMetadata(meta); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(destFile, originalSecret, 0644); err != nil {
		t.Fatalf("failed to pre-create dest file: %v", err)
	}
	chunk := ChunkFrame{
		SessionID:  sessionID,
		FileID:     fileID,
		ChunkIndex: 0,
		ChunkCount: 1,
		PayloadLen: uint32(len(newData)),
		CRC32:      crc32.ChecksumIEEE(newData),
		Payload:    newData,
	}
	result, err := assembler.ProcessChunk(chunk)
	if !errors.Is(err, ErrDestination) || !errors.Is(err, os.ErrExist) || result != nil || assembler.IsSessionComplete() {
		t.Fatalf("destination conflict should fail without completing: %v, %v", result, err)
	}

	// Existing file must NOT be clobbered
	contentAfter, err := os.ReadFile(destFile)
	if err != nil {
		t.Fatalf("failed to read dest file: %v", err)
	}
	if !bytes.Equal(contentAfter, originalSecret) {
		t.Fatalf("file was clobbered! got %q, want %q", contentAfter, originalSecret)
	}
}
func TestAssemblerIdenticalFileOnRestart(t *testing.T) {
	outDir, err := os.MkdirTemp("", "mcast_assembler_restart_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(outDir)

	data := []byte("already-completed-file-content")
	h := sha256.Sum256(data)
	filePath := filepath.Join(outDir, "finished.txt")
	if err := os.WriteFile(filePath, data, 0644); err != nil {
		t.Fatalf("write file: %v", err)
	}

	assembler := NewFileAssembler(outDir)
	defer assembler.Cleanup()

	meta := MetadataFrame{
		SessionID: 0x1234,
		FileID:    0,
		FileCount: 1,
		FileSize:  uint64(len(data)),
		ChunkSize: 1024,
		SHA256:    h,
		Name:      "finished.txt",
	}

	res, err := assembler.ProcessMetadata(meta)
	if err != nil {
		t.Fatalf("ProcessMetadata failed: %v", err)
	}
	if res.Status != StatusCompleted {
		t.Fatalf("expected StatusCompleted for identical existing file, got %v", res.Status)
	}
	if !assembler.IsSessionComplete() {
		t.Fatalf("expected session to be complete")
	}

	// Repeated metadata should return StatusAlreadyCompleted
	res2, err := assembler.ProcessMetadata(meta)
	if err != nil {
		t.Fatalf("ProcessMetadata 2 failed: %v", err)
	}
	if res2.Status != StatusAlreadyCompleted {
		t.Fatalf("expected StatusAlreadyCompleted, got %v", res2.Status)
	}
}

func TestAssemblerMissingChunks(t *testing.T) {
	outDir, err := os.MkdirTemp("", "mcast_assembler_missing_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(outDir)

	assembler := NewFileAssembler(outDir)
	defer assembler.Cleanup()

	fullData := make([]byte, 500)
	h := sha256.Sum256(fullData)
	sessionID := uint64(777)
	fileID := uint32(0)

	meta := MetadataFrame{
		SessionID: sessionID,
		FileID:    fileID,
		FileCount: 1,
		FileSize:  500,
		ChunkSize: 100, // 5 chunks: 0, 1, 2, 3, 4
		SHA256:    h,
		Name:      "test_missing.bin",
	}

	_, err = assembler.ProcessMetadata(meta)
	if err != nil {
		t.Fatalf("ProcessMetadata failed: %v", err)
	}

	// Before receiving any chunks, all 5 chunks are missing
	missing := assembler.MissingChunks(fileID)
	if len(missing) != 5 {
		t.Fatalf("expected 5 missing chunks, got %v", missing)
	}

	// Send chunk 0 and chunk 3
	for _, idx := range []uint32{0, 3} {
		payload := fullData[idx*100 : (idx+1)*100]
		chunk := ChunkFrame{
			SessionID:  sessionID,
			FileID:     fileID,
			ChunkIndex: idx,
			ChunkCount: 5,
			PayloadLen: 100,
			CRC32:      crc32.ChecksumIEEE(payload),
			Payload:    payload,
		}
		_, err := assembler.ProcessChunk(chunk)
		if err != nil {
			t.Fatalf("ProcessChunk %d failed: %v", idx, err)
		}
	}

	// Missing chunks should now be [1, 2, 4]
	missing = assembler.MissingChunks(fileID)
	expectedMissing := []uint32{1, 2, 4}
	if len(missing) != len(expectedMissing) {
		t.Fatalf("expected missing %v, got %v", expectedMissing, missing)
	}
	for i, v := range expectedMissing {
		if missing[i] != v {
			t.Fatalf("at index %d, expected missing %d, got %d", i, v, missing[i])
		}
	}
}

func TestAssemblerFilesystemErrorsAreFatal(t *testing.T) {
	for _, operation := range []string{"write", "sync"} {
		t.Run(operation, func(t *testing.T) {
			assembler := NewFileAssembler(t.TempDir())
			defer assembler.Cleanup()
			payload := []byte("test")
			meta := MetadataFrame{
				SessionID: 1, FileID: 0, FileCount: 1, FileSize: 4,
				ChunkSize: 4, SHA256: sha256.Sum256(payload), Name: "test.bin",
			}
			if _, err := assembler.ProcessMetadata(meta); err != nil {
				t.Fatal(err)
			}
			chunk := ChunkFrame{SessionID: 1, FileID: 0, ChunkCount: 1, PayloadLen: 4, Payload: payload}
			fs := assembler.files[0]
			if operation == "sync" {
				if _, err := assembler.applyChunk(fs, chunk); err != nil {
					t.Fatal(err)
				}
			}
			if err := fs.tempFile.Close(); err != nil {
				t.Fatal(err)
			}
			var err error
			if operation == "write" {
				_, err = assembler.ProcessChunk(chunk)
			} else {
				_, err = assembler.finalizeFile(fs)
			}
			if !errors.Is(err, ErrDestination) || !errors.Is(err, os.ErrClosed) {
				t.Fatalf("expected fatal destination error retaining cause, got %v", err)
			}
			if assembler.IsSessionComplete() {
				t.Fatal("failed file must not be marked complete")
			}
			if _, err := os.Stat(fs.finalPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("failed file must not be published: %v", err)
			}
		})
	}
}
