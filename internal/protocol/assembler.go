package protocol

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
)

// ErrDestination indicates a file cannot be safely written to its destination.
var ErrDestination = errors.New("unusable destination")

type FileStatus int

const (
	StatusInProgress FileStatus = iota
	StatusCompleted
	StatusAlreadyCompleted
	StatusDuplicateChunk
	StatusBufferedEarly
)

type FileResult struct {
	Status            FileStatus
	FileID            uint32
	Name              string
	Size              uint64
	SHA256            [32]byte
	Path              string
	IsSessionComplete bool
}

type fileState struct {
	meta           MetadataFrame
	tempFile       *os.File
	tempPath       string
	finalPath      string
	receivedChunks map[uint32]bool
	firstMissing   uint32
	completed      bool
}

// FileAssembler manages disk-backed reconstruction of files received over multicast.
type FileAssembler struct {
	outDir          string
	activeSessionID uint64
	totalFiles      uint32
	files           map[uint32]*fileState
	earlyChunks     map[uint32][]ChunkFrame
	completedCount  int
}

func NewFileAssembler(outDir string) *FileAssembler {
	return &FileAssembler{
		outDir:      outDir,
		files:       make(map[uint32]*fileState),
		earlyChunks: make(map[uint32][]ChunkFrame),
	}
}

func (a *FileAssembler) ActiveSessionID() uint64 {
	return a.activeSessionID
}

func (a *FileAssembler) CompletedCount() int {
	return a.completedCount
}

func (a *FileAssembler) TotalFiles() uint32 {
	return a.totalFiles
}

// IsSessionComplete returns true if all announced files have been verified and published.
func (a *FileAssembler) IsSessionComplete() bool {
	return a.totalFiles > 0 && a.completedCount == int(a.totalFiles)
}

// FileName returns the base filename for a given file ID, or a fallback.
func (a *FileAssembler) FileName(fileID uint32) string {
	fs := a.files[fileID]
	if fs != nil && fs.meta.Name != "" {
		return fs.meta.Name
	}
	return fmt.Sprintf("file_%d", fileID)
}

// MissingChunks returns the next bounded batch of missing indices for the file.
func (a *FileAssembler) MissingChunks(fileID uint32) []uint32 {
	fs := a.files[fileID]
	if fs == nil || fs.completed {
		return nil
	}
	expected := fs.meta.ExpectedChunks()
	if expected == 0 {
		return nil
	}
	var missing []uint32
	for i := fs.firstMissing; i < expected && len(missing) < MaxNACKChunks; i++ {
		if !fs.receivedChunks[i] {
			missing = append(missing, i)
		}
	}
	return missing
}

// IncompleteFiles returns the file IDs of all announced files that are not yet complete.
func (a *FileAssembler) IncompleteFiles() []uint32 {
	var incomplete []uint32
	for id, fs := range a.files {
		if !fs.completed {
			incomplete = append(incomplete, id)
		}
	}
	slices.Sort(incomplete)
	return incomplete
}

func verifyFileHash(path string, expected [32]byte) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false, err
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return bytes.Equal(sum[:], expected[:]), nil
}

func (a *FileAssembler) ProcessMetadata(meta MetadataFrame) (*FileResult, error) {
	if err := meta.validateBounds(); err != nil {
		return nil, err
	}
	cleanName, err := CleanBasename(meta.Name)
	if err != nil || cleanName != meta.Name {
		return nil, fmt.Errorf("%w: %q", ErrInvalidBasename, meta.Name)
	}
	if a.activeSessionID != 0 && meta.SessionID != a.activeSessionID {
		return nil, nil
	}
	if a.totalFiles != 0 && a.totalFiles != meta.FileCount {
		return nil, fmt.Errorf("%w: inconsistent file count", ErrInvalidBounds)
	}
	fs := a.files[meta.FileID]
	if fs != nil && fs.meta != meta {
		return nil, fmt.Errorf("%w: conflicting file metadata", ErrInvalidBounds)
	}
	if fs == nil {
		finalPath := filepath.Join(a.outDir, cleanName)

		st, statErr := os.Lstat(finalPath)
		if statErr == nil && st.Mode().IsRegular() && uint64(st.Size()) == meta.FileSize {
			matched, err := verifyFileHash(finalPath, meta.SHA256)
			if err == nil && matched {
				fs = &fileState{
					meta:           meta,
					finalPath:      finalPath,
					receivedChunks: make(map[uint32]bool),
					completed:      true,
				}
				a.files[meta.FileID] = fs
				a.activeSessionID = meta.SessionID
				a.totalFiles = meta.FileCount
				a.completedCount++

				return &FileResult{
					Status:            StatusCompleted,
					FileID:            meta.FileID,
					Name:              meta.Name,
					Size:              meta.FileSize,
					SHA256:            meta.SHA256,
					Path:              finalPath,
					IsSessionComplete: a.IsSessionComplete(),
				}, nil
			}
		}

		if statErr == nil {
			return nil, fmt.Errorf("%w: %w: %s", ErrDestination, os.ErrExist, finalPath)
		}
		if !errors.Is(statErr, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %w", ErrDestination, statErr)
		}

		tmp, err := os.CreateTemp(a.outDir, ".mcast-*.part")
		if err != nil {
			return nil, fmt.Errorf("%w: create temp file: %w", ErrDestination, err)
		}
		fs = &fileState{
			meta:           meta,
			tempFile:       tmp,
			tempPath:       tmp.Name(),
			finalPath:      finalPath,
			receivedChunks: make(map[uint32]bool),
		}
		a.files[meta.FileID] = fs
		a.activeSessionID = meta.SessionID
		a.totalFiles = meta.FileCount
	}

	if fs.completed {
		return &FileResult{
			Status:            StatusAlreadyCompleted,
			FileID:            meta.FileID,
			Name:              meta.Name,
			Size:              meta.FileSize,
			SHA256:            meta.SHA256,
			Path:              fs.finalPath,
			IsSessionComplete: a.IsSessionComplete(),
		}, nil
	}

	if meta.FileSize == 0 && meta.ExpectedChunks() == 0 {
		return a.finalizeFile(fs)
	}

	if pending, ok := a.earlyChunks[meta.FileID]; ok {
		delete(a.earlyChunks, meta.FileID)
		for _, ch := range pending {
			if ch.SessionID == meta.SessionID {
				if _, err := a.applyChunk(fs, ch); err != nil {
					return nil, err
				}
			}
		}

		if len(fs.receivedChunks) == int(meta.ExpectedChunks()) {
			return a.finalizeFile(fs)
		}
	}

	return &FileResult{
		Status: StatusInProgress,
		FileID: meta.FileID,
		Name:   meta.Name,
		Size:   meta.FileSize,
	}, nil
}

func (a *FileAssembler) ProcessChunk(chunk ChunkFrame) (*FileResult, error) {
	if chunk.SessionID == 0 || chunk.FileID >= MaxFiles || (a.totalFiles != 0 && chunk.FileID >= a.totalFiles) {
		return nil, fmt.Errorf("%w: invalid chunk session or file index", ErrInvalidBounds)
	}
	if a.activeSessionID != 0 && chunk.SessionID != a.activeSessionID {
		return nil, nil
	}

	fs := a.files[chunk.FileID]
	if fs == nil {
		pending := a.earlyChunks[chunk.FileID]
		if len(pending) >= 8 || (len(pending) == 0 && len(a.earlyChunks) >= 16) {
			return nil, nil
		}
		chunk.Payload = slices.Clone(chunk.Payload)
		a.earlyChunks[chunk.FileID] = append(pending, chunk)
		return &FileResult{Status: StatusBufferedEarly, FileID: chunk.FileID}, nil
	}

	if fs.completed {
		return &FileResult{
			Status:            StatusAlreadyCompleted,
			FileID:            chunk.FileID,
			Name:              fs.meta.Name,
			Size:              fs.meta.FileSize,
			SHA256:            fs.meta.SHA256,
			Path:              fs.finalPath,
			IsSessionComplete: a.IsSessionComplete(),
		}, nil
	}

	applied, err := a.applyChunk(fs, chunk)
	if err != nil {
		return nil, err
	}
	if !applied {
		return &FileResult{Status: StatusDuplicateChunk, FileID: chunk.FileID, Name: fs.meta.Name, Size: fs.meta.FileSize}, nil
	}

	if len(fs.receivedChunks) == int(fs.meta.ExpectedChunks()) {
		return a.finalizeFile(fs)
	}

	return &FileResult{
		Status: StatusInProgress,
		FileID: chunk.FileID,
		Name:   fs.meta.Name,
		Size:   fs.meta.FileSize,
	}, nil
}

func (a *FileAssembler) applyChunk(fs *fileState, chunk ChunkFrame) (bool, error) {
	expectedChunks := fs.meta.ExpectedChunks()
	if chunk.ChunkCount != expectedChunks || chunk.ChunkIndex >= expectedChunks {
		return false, fmt.Errorf("%w: chunk index %d out of bounds (count %d)", ErrInvalidBounds, chunk.ChunkIndex, expectedChunks)
	}

	if len(chunk.Payload) != int(chunk.PayloadLen) {
		return false, fmt.Errorf("%w: chunk payload length mismatch", ErrInvalidLength)
	}
	offset := int64(chunk.ChunkIndex) * int64(fs.meta.ChunkSize)
	if offset+int64(chunk.PayloadLen) > int64(fs.meta.FileSize) {
		return false, fmt.Errorf("%w: chunk offset+len exceeds file size", ErrInvalidBounds)
	}

	if chunk.ChunkIndex < expectedChunks-1 {
		if chunk.PayloadLen != fs.meta.ChunkSize {
			return false, fmt.Errorf("%w: non-final chunk size mismatch", ErrInvalidBounds)
		}
	} else {
		if int64(chunk.PayloadLen) != int64(fs.meta.FileSize)-offset {
			return false, fmt.Errorf("%w: final chunk size mismatch", ErrInvalidBounds)
		}
	}

	if fs.receivedChunks[chunk.ChunkIndex] {
		return false, nil
	}

	if _, err := fs.tempFile.WriteAt(chunk.Payload, offset); err != nil {
		return false, fmt.Errorf("%w: write chunk failed: %w", ErrDestination, err)
	}
	fs.receivedChunks[chunk.ChunkIndex] = true
	for fs.receivedChunks[fs.firstMissing] {
		fs.firstMissing++
	}
	return true, nil
}

func (a *FileAssembler) finalizeFile(fs *fileState) (*FileResult, error) {
	if fs.meta.FileSize > 0 {
		if err := fs.tempFile.Sync(); err != nil {
			return nil, fmt.Errorf("%w: sync temp file failed: %w", ErrDestination, err)
		}
		if _, err := fs.tempFile.Seek(0, io.SeekStart); err != nil {
			return nil, fmt.Errorf("%w: seek temp file failed: %w", ErrDestination, err)
		}
		hasher := sha256.New()
		if _, err := io.Copy(hasher, fs.tempFile); err != nil {
			return nil, fmt.Errorf("%w: compute SHA-256 failed: %w", ErrDestination, err)
		}
		var computedHash [32]byte
		copy(computedHash[:], hasher.Sum(nil))
		if !bytes.Equal(computedHash[:], fs.meta.SHA256[:]) {
			clear(fs.receivedChunks)
			fs.firstMissing = 0
			return nil, fmt.Errorf("SHA-256 mismatch for %s: expected %x, got %x", fs.meta.Name, fs.meta.SHA256, computedHash)
		}
	} else {
		emptyHash := sha256.Sum256(nil)
		if !bytes.Equal(emptyHash[:], fs.meta.SHA256[:]) {
			_ = fs.tempFile.Close()
			_ = os.Remove(fs.tempPath)
			return nil, fmt.Errorf("empty file SHA-256 mismatch for %s", fs.meta.Name)
		}
	}
	if err := fs.tempFile.Close(); err != nil {
		return nil, fmt.Errorf("%w: close temp file: %w", ErrDestination, err)
	}

	if err := os.Link(fs.tempPath, fs.finalPath); err != nil {
		_ = os.Remove(fs.tempPath)
		return nil, fmt.Errorf("%w: publish %s without overwriting: %w", ErrDestination, fs.meta.Name, err)
	}
	_ = os.Remove(fs.tempPath)

	fs.completed = true
	a.completedCount++

	return &FileResult{
		Status:            StatusCompleted,
		FileID:            fs.meta.FileID,
		Name:              fs.meta.Name,
		Size:              fs.meta.FileSize,
		SHA256:            fs.meta.SHA256,
		Path:              fs.finalPath,
		IsSessionComplete: a.IsSessionComplete(),
	}, nil
}

// Cleanup removes any temporary files for incomplete transfers.
func (a *FileAssembler) Cleanup() {
	clear(a.earlyChunks)
	for _, fs := range a.files {
		if !fs.completed && fs.tempFile != nil {
			_ = fs.tempFile.Close()
			_ = os.Remove(fs.tempPath)
		}
	}
}
