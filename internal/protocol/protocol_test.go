package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"testing"
)

func TestMetadataMarshalUnmarshal(t *testing.T) {
	dummySHA := sha256.Sum256([]byte("hello world"))
	orig := MetadataFrame{
		SessionID: 0x1122334455667788,
		FileID:    1,
		FileCount: 3,
		FileSize:  11,
		ChunkSize: 1024,
		SHA256:    dummySHA,
		Name:      "test.txt",
	}

	data, err := MarshalMetadata(orig)
	if err != nil {
		t.Fatalf("MarshalMetadata failed: %v", err)
	}

	hdr, err := ParseHeader(data)
	if err != nil {
		t.Fatalf("ParseHeader failed: %v", err)
	}
	if hdr.Type != TypeMetadata || hdr.SessionID != orig.SessionID || hdr.FileID != orig.FileID {
		t.Fatalf("Header mismatch: %+v", hdr)
	}

	decoded, err := UnmarshalMetadata(data)
	if err != nil {
		t.Fatalf("UnmarshalMetadata failed: %v", err)
	}
	if decoded.SessionID != orig.SessionID || decoded.FileID != orig.FileID || decoded.Name != orig.Name ||
		decoded.FileCount != orig.FileCount || decoded.FileSize != orig.FileSize || decoded.ChunkSize != orig.ChunkSize ||
		decoded.SHA256 != orig.SHA256 {
		t.Fatalf("Decoded mismatch: got %+v, want %+v", decoded, orig)
	}
	if decoded.ExpectedChunks() != 1 {
		t.Fatalf("ExpectedChunks got %d, want 1", decoded.ExpectedChunks())
	}
}

func TestEmptyFileMetadata(t *testing.T) {
	emptySHA := sha256.Sum256(nil)
	meta := MetadataFrame{
		SessionID: 12345,
		FileID:    0,
		FileCount: 1,
		FileSize:  0,
		ChunkSize: 1024,
		SHA256:    emptySHA,
		Name:      "empty.dat",
	}
	if meta.ExpectedChunks() != 0 {
		t.Fatalf("expected 0 chunks for empty file, got %d", meta.ExpectedChunks())
	}
	data, err := MarshalMetadata(meta)
	if err != nil {
		t.Fatalf("marshal empty meta failed: %v", err)
	}
	decoded, err := UnmarshalMetadata(data)
	if err != nil {
		t.Fatalf("unmarshal empty meta failed: %v", err)
	}
	if decoded.FileSize != 0 || decoded.ExpectedChunks() != 0 {
		t.Fatalf("decoded empty meta mismatch: %+v", decoded)
	}
}

func TestChunkMarshalUnmarshal(t *testing.T) {
	payload := []byte("chunk-payload-data-1234567890")
	crc := crc32.ChecksumIEEE(payload)
	chunk := ChunkFrame{
		SessionID:  0x9988776655443322,
		FileID:     2,
		ChunkIndex: 0,
		ChunkCount: 5,
		PayloadLen: uint32(len(payload)),
		CRC32:      crc,
		Payload:    payload,
	}

	data, err := MarshalChunk(chunk)
	if err != nil {
		t.Fatalf("MarshalChunk failed: %v", err)
	}

	hdr, err := ParseHeader(data)
	if err != nil {
		t.Fatalf("ParseHeader failed: %v", err)
	}
	if hdr.Type != TypeChunk || hdr.SessionID != chunk.SessionID || hdr.FileID != chunk.FileID {
		t.Fatalf("Header mismatch: %+v", hdr)
	}

	decoded, err := UnmarshalChunk(data)
	if err != nil {
		t.Fatalf("UnmarshalChunk failed: %v", err)
	}
	if decoded.SessionID != chunk.SessionID || decoded.FileID != chunk.FileID ||
		decoded.ChunkIndex != chunk.ChunkIndex || decoded.ChunkCount != chunk.ChunkCount ||
		decoded.CRC32 != chunk.CRC32 || !bytes.Equal(decoded.Payload, chunk.Payload) {
		t.Fatalf("Decoded chunk mismatch: got %+v, want %+v", decoded, chunk)
	}
}

func TestChunkCRCCorruption(t *testing.T) {
	payload := []byte("valid payload")
	crc := crc32.ChecksumIEEE(payload)
	chunk := ChunkFrame{
		SessionID:  1,
		FileID:     1,
		ChunkIndex: 0,
		ChunkCount: 1,
		PayloadLen: uint32(len(payload)),
		CRC32:      crc,
		Payload:    payload,
	}
	data, err := MarshalChunk(chunk)
	if err != nil {
		t.Fatalf("MarshalChunk failed: %v", err)
	}

	// Corrupt payload byte
	data[len(data)-1] ^= 0xFF

	_, err = UnmarshalChunk(data)
	if err == nil {
		t.Fatal("expected CRC error on corrupted chunk, got nil")
	}
}

func TestUnsafeBasename(t *testing.T) {
	unsafeNames := []string{
		"../secret.txt",
		"/etc/passwd",
		"sub/folder/file.txt",
		"something\x00evil",
		"",
		".",
		"..",
	}
	for _, name := range unsafeNames {
		clean, err := CleanBasename(name)
		if err == nil && clean == name {
			t.Errorf("CleanBasename accepted unsafe name %q", name)
		}
	}
}

func TestFrameValidationBounds(t *testing.T) {
	// Truncated header
	if _, err := ParseHeader([]byte{Magic0}); err == nil {
		t.Fatal("expected error on truncated header")
	}

	// Bad magic
	badMagic := make([]byte, CommonHeaderLen)
	badMagic[0] = 'X'
	if _, err := ParseHeader(badMagic); err == nil {
		t.Fatal("expected error on bad magic")
	}

	// Invalid chunk count (0)
	c := ChunkFrame{
		SessionID:  1,
		FileID:     1,
		ChunkIndex: 0,
		ChunkCount: 0,
	}
	if _, err := MarshalChunk(c); err == nil {
		t.Fatal("expected error on chunk count 0")
	}

	// ChunkIndex >= ChunkCount
	c = ChunkFrame{
		SessionID:  1,
		FileID:     1,
		ChunkIndex: 5,
		ChunkCount: 5,
		Payload:    []byte("abc"),
	}
	if _, err := MarshalChunk(c); err == nil {
		t.Fatal("expected error on ChunkIndex >= ChunkCount")
	}
}

func TestMetadataRejectsOutOfBoundsFields(t *testing.T) {
	frame, err := MarshalMetadata(MetadataFrame{SessionID: 1, FileCount: 1, ChunkSize: 1024, Name: "test"})
	if err != nil {
		t.Fatal(err)
	}
	invalidID := bytes.Clone(frame)
	binary.BigEndian.PutUint32(invalidID[12:16], 1)
	invalidSize := bytes.Clone(frame)
	binary.BigEndian.PutUint64(invalidSize[20:28], MaxFileSize+1)
	for _, invalid := range [][]byte{invalidID, invalidSize} {
		if _, err := UnmarshalMetadata(invalid); !errors.Is(err, ErrInvalidBounds) {
			t.Fatalf("got %v, want ErrInvalidBounds", err)
		}
	}
}
func TestRecoveryChunkMarshalUnmarshal(t *testing.T) {
	payload := []byte("recovery-payload-bytes")
	crc := crc32.ChecksumIEEE(payload)
	chunk := ChunkFrame{
		Type:       TypeRecoveryChunk,
		SessionID:  0x1234567890abcdef,
		FileID:     3,
		ChunkIndex: 7,
		ChunkCount: 10,
		PayloadLen: uint32(len(payload)),
		CRC32:      crc,
		Payload:    payload,
	}

	data, err := MarshalChunk(chunk)
	if err != nil {
		t.Fatalf("MarshalChunk for recovery chunk failed: %v", err)
	}

	hdr, err := ParseHeader(data)
	if err != nil {
		t.Fatalf("ParseHeader failed: %v", err)
	}
	if hdr.Type != TypeRecoveryChunk {
		t.Fatalf("Expected header type %d, got %d", TypeRecoveryChunk, hdr.Type)
	}

	decoded, err := UnmarshalChunk(data)
	if err != nil {
		t.Fatalf("UnmarshalChunk for recovery chunk failed: %v", err)
	}
	if decoded.Type != TypeRecoveryChunk || decoded.SessionID != chunk.SessionID ||
		decoded.FileID != chunk.FileID || decoded.ChunkIndex != chunk.ChunkIndex ||
		decoded.ChunkCount != chunk.ChunkCount || !bytes.Equal(decoded.Payload, chunk.Payload) {
		t.Fatalf("Decoded recovery chunk mismatch: got %+v, want %+v", decoded, chunk)
	}
}

func TestNACKMarshalUnmarshal(t *testing.T) {
	nack := NACKFrame{
		SessionID:    0xdeadbeefcafebabe,
		FileID:       5,
		ChunkIndices: []uint32{0, 2, 4, 6, 8, 10},
	}

	data, err := MarshalNACK(nack)
	if err != nil {
		t.Fatalf("MarshalNACK failed: %v", err)
	}

	hdr, err := ParseHeader(data)
	if err != nil {
		t.Fatalf("ParseHeader failed: %v", err)
	}
	if hdr.Type != TypeNACK || hdr.SessionID != nack.SessionID || hdr.FileID != nack.FileID {
		t.Fatalf("Header mismatch: %+v", hdr)
	}

	decoded, err := UnmarshalNACK(data)
	if err != nil {
		t.Fatalf("UnmarshalNACK failed: %v", err)
	}
	if decoded.SessionID != nack.SessionID || decoded.FileID != nack.FileID || len(decoded.ChunkIndices) != len(nack.ChunkIndices) {
		t.Fatalf("Decoded NACK mismatch: got %+v, want %+v", decoded, nack)
	}
	for i, idx := range nack.ChunkIndices {
		if decoded.ChunkIndices[i] != idx {
			t.Fatalf("Chunk index %d mismatch: got %d, want %d", i, decoded.ChunkIndices[i], idx)
		}
	}

	// Test bounds: 0 indices rejected
	if _, err := MarshalNACK(NACKFrame{SessionID: 1, FileID: 0, ChunkIndices: nil}); err == nil {
		t.Fatal("expected error on empty NACK indices")
	}

	// Test bounds: > MaxNACKChunks rejected
	tooMany := make([]uint32, MaxNACKChunks+1)
	if _, err := MarshalNACK(NACKFrame{SessionID: 1, FileID: 0, ChunkIndices: tooMany}); err == nil {
		t.Fatal("expected error on > MaxNACKChunks")
	}
}

func TestAnnounceMarshalUnmarshal(t *testing.T) {
	ann := AnnounceFrame{
		SessionID: 0x9999888877776666,
		FileCount: 4,
		Flags:     FlagInitialPassComplete,
	}

	data, err := MarshalAnnounce(ann)
	if err != nil {
		t.Fatalf("MarshalAnnounce failed: %v", err)
	}

	hdr, err := ParseHeader(data)
	if err != nil {
		t.Fatalf("ParseHeader failed: %v", err)
	}
	if hdr.Type != TypeAnnounce || hdr.SessionID != ann.SessionID {
		t.Fatalf("Header mismatch: %+v", hdr)
	}

	decoded, err := UnmarshalAnnounce(data)
	if err != nil {
		t.Fatalf("UnmarshalAnnounce failed: %v", err)
	}
	if decoded.SessionID != ann.SessionID || decoded.FileCount != ann.FileCount || decoded.Flags != ann.Flags {
		t.Fatalf("Decoded announce mismatch: got %+v, want %+v", decoded, ann)
	}
	if !decoded.InitialPassComplete() {
		t.Fatal("expected InitialPassComplete to be true")
	}
}
