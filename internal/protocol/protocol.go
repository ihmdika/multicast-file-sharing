package protocol

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"path/filepath"
	"strings"
)

const (
	Magic0   byte = 'M'
	Magic1   byte = 'F'
	Version1 byte = 1

	TypeMetadata      byte = 1
	TypeChunk         byte = 2
	TypeRecoveryChunk byte = 3
	TypeNACK          byte = 4
	TypeAnnounce      byte = 5

	CommonHeaderLen   = 16                      // Magic(2) + Version(1) + Type(1) + SessionID(8) + FileID(4)
	MetadataHeaderLen = 16 + 4 + 8 + 4 + 32 + 2 // 66 bytes: Common + FileCount(4) + FileSize(8) + ChunkSize(4) + SHA256(32) + NameLen(2)
	ChunkHeaderLen    = 16 + 4 + 4 + 4 + 4      // 32 bytes: Common + ChunkIndex(4) + ChunkCount(4) + PayloadLen(4) + CRC32(4)
	NACKHeaderLen     = 16 + 2 + 2              // 20 bytes: Common + ChunkCount(2) + Reserved(2)
	AnnounceHeaderLen = 16 + 4 + 4              // 24 bytes: Common + FileCount(4) + Flags(4)

	MaxFiles         = 256
	MaxFileSize      = 1 << 30
	MaxChunks        = 1 << 20
	MaxFilenameLen   = 255
	DefaultChunkSize = 1024
	MaxChunkSize     = 65475 // 65507 max UDP payload - ChunkHeaderLen(32)
	MaxNACKChunks    = 64

	FlagInitialPassComplete uint32 = 1 << 0
)

var (
	ErrTooShort        = errors.New("frame too short")
	ErrInvalidMagic    = errors.New("invalid protocol magic")
	ErrInvalidVersion  = errors.New("unsupported protocol version")
	ErrInvalidType     = errors.New("unknown frame type")
	ErrInvalidLength   = errors.New("invalid frame length")
	ErrInvalidBasename = errors.New("invalid or unsafe filename")
	ErrCRCMismatch     = errors.New("chunk CRC32 mismatch")
	ErrInvalidBounds   = errors.New("field bounds violation")
)

type Header struct {
	Magic     [2]byte
	Version   uint8
	Type      uint8
	SessionID uint64
	FileID    uint32
}

type MetadataFrame struct {
	SessionID uint64
	FileID    uint32
	FileCount uint32
	FileSize  uint64
	ChunkSize uint32
	SHA256    [32]byte
	Name      string
}

func (m MetadataFrame) ExpectedChunks() uint32 {
	if m.FileSize == 0 {
		return 0
	}
	return uint32((m.FileSize + uint64(m.ChunkSize) - 1) / uint64(m.ChunkSize))
}

// ChunkFrame represents a single chunk payload (original or recovery).
type ChunkFrame struct {
	Type       byte
	SessionID  uint64
	FileID     uint32
	ChunkIndex uint32
	ChunkCount uint32
	PayloadLen uint32
	CRC32      uint32
	Payload    []byte
}

// NACKFrame requests retransmission of missing chunks for a specific file.
type NACKFrame struct {
	SessionID    uint64
	FileID       uint32
	ChunkIndices []uint32
}

// AnnounceFrame communicates session-level state such as initial-pass completion.
type AnnounceFrame struct {
	SessionID uint64
	FileCount uint32
	Flags     uint32
}

func (a AnnounceFrame) InitialPassComplete() bool {
	return (a.Flags & FlagInitialPassComplete) != 0
}

// CleanBasename sanitizes and validates that name is a pure, safe base filename
// that cannot escape directory boundaries.
func CleanBasename(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("%w: empty filename", ErrInvalidBasename)
	}
	base := filepath.Base(filepath.Clean(raw))
	if base == "." || base == "/" || base == "\\" || base == ".." || base == "" {
		return "", fmt.Errorf("%w: invalid basename %q", ErrInvalidBasename, raw)
	}
	if strings.ContainsAny(base, "/\\\x00") {
		return "", fmt.Errorf("%w: illegal characters in %q", ErrInvalidBasename, base)
	}
	if len(base) > MaxFilenameLen {
		return "", fmt.Errorf("%w: filename length %d exceeds max %d", ErrInvalidBasename, len(base), MaxFilenameLen)
	}
	return base, nil
}

func MarshalMetadata(m MetadataFrame) ([]byte, error) {
	cleanName, err := CleanBasename(m.Name)
	if err != nil {
		return nil, err
	}
	if err := m.validateBounds(); err != nil {
		return nil, err
	}
	nameBytes := []byte(cleanName)
	buf := make([]byte, MetadataHeaderLen+len(nameBytes))
	buf[0] = Magic0
	buf[1] = Magic1
	buf[2] = Version1
	buf[3] = TypeMetadata
	binary.BigEndian.PutUint64(buf[4:12], m.SessionID)
	binary.BigEndian.PutUint32(buf[12:16], m.FileID)
	binary.BigEndian.PutUint32(buf[16:20], m.FileCount)
	binary.BigEndian.PutUint64(buf[20:28], m.FileSize)
	binary.BigEndian.PutUint32(buf[28:32], m.ChunkSize)
	copy(buf[32:64], m.SHA256[:])
	binary.BigEndian.PutUint16(buf[64:66], uint16(len(nameBytes)))
	copy(buf[66:], nameBytes)
	return buf, nil
}

// UnmarshalMetadata decodes a MetadataFrame from wire format, checking all bounds.
func UnmarshalMetadata(data []byte) (MetadataFrame, error) {
	if len(data) < MetadataHeaderLen {
		return MetadataFrame{}, ErrTooShort
	}
	if data[0] != Magic0 || data[1] != Magic1 {
		return MetadataFrame{}, ErrInvalidMagic
	}
	if data[2] != Version1 {
		return MetadataFrame{}, ErrInvalidVersion
	}
	if data[3] != TypeMetadata {
		return MetadataFrame{}, ErrInvalidType
	}
	sessionID := binary.BigEndian.Uint64(data[4:12])
	fileID := binary.BigEndian.Uint32(data[12:16])
	fileCount := binary.BigEndian.Uint32(data[16:20])
	fileSize := binary.BigEndian.Uint64(data[20:28])
	chunkSize := binary.BigEndian.Uint32(data[28:32])
	var sha [32]byte
	copy(sha[:], data[32:64])
	nameLen := binary.BigEndian.Uint16(data[64:66])

	if nameLen == 0 || int(nameLen) > MaxFilenameLen {
		return MetadataFrame{}, fmt.Errorf("%w: invalid name length %d", ErrInvalidBounds, nameLen)
	}
	if len(data) != MetadataHeaderLen+int(nameLen) {
		return MetadataFrame{}, fmt.Errorf("%w: frame size %d != expected %d", ErrInvalidLength, len(data), MetadataHeaderLen+int(nameLen))
	}
	rawName := string(data[MetadataHeaderLen:])
	cleanName, err := CleanBasename(rawName)
	if err != nil || cleanName != rawName {
		return MetadataFrame{}, fmt.Errorf("%w: name %q", ErrInvalidBasename, rawName)
	}

	meta := MetadataFrame{
		SessionID: sessionID,
		FileID:    fileID,
		FileCount: fileCount,
		FileSize:  fileSize,
		ChunkSize: chunkSize,
		SHA256:    sha,
		Name:      cleanName,
	}
	return meta, meta.validateBounds()
}

func (m MetadataFrame) validateBounds() error {
	if m.SessionID == 0 || m.FileCount > MaxFiles || m.FileID >= m.FileCount {
		return fmt.Errorf("%w: invalid session or file index/count", ErrInvalidBounds)
	}
	if m.ChunkSize == 0 || m.ChunkSize > MaxChunkSize {
		return fmt.Errorf("%w: invalid chunk size %d", ErrInvalidBounds, m.ChunkSize)
	}
	if m.FileSize > MaxFileSize || m.ExpectedChunks() > MaxChunks {
		return fmt.Errorf("%w: file exceeds %d bytes or %d chunks", ErrInvalidBounds, MaxFileSize, MaxChunks)
	}
	return nil
}

func MarshalChunk(c ChunkFrame) ([]byte, error) {
	if c.ChunkCount == 0 {
		return nil, fmt.Errorf("%w: chunk count must be > 0", ErrInvalidBounds)
	}
	if c.ChunkIndex >= c.ChunkCount {
		return nil, fmt.Errorf("%w: chunk index %d >= count %d", ErrInvalidBounds, c.ChunkIndex, c.ChunkCount)
	}
	if len(c.Payload) > MaxChunkSize {
		return nil, fmt.Errorf("%w: payload length %d exceeds max %d", ErrInvalidBounds, len(c.Payload), MaxChunkSize)
	}
	frameType := c.Type
	if frameType == 0 {
		frameType = TypeChunk
	}
	if frameType != TypeChunk && frameType != TypeRecoveryChunk {
		return nil, fmt.Errorf("%w: invalid chunk frame type %d", ErrInvalidType, frameType)
	}
	buf := make([]byte, ChunkHeaderLen+len(c.Payload))
	buf[0] = Magic0
	buf[1] = Magic1
	buf[2] = Version1
	buf[3] = frameType
	binary.BigEndian.PutUint64(buf[4:12], c.SessionID)
	binary.BigEndian.PutUint32(buf[12:16], c.FileID)
	binary.BigEndian.PutUint32(buf[16:20], c.ChunkIndex)
	binary.BigEndian.PutUint32(buf[20:24], c.ChunkCount)
	binary.BigEndian.PutUint32(buf[24:28], uint32(len(c.Payload)))
	binary.BigEndian.PutUint32(buf[28:32], c.CRC32)
	copy(buf[32:], c.Payload)
	return buf, nil
}

// UnmarshalChunk decodes a ChunkFrame from wire format, checking bounds and CRC.
// It accepts both TypeChunk and TypeRecoveryChunk.
func UnmarshalChunk(data []byte) (ChunkFrame, error) {
	if len(data) < ChunkHeaderLen {
		return ChunkFrame{}, ErrTooShort
	}
	if data[0] != Magic0 || data[1] != Magic1 {
		return ChunkFrame{}, ErrInvalidMagic
	}
	if data[2] != Version1 {
		return ChunkFrame{}, ErrInvalidVersion
	}
	frameType := data[3]
	if frameType != TypeChunk && frameType != TypeRecoveryChunk {
		return ChunkFrame{}, ErrInvalidType
	}
	sessionID := binary.BigEndian.Uint64(data[4:12])
	fileID := binary.BigEndian.Uint32(data[12:16])
	chunkIndex := binary.BigEndian.Uint32(data[16:20])
	chunkCount := binary.BigEndian.Uint32(data[20:24])
	payloadLen := binary.BigEndian.Uint32(data[24:28])
	crc := binary.BigEndian.Uint32(data[28:32])

	if chunkCount == 0 {
		return ChunkFrame{}, fmt.Errorf("%w: chunk count must be > 0", ErrInvalidBounds)
	}
	if chunkIndex >= chunkCount {
		return ChunkFrame{}, fmt.Errorf("%w: chunk index %d >= count %d", ErrInvalidBounds, chunkIndex, chunkCount)
	}
	if payloadLen > MaxChunkSize {
		return ChunkFrame{}, fmt.Errorf("%w: payload length %d exceeds max %d", ErrInvalidBounds, payloadLen, MaxChunkSize)
	}
	if len(data) != ChunkHeaderLen+int(payloadLen) {
		return ChunkFrame{}, fmt.Errorf("%w: frame size %d != expected %d", ErrInvalidLength, len(data), ChunkHeaderLen+int(payloadLen))
	}
	payload := data[ChunkHeaderLen:]
	computedCRC := crc32.ChecksumIEEE(payload)
	if computedCRC != crc {
		return ChunkFrame{}, fmt.Errorf("%w: expected %08x, got %08x", ErrCRCMismatch, crc, computedCRC)
	}

	return ChunkFrame{
		Type:       frameType,
		SessionID:  sessionID,
		FileID:     fileID,
		ChunkIndex: chunkIndex,
		ChunkCount: chunkCount,
		PayloadLen: payloadLen,
		CRC32:      crc,
		Payload:    payload,
	}, nil
}

func MarshalNACK(n NACKFrame) ([]byte, error) {
	if n.SessionID == 0 {
		return nil, fmt.Errorf("%w: invalid session ID", ErrInvalidBounds)
	}
	if len(n.ChunkIndices) == 0 || len(n.ChunkIndices) > MaxNACKChunks {
		return nil, fmt.Errorf("%w: invalid NACK chunk count %d", ErrInvalidBounds, len(n.ChunkIndices))
	}
	buf := make([]byte, NACKHeaderLen+4*len(n.ChunkIndices))
	buf[0] = Magic0
	buf[1] = Magic1
	buf[2] = Version1
	buf[3] = TypeNACK
	binary.BigEndian.PutUint64(buf[4:12], n.SessionID)
	binary.BigEndian.PutUint32(buf[12:16], n.FileID)
	binary.BigEndian.PutUint16(buf[16:18], uint16(len(n.ChunkIndices)))
	binary.BigEndian.PutUint16(buf[18:20], 0) // reserved
	for i, idx := range n.ChunkIndices {
		binary.BigEndian.PutUint32(buf[20+i*4:24+i*4], idx)
	}
	return buf, nil
}

func UnmarshalNACK(data []byte) (NACKFrame, error) {
	if len(data) < NACKHeaderLen {
		return NACKFrame{}, ErrTooShort
	}
	if data[0] != Magic0 || data[1] != Magic1 {
		return NACKFrame{}, ErrInvalidMagic
	}
	if data[2] != Version1 {
		return NACKFrame{}, ErrInvalidVersion
	}
	if data[3] != TypeNACK {
		return NACKFrame{}, ErrInvalidType
	}
	sessionID := binary.BigEndian.Uint64(data[4:12])
	fileID := binary.BigEndian.Uint32(data[12:16])
	count := binary.BigEndian.Uint16(data[16:18])
	if count == 0 || int(count) > MaxNACKChunks {
		return NACKFrame{}, fmt.Errorf("%w: invalid NACK chunk count %d", ErrInvalidBounds, count)
	}
	expectedLen := NACKHeaderLen + 4*int(count)
	if len(data) != expectedLen {
		return NACKFrame{}, fmt.Errorf("%w: frame size %d != expected %d", ErrInvalidLength, len(data), expectedLen)
	}
	indices := make([]uint32, count)
	for i := 0; i < int(count); i++ {
		indices[i] = binary.BigEndian.Uint32(data[20+i*4 : 24+i*4])
	}
	return NACKFrame{
		SessionID:    sessionID,
		FileID:       fileID,
		ChunkIndices: indices,
	}, nil
}

func MarshalAnnounce(a AnnounceFrame) ([]byte, error) {
	if a.SessionID == 0 {
		return nil, fmt.Errorf("%w: invalid session ID", ErrInvalidBounds)
	}
	buf := make([]byte, AnnounceHeaderLen)
	buf[0] = Magic0
	buf[1] = Magic1
	buf[2] = Version1
	buf[3] = TypeAnnounce
	binary.BigEndian.PutUint64(buf[4:12], a.SessionID)
	binary.BigEndian.PutUint32(buf[12:16], 0)
	binary.BigEndian.PutUint32(buf[16:20], a.FileCount)
	binary.BigEndian.PutUint32(buf[20:24], a.Flags)
	return buf, nil
}

func UnmarshalAnnounce(data []byte) (AnnounceFrame, error) {
	if len(data) < AnnounceHeaderLen {
		return AnnounceFrame{}, ErrTooShort
	}
	if data[0] != Magic0 || data[1] != Magic1 {
		return AnnounceFrame{}, ErrInvalidMagic
	}
	if data[2] != Version1 {
		return AnnounceFrame{}, ErrInvalidVersion
	}
	if data[3] != TypeAnnounce {
		return AnnounceFrame{}, ErrInvalidType
	}
	return AnnounceFrame{
		SessionID: binary.BigEndian.Uint64(data[4:12]),
		FileCount: binary.BigEndian.Uint32(data[16:20]),
		Flags:     binary.BigEndian.Uint32(data[20:24]),
	}, nil
}

// ParseHeader extracts the 16-byte common frame header.
func ParseHeader(data []byte) (Header, error) {
	if len(data) < CommonHeaderLen {
		return Header{}, ErrTooShort
	}
	if data[0] != Magic0 || data[1] != Magic1 {
		return Header{}, ErrInvalidMagic
	}
	if data[2] != Version1 {
		return Header{}, ErrInvalidVersion
	}
	return Header{
		Magic:     [2]byte{data[0], data[1]},
		Version:   data[2],
		Type:      data[3],
		SessionID: binary.BigEndian.Uint64(data[4:12]),
		FileID:    binary.BigEndian.Uint32(data[12:16]),
	}, nil
}

func ComputeSHA256(b []byte) [32]byte {
	return sha256.Sum256(b)
}

func ComputeCRC32(b []byte) uint32 {
	return crc32.ChecksumIEEE(b)
}
