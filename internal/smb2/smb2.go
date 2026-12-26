package smb2

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	HeaderLen  = 64
	ProtocolID = "\xfeSMB"
)

const (
	CommandNegotiate      uint16 = 0x0000
	CommandSessionSetup   uint16 = 0x0001
	CommandLogoff         uint16 = 0x0002
	CommandTreeConnect    uint16 = 0x0003
	CommandTreeDisconnect uint16 = 0x0004
	CommandCreate         uint16 = 0x0005
	CommandClose          uint16 = 0x0006
	CommandFind           uint16 = 0x000E
)

const (
	FlagServerToClient uint32 = 0x00000001
	FlagAsync          uint32 = 0x00000002
	FlagSigned         uint32 = 0x00000008
)

const (
	StatusSuccess                uint32 = 0x00000000
	StatusPending                uint32 = 0x00000103
	StatusNoMoreFiles            uint32 = 0x80000006
	StatusNoMoreMatches          uint32 = 0x80000022
	StatusInvalidParameter       uint32 = 0xC000000D
	StatusMoreProcessingRequired uint32 = 0xC0000016
	StatusAccessDenied           uint32 = 0xC0000022
	StatusObjectNameNotFound     uint32 = 0xC0000034
	StatusObjectPathNotFound     uint32 = 0xC000003A
	StatusLogonFailure           uint32 = 0xC000006D
	StatusNotSupported           uint32 = 0xC00000BB
	StatusBadNetworkName         uint32 = 0xC00000CC
)

type Header struct {
	Command   uint16
	Status    uint32
	Credits   uint16
	Flags     uint32
	Next      uint32
	MessageID uint64
	TreeID    uint32
	SessionID uint64
	Signature [16]byte
}

func BuildHeader(cmd uint16, msgID uint64, treeID uint32, sessionID uint64) []byte {
	h := make([]byte, HeaderLen)
	copy(h, ProtocolID)
	binary.LittleEndian.PutUint16(h[4:], HeaderLen)
	binary.LittleEndian.PutUint16(h[12:], cmd)
	binary.LittleEndian.PutUint16(h[14:], 1)
	binary.LittleEndian.PutUint64(h[24:], msgID)
	binary.LittleEndian.PutUint32(h[36:], treeID)
	binary.LittleEndian.PutUint64(h[40:], sessionID)
	return h
}

func ParseHeader(b []byte) (Header, error) {
	var hdr Header
	if len(b) < HeaderLen {
		return hdr, errors.New("smb2: frame shorter than smb2 header")
	}
	if string(b[0:4]) != ProtocolID {
		return hdr, errors.New("smb2: bad protocol id")
	}
	if binary.LittleEndian.Uint16(b[4:]) != HeaderLen {
		return hdr, errors.New("smb2: bad header structure size")
	}
	hdr.Status = binary.LittleEndian.Uint32(b[8:])
	hdr.Command = binary.LittleEndian.Uint16(b[12:])
	hdr.Credits = binary.LittleEndian.Uint16(b[14:])
	hdr.Flags = binary.LittleEndian.Uint32(b[16:])
	hdr.Next = binary.LittleEndian.Uint32(b[20:])
	hdr.MessageID = binary.LittleEndian.Uint64(b[24:])
	hdr.TreeID = binary.LittleEndian.Uint32(b[36:])
	hdr.SessionID = binary.LittleEndian.Uint64(b[40:])
	copy(hdr.Signature[:], b[48:64])
	return hdr, nil
}

func StatusName(code uint32) string {
	switch code {
	case StatusSuccess:
		return "STATUS_SUCCESS"
	case StatusPending:
		return "STATUS_PENDING"
	case StatusNoMoreFiles:
		return "STATUS_NO_MORE_FILES"
	case StatusNoMoreMatches:
		return "STATUS_NO_MORE_MATCHES"
	case StatusInvalidParameter:
		return "STATUS_INVALID_PARAMETER"
	case StatusMoreProcessingRequired:
		return "STATUS_MORE_PROCESSING_REQUIRED"
	case StatusAccessDenied:
		return "STATUS_ACCESS_DENIED"
	case StatusObjectNameNotFound:
		return "STATUS_OBJECT_NAME_NOT_FOUND"
	case StatusObjectPathNotFound:
		return "STATUS_OBJECT_PATH_NOT_FOUND"
	case StatusLogonFailure:
		return "STATUS_LOGON_FAILURE"
	case StatusNotSupported:
		return "STATUS_NOT_SUPPORTED"
	case StatusBadNetworkName:
		return "STATUS_BAD_NETWORK_NAME"
	default:
		return fmt.Sprintf("0x%08X", code)
	}
}

func IsSuccess(code uint32) bool {
	return code>>30 < 3
}

func IsError(code uint32) bool {
	return code>>30 == 3
}
