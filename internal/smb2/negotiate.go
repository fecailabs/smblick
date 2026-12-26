package smb2

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	Dialect202      uint16 = 0x0202
	DialectWildcard uint16 = 0x02FF
)

const (
	SecurityModeSigningEnabled  uint16 = 0x0001
	SecurityModeSigningRequired uint16 = 0x0002
)

const negotiateStructLen = 36

type Negotiated struct {
	Dialect         uint16
	SecurityMode    uint16
	ServerGUID      [16]byte
	MaxTransact     uint32
	MaxRead         uint32
	MaxWrite        uint32
	SigningEnabled  bool
	SigningRequired bool
	SecurityBlob    []byte
}

func NegotiateRequest(guid [16]byte) []byte {
	body := make([]byte, negotiateStructLen)
	binary.LittleEndian.PutUint16(body[0:], negotiateStructLen)
	binary.LittleEndian.PutUint16(body[2:], 1)
	binary.LittleEndian.PutUint16(body[4:], 0)
	binary.LittleEndian.PutUint32(body[6:], 0)
	copy(body[10:26], guid[:])
	binary.LittleEndian.PutUint32(body[26:], 0)
	binary.LittleEndian.PutUint16(body[30:], 0)
	binary.LittleEndian.PutUint16(body[32:], 0)
	binary.LittleEndian.PutUint16(body[34:], Dialect202)
	frame := append(BuildHeader(CommandNegotiate, 0, 0, 0), body...)
	binary.LittleEndian.PutUint16(frame[14:], 0)
	return frame
}

func ParseNegotiateResponse(frame []byte) (*Negotiated, error) {
	if _, err := ParseHeader(frame); err != nil {
		return nil, err
	}
	if len(frame) < HeaderLen+64 {
		return nil, errors.New("smb2: negotiate response truncated")
	}
	p := frame[HeaderLen:]
	if binary.LittleEndian.Uint16(p[0:]) != 65 {
		return nil, fmt.Errorf("smb2: negotiate structure size %d, want 65", binary.LittleEndian.Uint16(p[0:]))
	}
	n := &Negotiated{}
	n.SecurityMode = binary.LittleEndian.Uint16(p[2:])
	n.Dialect = binary.LittleEndian.Uint16(p[4:])
	copy(n.ServerGUID[:], p[8:24])
	n.MaxTransact = binary.LittleEndian.Uint32(p[28:])
	n.MaxRead = binary.LittleEndian.Uint32(p[32:])
	n.MaxWrite = binary.LittleEndian.Uint32(p[36:])
	secOff := int(binary.LittleEndian.Uint16(p[56:]))
	secLen := int(binary.LittleEndian.Uint16(p[58:]))
	n.SigningEnabled = n.SecurityMode&SecurityModeSigningEnabled != 0
	n.SigningRequired = n.SecurityMode&SecurityModeSigningRequired != 0
	if secLen > 0 {
		if secOff+secLen > len(frame) {
			return nil, errors.New("smb2: negotiate security blob out of range")
		}
		n.SecurityBlob = append([]byte(nil), frame[secOff:secOff+secLen]...)
	}
	return n, nil
}

func DialectString(d uint16) string {
	switch d {
	case Dialect202:
		return "2.0.2"
	case DialectWildcard:
		return "*"
	case 0x0210:
		return "2.1"
	case 0x0300:
		return "3.0"
	case 0x0302:
		return "3.0.2"
	case 0x0311:
		return "3.1.1"
	default:
		return fmt.Sprintf("0x%04X", d)
	}
}
