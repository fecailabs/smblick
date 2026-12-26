package netbios

import (
	"errors"
	"fmt"
	"io"
)

const (
	TypeSessionMessage       byte = 0x00
	TypeSessionRequest       byte = 0x81
	TypePositiveResponse     byte = 0x82
	TypeNegativeResponse     byte = 0x83
	HeaderLen                     = 4
	MaxPayload                    = 0x1FFFF
	CalledServiceFile             = 0x20
	CalledServiceWorkstation      = 0x00
	DefaultCalled                 = "*SMBSERVER"
	DefaultCalling                = "SMBLICK"
	NameLen                       = 16
)

var ErrTooLarge = errors.New("netbios: payload exceeds session size limit")

func EncodeHeader(typ byte, length int) []byte {
	if length < 0 || length > MaxPayload {
		panic(fmt.Sprintf("netbios: invalid length %d", length))
	}
	b := make([]byte, HeaderLen)
	b[0] = typ
	b[1] = byte((length >> 16) & 0x01)
	b[2] = byte(length >> 8)
	b[3] = byte(length)
	return b
}

func Prefix(typ byte, payload []byte) []byte {
	frame := make([]byte, HeaderLen, HeaderLen+len(payload))
	copy(frame, EncodeHeader(typ, len(payload)))
	frame = append(frame, payload...)
	return frame
}

func ParseHeader(b []byte) (typ byte, length int, err error) {
	if len(b) < HeaderLen {
		return 0, 0, errors.New("netbios: header too short")
	}
	typ = b[0]
	length = (int(b[1]&0x01) << 16) | (int(b[2]) << 8) | int(b[3])
	return typ, length, nil
}

func ReadFrame(r io.Reader) ([]byte, error) {
	hdr := make([]byte, HeaderLen)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	typ, length, err := ParseHeader(hdr)
	if err != nil {
		return nil, err
	}
	if typ != TypeSessionMessage {
		return nil, fmt.Errorf("netbios: unexpected session type 0x%02x", typ)
	}
	if length > MaxPayload {
		return nil, ErrTooLarge
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func WriteFrame(w io.Writer, payload []byte) error {
	if len(payload) > MaxPayload {
		return ErrTooLarge
	}
	frame := Prefix(TypeSessionMessage, payload)
	_, err := w.Write(frame)
	return err
}

func FormatName(name string, suffix byte) string {
	buf := make([]byte, NameLen)
	n := copy(buf, name)
	for i := n; i < NameLen-1; i++ {
		buf[i] = ' '
	}
	buf[NameLen-1] = suffix
	return string(buf)
}

func EncodeName(name string, suffix byte) string {
	src := []byte(FormatName(name, suffix))
	out := make([]byte, 0, 2*NameLen+1)
	for _, c := range src {
		out = append(out, byte('A'+(c>>4)), byte('A'+(c&0x0F)))
	}
	return string(out)
}

func DecodeName(enc string) (string, byte, error) {
	if len(enc) < 2*NameLen {
		return "", 0, errors.New("netbios: encoded name too short")
	}
	out := make([]byte, 0, NameLen)
	for i := 0; i+1 < len(enc); i += 2 {
		hi := enc[i] - 'A'
		lo := enc[i+1] - 'A'
		if hi > 0x0F || lo > 0x0F {
			return "", 0, fmt.Errorf("netbios: invalid netbios name character")
		}
		out = append(out, (hi<<4)|lo)
	}
	return string(out[:NameLen-1]), out[NameLen-1], nil
}

func SessionRequest(called string, calling string) []byte {
	payload := EncodeName(called, CalledServiceFile) + "\x00" + EncodeName(calling, CalledServiceWorkstation) + "\x00"
	return Prefix(TypeSessionRequest, []byte(payload))
}

func SessionEstablish(r io.Reader) error {
	hdr := make([]byte, HeaderLen)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return err
	}
	typ, length, err := ParseHeader(hdr)
	if err != nil {
		return err
	}
	if typ == TypePositiveResponse {
		return nil
	}
	if typ == TypeNegativeResponse {
		return fmt.Errorf("netbios: session request rejected 0x%02x", length)
	}
	return fmt.Errorf("netbios: unexpected session establish type 0x%02x", typ)
}
