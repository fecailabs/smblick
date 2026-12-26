package ntlm

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	FlagNegotiateUnicode                 uint32 = 0x00000001
	FlagNegotiateOEM                     uint32 = 0x00000002
	FlagRequestTarget                    uint32 = 0x00000004
	FlagNegotiateSign                    uint32 = 0x00000010
	FlagNegotiateSeal                    uint32 = 0x00000020
	FlagNegotiateNTLM                    uint32 = 0x00000200
	FlagNegotiateAnonymous               uint32 = 0x00000800
	FlagNegotiateDomainSupplied          uint32 = 0x00001000
	FlagNegotiateWorkstationSupplied     uint32 = 0x00002000
	FlagNegotiateAlwaysSign              uint32 = 0x00008000
	FlagNegotiateExtendedSessionSecurity uint32 = 0x00080000
	FlagNegotiateTargetInfo              uint32 = 0x00800000
	FlagNegotiateVersion                 uint32 = 0x02000000
	FlagNegotiate128                     uint32 = 0x20000000
	FlagNegotiateKeyExchange             uint32 = 0x40000000
	FlagNegotiate56                      uint32 = 0x80000000
)

var signature = []byte("NTLMSSP\x00")

const (
	typeNegotiate    = 1
	typeChallenge    = 2
	typeAuthenticate = 3
)

func le16(b []byte, v uint16) {
	binary.LittleEndian.PutUint16(b, v)
}

func le32(b []byte, v uint32) {
	binary.LittleEndian.PutUint32(b, v)
}

func NegotiateMessage() []byte {
	m := make([]byte, 0, 32)
	m = append(m, signature...)
	var t [4]byte
	le32(t[:], typeNegotiate)
	m = append(m, t[:]...)
	var f [4]byte
	le32(f[:], FlagNegotiateUnicode|FlagNegotiateOEM|FlagRequestTarget|FlagNegotiateNTLM|FlagNegotiateExtendedSessionSecurity|FlagNegotiate128)
	m = append(m, f[:]...)
	var d [8]byte
	le16(d[0:], 0)
	le16(d[2:], 0)
	le32(d[4:], 32)
	m = append(m, d[:]...)
	var w [8]byte
	le16(w[0:], 0)
	le16(w[2:], 0)
	le32(w[4:], 32)
	m = append(m, w[:]...)
	return m
}

type Challenge struct {
	TargetName      string
	Flags           uint32
	ServerChallenge [8]byte
	TargetInfo      []byte
}

func ParseChallenge(blob []byte) (*Challenge, error) {
	if len(blob) < 32 {
		return nil, errors.New("ntlm: challenge message too short")
	}
	if string(blob[0:8]) != string(signature) {
		return nil, errors.New("ntlm: bad ntlmssp signature")
	}
	if binary.LittleEndian.Uint32(blob[8:]) != typeChallenge {
		return nil, fmt.Errorf("ntlm: message type %d, want %d", binary.LittleEndian.Uint32(blob[8:]), typeChallenge)
	}
	c := &Challenge{}
	nameLen := int(binary.LittleEndian.Uint16(blob[12:]))
	nameMax := int(binary.LittleEndian.Uint16(blob[14:]))
	nameOff := int(binary.LittleEndian.Uint32(blob[16:]))
	if nameLen != nameMax || nameOff+nameLen > len(blob) {
		return nil, errors.New("ntlm: challenge target name out of range")
	}
	if nameLen > 0 {
		c.TargetName = decodeUTF16LE(blob[nameOff : nameOff+nameLen])
	}
	c.Flags = binary.LittleEndian.Uint32(blob[20:])
	copy(c.ServerChallenge[:], blob[24:32])
	if len(blob) >= 48 {
		infoLen := int(binary.LittleEndian.Uint16(blob[40:]))
		infoMax := int(binary.LittleEndian.Uint16(blob[42:]))
		infoOff := int(binary.LittleEndian.Uint32(blob[44:]))
		if infoLen != infoMax || infoOff+infoLen > len(blob) {
			return nil, errors.New("ntlm: challenge target info out of range")
		}
		if infoLen > 0 {
			c.TargetInfo = append([]byte(nil), blob[infoOff:infoOff+infoLen]...)
		}
	}
	return c, nil
}

func buffer(b []byte, length int, offset int) []byte {
	le16(b[0:], uint16(length))
	le16(b[2:], uint16(length))
	le32(b[4:], uint32(offset))
	return b
}

func AnonymousAuthenticate() []byte {
	m := make([]byte, 65)
	copy(m, signature)
	le32(m[8:], typeAuthenticate)
	buffer(m[12:20], 1, 64)
	le32(m[60:], FlagNegotiateUnicode|FlagNegotiateNTLM|FlagNegotiateAnonymous|FlagNegotiate128)
	m[64] = 0x00
	return m
}

func AuthenticateV2(creds Credentials, challenge [8]byte, targetInfo []byte, clientTime [8]byte, clientNonce [8]byte) []byte {
	respNT, respLM := V2Responses(creds, challenge, targetInfo, clientTime, clientNonce)
	domain := EncodeUTF16LE(creds.Domain)
	user := EncodeUTF16LE(creds.User)
	pos := 64
	m := make([]byte, 0, pos+len(respLM)+len(respNT)+len(domain)+len(user))
	m = append(m, signature...)
	var t [4]byte
	le32(t[:], typeAuthenticate)
	m = append(m, t[:]...)
	var b [8]byte
	m = append(m, buffer(b[:], len(respLM), pos)...)
	pos += len(respLM)
	m = append(m, buffer(b[:], len(respNT), pos)...)
	pos += len(respNT)
	m = append(m, buffer(b[:], len(domain), pos)...)
	pos += len(domain)
	m = append(m, buffer(b[:], len(user), pos)...)
	pos += len(user)
	m = append(m, buffer(b[:], 0, pos)...)
	m = append(m, buffer(b[:], 0, pos)...)
	var f [4]byte
	le32(f[:], FlagNegotiateUnicode|FlagNegotiateNTLM|FlagNegotiateExtendedSessionSecurity|FlagNegotiateTargetInfo|FlagNegotiate128)
	m = append(m, f[:]...)
	m = append(m, respLM...)
	m = append(m, respNT...)
	m = append(m, domain...)
	m = append(m, user...)
	return m
}
