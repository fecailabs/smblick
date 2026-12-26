package ntlm

import (
	"crypto/hmac"
	"crypto/md5"
	"strings"
	"unicode/utf16"
)

type Credentials struct {
	Domain      string
	User        string
	Password    string
	Workstation string
}

func EncodeUTF16LE(s string) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 0, len(units)*2)
	var b [2]byte
	for _, u := range units {
		b[0] = byte(u)
		b[1] = byte(u >> 8)
		out = append(out, b[0], b[1])
	}
	return out
}

func decodeUTF16LE(b []byte) string {
	if len(b)%2 == 1 {
		b = b[:len(b)-1]
	}
	units := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		units = append(units, uint16(b[i])|uint16(b[i+1])<<8)
	}
	return string(utf16.Decode(units))
}

func hmacMD5(key []byte, data ...[]byte) []byte {
	mac := hmac.New(md5.New, key)
	for _, d := range data {
		mac.Write(d)
	}
	return mac.Sum(nil)
}

func NTHash(password string) [16]byte {
	return MD4(EncodeUTF16LE(password))
}

func NTOWFv2(creds Credentials) []byte {
	nth := NTHash(creds.Password)
	ident := EncodeUTF16LE(strings.ToUpper(creds.User) + creds.Domain)
	return hmacMD5(nth[:], ident)
}

func v2Blob(targetInfo []byte, clientTime [8]byte, clientNonce [8]byte) []byte {
	blob := make([]byte, 0, 32+len(targetInfo))
	blob = append(blob, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	blob = append(blob, clientTime[:]...)
	blob = append(blob, clientNonce[:]...)
	blob = append(blob, 0x00, 0x00, 0x00, 0x00)
	blob = append(blob, targetInfo...)
	blob = append(blob, 0x00, 0x00, 0x00, 0x00)
	return blob
}

func V2Responses(creds Credentials, challenge [8]byte, targetInfo []byte, clientTime [8]byte, clientNonce [8]byte) ([]byte, []byte) {
	keyNT := NTOWFv2(creds)
	blob := v2Blob(targetInfo, clientTime, clientNonce)
	proof := hmacMD5(keyNT, challenge[:], blob)
	ntResp := append(proof, blob...)
	lmResp := append(hmacMD5(keyNT, challenge[:], clientNonce[:]), clientNonce[:]...)
	return ntResp, lmResp
}
