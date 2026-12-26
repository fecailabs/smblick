package netbios

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func TestEncodeHeaderSessionRequest(t *testing.T) {
	got := hex.EncodeToString(EncodeHeader(TypeSessionRequest, 66))
	want := "81000042"
	if got != want {
		t.Fatalf("EncodeHeader(0x81,66) = %s, want %s", got, want)
	}
}

func TestEncodeHeaderLengthPrefix(t *testing.T) {
	cases := []struct {
		length int
		want   string
	}{
		{0, "00000000"},
		{1, "00000001"},
		{64, "00000040"},
		{0xFFFF, "0000ffff"},
		{0x1FFFF, "0001ffff"},
	}
	for _, c := range cases {
		got := hex.EncodeToString(EncodeHeader(TypeSessionMessage, c.length))
		if got != c.want {
			t.Fatalf("EncodeHeader(0,%d) = %s, want %s", c.length, got, c.want)
		}
	}
}

func TestHeaderRoundTrip(t *testing.T) {
	for _, length := range []int{0, 1, 64, 0xFFFF, 0x1FFFF} {
		b := EncodeHeader(TypeSessionMessage, length)
		typ, got, err := ParseHeader(b)
		if err != nil {
			t.Fatalf("ParseHeader(%d): %v", length, err)
		}
		if typ != TypeSessionMessage {
			t.Fatalf("ParseHeader type = %#x, want 0x00", typ)
		}
		if got != length {
			t.Fatalf("ParseHeader length = %d, want %d", got, length)
		}
	}
}

func TestParseHeaderShort(t *testing.T) {
	if _, _, err := ParseHeader([]byte{0x00, 0x00, 0x00}); err == nil {
		t.Fatal("ParseHeader(short) succeeded, want error")
	}
}

func TestSessionRequestExactBytes(t *testing.T) {
	want := "81000042434b4644454e4543464445464643464745464643434143414341434143414341004644454e4543454d454a4544454c43414341434143414341434143414341414100"
	got := hex.EncodeToString(SessionRequest(DefaultCalled, DefaultCalling))
	if got != want {
		t.Fatalf("SessionRequest = %s, want %s", got, want)
	}
}

func TestEncodeNameKnownVector(t *testing.T) {
	got := EncodeName(DefaultCalled, CalledServiceFile)
	want := "CKFDENECFDEFFCFGEFFCCACACACACACA"
	if got != want {
		t.Fatalf("EncodeName(*SMBSERVER) = %s, want %s", got, want)
	}
}

func TestFormatName(t *testing.T) {
	got := FormatName("SMBLICK", CalledServiceWorkstation)
	if len(got) != NameLen {
		t.Fatalf("FormatName length = %d, want %d", len(got), NameLen)
	}
	if !strings.HasPrefix(got, "SMBLICK") {
		t.Fatalf("FormatName = %q, want prefix SMBLICK", got)
	}
	if got[NameLen-1] != 0x00 {
		t.Fatalf("FormatName suffix = %#x, want 0x00", got[NameLen-1])
	}
}

func TestDecodeNameRoundTrip(t *testing.T) {
	enc := EncodeName("host01", CalledServiceFile)
	name, suffix, err := DecodeName(enc)
	if err != nil {
		t.Fatalf("DecodeName: %v", err)
	}
	if suffix != CalledServiceFile {
		t.Fatalf("DecodeName suffix = %#x, want %#x", suffix, CalledServiceFile)
	}
	if strings.TrimSpace(name) != "host01" {
		t.Fatalf("DecodeName = %q, want host01", name)
	}
}

func TestDecodeNameBad(t *testing.T) {
	if _, _, err := DecodeName("ZZ"); err == nil {
		t.Fatal("DecodeName(bad) succeeded, want error")
	}
	if _, _, err := DecodeName("AA"); err == nil {
		t.Fatal("DecodeName(short) succeeded, want error")
	}
}

func TestFrameRoundTrip(t *testing.T) {
	payload := []byte("smb2 frame bytes")
	var buf bytes.Buffer
	if err := WriteFrame(&buf, payload); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	got, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("ReadFrame = %q, want %q", got, payload)
	}
}

func TestWriteFrameTooLarge(t *testing.T) {
	if err := WriteFrame(&bytes.Buffer{}, make([]byte, MaxPayload+1)); err == nil {
		t.Fatal("WriteFrame(too large) succeeded, want error")
	}
}

func TestReadFrameRejectsWrongType(t *testing.T) {
	buf := bytes.NewBuffer(EncodeHeader(TypeSessionRequest, 0))
	if _, err := ReadFrame(buf); err == nil {
		t.Fatal("ReadFrame(wrong type) succeeded, want error")
	}
}

func TestSessionEstablish(t *testing.T) {
	if err := SessionEstablish(bytes.NewReader(EncodeHeader(TypePositiveResponse, 0))); err != nil {
		t.Fatalf("SessionEstablish(positive): %v", err)
	}
	if err := SessionEstablish(bytes.NewReader(EncodeHeader(TypeNegativeResponse, 0x0A))); err == nil {
		t.Fatal("SessionEstablish(negative) succeeded, want error")
	}
}
