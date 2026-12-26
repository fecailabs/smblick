package smb2

import (
	"encoding/hex"
	"testing"
)

func TestNegotiateRequestExactBytes(t *testing.T) {
	want := "fe534d42400000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000240001000000000000000000000000000000000000000000000000000000000000000202"
	got := hex.EncodeToString(NegotiateRequest([16]byte{}))
	if got != want {
		t.Fatalf("NegotiateRequest = %s, want %s", got, want)
	}
	if len(NegotiateRequest([16]byte{})) != 100 {
		t.Fatalf("NegotiateRequest length = %d, want 100", len(NegotiateRequest([16]byte{})))
	}
}

func TestNegotiateRequestGuid(t *testing.T) {
	var guid [16]byte
	for i := range guid {
		guid[i] = byte(i)
	}
	frame := NegotiateRequest(guid)
	if hex.EncodeToString(frame[74:90]) != "000102030405060708090a0b0c0d0e0f" {
		t.Fatalf("guid placement wrong: %s", hex.EncodeToString(frame[74:90]))
	}
}

func TestParseNegotiateResponseFixture(t *testing.T) {
	raw, _ := hex.DecodeString("fe534d4240000000000000000100000000000000000000030000000000000000000000000000000000000000000000000000000000000000000000000000000041000100020200000102030405060708090a0b0c0d0e0f10000000000000010000000100000001000102030405060708000000000000000080003000000000004e544c4d5353500002000000000000000000000001008000010203040506070800000000000000000000000000000000")
	n, err := ParseNegotiateResponse(raw)
	if err != nil {
		t.Fatalf("ParseNegotiateResponse: %v", err)
	}
	if n.Dialect != Dialect202 {
		t.Fatalf("dialect = %#x, want %#x", n.Dialect, Dialect202)
	}
	if !n.SigningEnabled {
		t.Fatal("signing enabled = false, want true")
	}
	if n.SigningRequired {
		t.Fatal("signing required = true, want false")
	}
	var wantGUID [16]byte
	for i := range wantGUID {
		wantGUID[i] = byte(i + 1)
	}
	if n.ServerGUID != wantGUID {
		t.Fatalf("server guid = %x, want %x", n.ServerGUID, wantGUID)
	}
	if n.MaxRead != 65536 || n.MaxWrite != 65536 || n.MaxTransact != 65536 {
		t.Fatalf("max sizes = %d/%d/%d, want 65536 each", n.MaxTransact, n.MaxRead, n.MaxWrite)
	}
	if len(n.SecurityBlob) != 48 {
		t.Fatalf("security blob length = %d, want 48", len(n.SecurityBlob))
	}
	if string(n.SecurityBlob[0:8]) != "NTLMSSP\x00" {
		t.Fatalf("security blob signature = %q, want NTLMSSP", n.SecurityBlob[0:8])
	}
}

func TestParseNegotiateResponseSigningRequired(t *testing.T) {
	fixture := append(BuildHeader(CommandNegotiate, 0, 0, 0), make([]byte, 64)...)
	fixture[HeaderLen+0] = 65
	fixture[HeaderLen+2] = 0x03
	fixture[HeaderLen+4] = 0x02
	fixture[HeaderLen+5] = 0x02
	fixture = append(fixture, make([]byte, 8)...)
	fixture[HeaderLen+56] = 128
	fixture[HeaderLen+58] = 8
	n, err := ParseNegotiateResponse(fixture)
	if err != nil {
		t.Fatalf("ParseNegotiateResponse: %v", err)
	}
	if !n.SigningRequired || !n.SigningEnabled {
		t.Fatalf("signing flags enabled=%v required=%v, want both true", n.SigningEnabled, n.SigningRequired)
	}
}

func TestParseNegotiateResponseShort(t *testing.T) {
	if _, err := ParseNegotiateResponse(make([]byte, 80)); err == nil {
		t.Fatal("ParseNegotiateResponse(short) succeeded, want error")
	}
}

func TestParseNegotiateResponseBadStructure(t *testing.T) {
	raw := append(BuildHeader(CommandNegotiate, 0, 0, 0), make([]byte, 64)...)
	raw[HeaderLen] = 64
	if _, err := ParseNegotiateResponse(raw); err == nil {
		t.Fatal("ParseNegotiateResponse(bad structure size) succeeded, want error")
	}
}

func TestDialectString(t *testing.T) {
	cases := []struct {
		d    uint16
		want string
	}{
		{Dialect202, "2.0.2"},
		{DialectWildcard, "*"},
		{0x0210, "2.1"},
		{0x0300, "3.0"},
		{0x0302, "3.0.2"},
		{0x0311, "3.1.1"},
		{0x1234, "0x1234"},
	}
	for _, c := range cases {
		if got := DialectString(c.d); got != c.want {
			t.Fatalf("DialectString(%#x) = %s, want %s", c.d, got, c.want)
		}
	}
}
