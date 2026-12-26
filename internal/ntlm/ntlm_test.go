package ntlm

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func hexD(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex fixture: %v", err)
	}
	return b
}

func TestMD4RFC1320Vectors(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "31d6cfe0d16ae931b73c59d7e0c089c0"},
		{"a", "bde52cb31de33e46245e05fbdbd6fb24"},
		{"abc", "a448017aaf21d8525fc10ae87aa6729d"},
		{"message digest", "d9130a8164549fe818874806e1c7014b"},
		{"abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9"},
		{"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "043f8582f241db351ce627e153e7f0e4"},
		{"12345678901234567890123456789012345678901234567890123456789012345678901234567890", "e33b4ddc9c38f2199c3e7b164fcc0536"},
	}
	for _, c := range cases {
		sum := MD4([]byte(c.in))
		got := hex.EncodeToString(sum[:])
		if got != c.want {
			t.Fatalf("MD4(%q) = %s, want %s", c.in, got, c.want)
		}
	}
}

func TestNTHashSpecVector(t *testing.T) {
	sum := NTHash("Password")
	got := hex.EncodeToString(sum[:])
	want := "a4f49c406510bdcab6824ee7c30fd852"
	if got != want {
		t.Fatalf("NTHash(Password) = %s, want spec NTOWFv1 %s", got, want)
	}
	empty := NTHash("")
	if got := hex.EncodeToString(empty[:]); got != "31d6cfe0d16ae931b73c59d7e0c089c0" {
		t.Fatalf("NTHash(empty) = %s", got)
	}
}

func TestNegotiateMessageExactBytes(t *testing.T) {
	want := "4e544c4d53535000010000000702082000000000200000000000000020000000"
	got := hex.EncodeToString(NegotiateMessage())
	if got != want {
		t.Fatalf("NegotiateMessage = %s, want %s", got, want)
	}
	if len(NegotiateMessage()) != 32 {
		t.Fatalf("NegotiateMessage length = %d, want 32", len(NegotiateMessage()))
	}
}

func TestAnonymousAuthenticateExactBytes(t *testing.T) {
	want := "4e544c4d5353500003000000010001004000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010a002000"
	got := hex.EncodeToString(AnonymousAuthenticate())
	if got != want {
		t.Fatalf("AnonymousAuthenticate = %s, want %s", got, want)
	}
	if len(AnonymousAuthenticate()) != 65 {
		t.Fatalf("AnonymousAuthenticate length = %d, want 65", len(AnonymousAuthenticate()))
	}
}

func TestParseChallengeSpecFixture(t *testing.T) {
	raw := hexD(t, "4e544c4d53535000020000000c000c0038000000338202e20123456789abcdef00000000000000000000000000000000060070170000000f530065007200760065007200")
	c, err := ParseChallenge(raw)
	if err != nil {
		t.Fatalf("ParseChallenge: %v", err)
	}
	if c.TargetName != "Server" {
		t.Fatalf("target name = %q, want Server", c.TargetName)
	}
	if c.Flags != 0xe2028233 {
		t.Fatalf("flags = %#x, want 0xe2028233", c.Flags)
	}
	wantCh := [8]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF}
	if c.ServerChallenge != wantCh {
		t.Fatalf("challenge = %x, want %x", c.ServerChallenge, wantCh)
	}
	if len(c.TargetInfo) != 0 {
		t.Fatalf("target info = %x, want empty", c.TargetInfo)
	}
}

func TestParseChallengeTargetInfo(t *testing.T) {
	info := []byte{0x02, 0x00, 0x06, 0x00, 'D', 0x00, 'E', 0x00, 'V', 0x00, 0x00, 0x00, 0x00, 0x00}
	m := make([]byte, 0, 48+len(info))
	m = append(m, signature...)
	m = append(m, 0x02, 0x00, 0x00, 0x00)
	m = append(m, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	m = append(m, 0x01, 0x00, 0x00, 0x80)
	m = append(m, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA)
	m = append(m, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	m = append(m, byte(len(info)), 0, byte(len(info)), 0, 48, 0, 0, 0)
	m = append(m, info...)
	c, err := ParseChallenge(m)
	if err != nil {
		t.Fatalf("ParseChallenge: %v", err)
	}
	if !bytes.Equal(c.TargetInfo, info) {
		t.Fatalf("target info = %x, want %x", c.TargetInfo, info)
	}
	wantCh := [8]byte{0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA}
	if c.ServerChallenge != wantCh {
		t.Fatalf("challenge = %x, want %x", c.ServerChallenge, wantCh)
	}
}

func TestParseChallengeErrors(t *testing.T) {
	if _, err := ParseChallenge(make([]byte, 16)); err == nil {
		t.Fatal("ParseChallenge(short) succeeded, want error")
	}
	bad := append(signature, 0x04, 0x00, 0x00, 0x00)
	bad = append(bad, make([]byte, 28)...)
	if _, err := ParseChallenge(bad); err == nil {
		t.Fatal("ParseChallenge(wrong type) succeeded, want error")
	}
	badsig := make([]byte, 32)
	badsig[8] = 0x02
	if _, err := ParseChallenge(badsig); err == nil {
		t.Fatal("ParseChallenge(bad signature) succeeded, want error")
	}
}

func TestAuthenticateV2ExactBytes(t *testing.T) {
	creds := Credentials{Domain: "Domain", User: "User", Password: "Password"}
	var challenge [8]byte
	copy(challenge[:], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	var clientTime [8]byte
	copy(clientTime[:], []byte{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17})
	var clientNonce [8]byte
	copy(clientNonce[:], []byte{0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44})
	want := "4e544c4d5353500003000000180018004000000030003000580000000c000c00880000000800080094000000000000009c000000000000009c00000001028820ec60a085fff14ccbcc57e410f9a35f80aabbccdd112233449670adb5e8f87b87047e79e4c21fa7da01010000000000001011121314151617aabbccdd11223344000000000000000044006f006d00610069006e005500730065007200"
	got := hex.EncodeToString(AuthenticateV2(creds, challenge, nil, clientTime, clientNonce))
	if got != want {
		t.Fatalf("AuthenticateV2 = %s, want %s", got, want)
	}
}

func TestAuthenticateV2WithTargetInfo(t *testing.T) {
	creds := Credentials{Domain: "corp", User: "admin", Password: "pw"}
	var challenge [8]byte
	copy(challenge[:], []byte{9, 8, 7, 6, 5, 4, 3, 2})
	info := []byte{0x02, 0x00, 0x06, 0x00, 'D', 0x00, 'E', 0x00, 'V', 0x00, 0x00, 0x00, 0x00, 0x00}
	var ct [8]byte
	var cn [8]byte
	copy(cn[:], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	m := AuthenticateV2(creds, challenge, info, ct, cn)
	if len(m) != 64+24+16+32+len(info)+len("corp")*2+len("admin")*2 {
		t.Fatalf("AuthenticateV2 length = %d, unexpected", len(m))
	}
	ntLen := int(m[20]) | int(m[21])<<8
	if ntLen != 16+32+len(info) {
		t.Fatalf("nt response length = %d, want %d", ntLen, 16+32+len(info))
	}
	again := AuthenticateV2(creds, challenge, info, ct, cn)
	if !bytes.Equal(m, again) {
		t.Fatal("AuthenticateV2 not deterministic for fixed inputs")
	}
	other := challenge
	other[0] ^= 0xFF
	if bytes.Equal(m[88:104], AuthenticateV2(creds, other, info, ct, cn)[88:104]) {
		t.Fatal("nt proof identical for different challenges")
	}
}

func TestUTF16RoundTrip(t *testing.T) {
	s := "Share$ Name-1"
	got := decodeUTF16LE(encodeUTF16LE(s))
	if got != s {
		t.Fatalf("utf16 round trip = %q, want %q", got, s)
	}
}
