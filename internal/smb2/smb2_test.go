package smb2

import (
	"encoding/hex"
	"testing"
)

func TestBuildHeaderExactBytes(t *testing.T) {
	want := "fe534d4240000000000000000500010000000000000000000700000000000000000000000900000044332211ddccbbaa00000000000000000000000000000000"
	got := hex.EncodeToString(BuildHeader(CommandCreate, 7, 9, 0xAABBCCDD11223344))
	if got != want {
		t.Fatalf("BuildHeader = %s, want %s", got, want)
	}
}

func TestBuildHeaderNegotiateCreditsZero(t *testing.T) {
	h := BuildHeader(CommandNegotiate, 0, 0, 0)
	h[14] = 0
	_, err := ParseHeader(h)
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}
}

func TestParseHeaderCannedBytes(t *testing.T) {
	raw, _ := hex.DecodeString("fe534d4240000000220000c00100010000000000000000002b00000000000000000000000e000000010203040506070800000000000000000000000000000000")
	hdr, err := ParseHeader(raw)
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}
	if hdr.Command != CommandSessionSetup {
		t.Fatalf("command = %#x, want %#x", hdr.Command, CommandSessionSetup)
	}
	if hdr.Status != StatusAccessDenied {
		t.Fatalf("status = %#x, want %#x", hdr.Status, StatusAccessDenied)
	}
	if hdr.MessageID != 43 {
		t.Fatalf("message id = %d, want 43", hdr.MessageID)
	}
	if hdr.TreeID != 14 {
		t.Fatalf("tree id = %d, want 14", hdr.TreeID)
	}
	if hdr.SessionID != 0x0807060504030201 {
		t.Fatalf("session id = %#x, want 0x0807060504030201", hdr.SessionID)
	}
}

func TestParseHeaderBadMagic(t *testing.T) {
	raw := make([]byte, HeaderLen)
	raw[0] = 0xFF
	if _, err := ParseHeader(raw); err == nil {
		t.Fatal("ParseHeader(bad magic) succeeded, want error")
	}
}

func TestParseHeaderTooShort(t *testing.T) {
	if _, err := ParseHeader(make([]byte, 32)); err == nil {
		t.Fatal("ParseHeader(short) succeeded, want error")
	}
}

func TestStatusName(t *testing.T) {
	cases := []struct {
		code uint32
		want string
	}{
		{StatusSuccess, "STATUS_SUCCESS"},
		{StatusAccessDenied, "STATUS_ACCESS_DENIED"},
		{StatusLogonFailure, "STATUS_LOGON_FAILURE"},
		{StatusMoreProcessingRequired, "STATUS_MORE_PROCESSING_REQUIRED"},
		{StatusBadNetworkName, "STATUS_BAD_NETWORK_NAME"},
		{StatusNoMoreFiles, "STATUS_NO_MORE_FILES"},
		{0xDEADBEEF, "0xDEADBEEF"},
	}
	for _, c := range cases {
		if got := StatusName(c.code); got != c.want {
			t.Fatalf("StatusName(%#x) = %s, want %s", c.code, got, c.want)
		}
	}
}

func TestSeverityHelpers(t *testing.T) {
	if IsSuccess(StatusAccessDenied) {
		t.Fatal("IsSuccess(ACCESS_DENIED) = true")
	}
	if !IsSuccess(StatusNoMoreFiles) {
		t.Fatal("IsSuccess(NO_MORE_FILES) = false, want true (warning severity)")
	}
	if !IsError(StatusLogonFailure) {
		t.Fatal("IsError(LOGON_FAILURE) = false")
	}
	if IsError(StatusSuccess) {
		t.Fatal("IsError(SUCCESS) = true")
	}
}
