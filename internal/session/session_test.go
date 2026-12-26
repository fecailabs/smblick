package session

import (
	"encoding/binary"
	"encoding/hex"
	"reflect"
	"testing"
	"time"

	"github.com/fecailabs/smblick/internal/ntlm"
	"github.com/fecailabs/smblick/internal/smb2"
)

func optsFor(srv *fakeServer) Options {
	host, port := srv.hostPort()
	return Options{Host: host, Port: port, Timeout: 2 * time.Second}
}

func TestNullCheckAcceptedEndToEnd(t *testing.T) {
	srv := startFakeServer(t, fakeConfig{treeStatus: map[string]uint32{}})
	result, neg, err := NullCheck(optsFor(srv))
	if err != nil {
		t.Fatalf("NullCheck: %v", err)
	}
	if !result.Accepted {
		t.Fatalf("verdict = denied, want accepted (status %s)", smb2.StatusName(result.Status))
	}
	if !result.NullSession {
		t.Fatal("null session flag = false, want true")
	}
	if neg.Dialect != smb2.Dialect202 {
		t.Fatalf("dialect = %s, want 2.0.2", smb2.DialectString(neg.Dialect))
	}
}

func TestNullCheckDeniedLogonFailure(t *testing.T) {
	srv := startFakeServer(t, fakeConfig{setupDeny: smb2.StatusLogonFailure})
	result, _, err := NullCheck(optsFor(srv))
	if err != nil {
		t.Fatalf("NullCheck: %v", err)
	}
	if result.Accepted {
		t.Fatal("verdict = accepted, want denied")
	}
	if result.Status != smb2.StatusLogonFailure {
		t.Fatalf("status = %s, want STATUS_LOGON_FAILURE", smb2.StatusName(result.Status))
	}
}

func TestNullCheckAccessDenied(t *testing.T) {
	srv := startFakeServer(t, fakeConfig{setupDeny: smb2.StatusAccessDenied})
	result, _, err := NullCheck(optsFor(srv))
	if err != nil {
		t.Fatalf("NullCheck: %v", err)
	}
	if result.Accepted {
		t.Fatal("verdict = accepted, want denied")
	}
	if result.Status != smb2.StatusAccessDenied {
		t.Fatalf("status = %s, want STATUS_ACCESS_DENIED", smb2.StatusName(result.Status))
	}
}

func TestNegotiateWireRequest(t *testing.T) {
	srv := startFakeServer(t, fakeConfig{})
	if _, _, err := NullCheck(optsFor(srv)); err != nil {
		t.Fatalf("NullCheck: %v", err)
	}
	frames := srv.recorded()
	if len(frames) < 2 {
		t.Fatalf("recorded frames = %d, want at least 2", len(frames))
	}
	neg := frames[0]
	hdr, err := smb2.ParseHeader(neg)
	if err != nil {
		t.Fatalf("parse negotiate: %v", err)
	}
	if hdr.Command != smb2.CommandNegotiate {
		t.Fatalf("command = %#x, want negotiate", hdr.Command)
	}
	if hdr.MessageID != 0 {
		t.Fatalf("message id = %d, want 0", hdr.MessageID)
	}
	if binary.LittleEndian.Uint16(neg[smb2.HeaderLen:]) != 36 {
		t.Fatalf("negotiate structure size = %d, want 36", binary.LittleEndian.Uint16(neg[smb2.HeaderLen:]))
	}
	if binary.LittleEndian.Uint16(neg[smb2.HeaderLen+34:]) != smb2.Dialect202 {
		t.Fatalf("dialect = %#x, want 0x0202", binary.LittleEndian.Uint16(neg[smb2.HeaderLen+34:]))
	}
}

func TestSetupCarriesNTLMNegotiate(t *testing.T) {
	srv := startFakeServer(t, fakeConfig{})
	if _, _, err := NullCheck(optsFor(srv)); err != nil {
		t.Fatalf("NullCheck: %v", err)
	}
	frames := srv.recorded()
	setup := frames[1]
	if binary.LittleEndian.Uint16(setup[smb2.HeaderLen:]) != 88 {
		t.Fatalf("setup structure size = %d, want 88", binary.LittleEndian.Uint16(setup[smb2.HeaderLen:]))
	}
	if binary.LittleEndian.Uint16(setup[smb2.HeaderLen+12:]) != 88 {
		t.Fatalf("security buffer offset = %d, want 88", binary.LittleEndian.Uint16(setup[smb2.HeaderLen+12:]))
	}
	blob := setup[88:120]
	if string(blob[0:8]) != "NTLMSSP\x00" {
		t.Fatalf("blob signature = %q, want NTLMSSP", blob[0:8])
	}
	if binary.LittleEndian.Uint32(blob[8:]) != 1 {
		t.Fatalf("blob type = %d, want 1", binary.LittleEndian.Uint32(blob[8:]))
	}
}

func TestTreeConnectFlow(t *testing.T) {
	srv := startFakeServer(t, fakeConfig{treeStatus: map[string]uint32{
		"IPC$":  smb2.StatusSuccess,
		"stuff": smb2.StatusBadNetworkName,
	}})
	c, err := Dial(optsFor(srv))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Disconnect()
	if err := c.Negotiate(); err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	result, err := c.Setup()
	if err != nil || !result.Accepted {
		t.Fatalf("setup accepted=%v err=%v", result.Accepted, err)
	}
	if err := c.TreeConnect("IPC$"); err != nil {
		t.Fatalf("tree connect IPC$: %v", err)
	}
	if c.treeID != 0x2050 {
		t.Fatalf("tree id = %#x, want 0x2050", c.treeID)
	}
	err = c.TreeConnect("ADMIN$")
	smbErr, ok := err.(*SMBError)
	if !ok {
		t.Fatalf("tree connect ADMIN$ error type %T, want *SMBError", err)
	}
	if smbErr.Status != smb2.StatusAccessDenied {
		t.Fatalf("ADMIN$ status = %s, want ACCESS_DENIED", smb2.StatusName(smbErr.Status))
	}
	err = c.TreeConnect("stuff")
	if smbErr, ok := err.(*SMBError); !ok || smbErr.Status != smb2.StatusBadNetworkName {
		t.Fatalf("stuff error = %v, want BAD_NETWORK_NAME", err)
	}
}

func TestOpenDirectoryAndFindPage(t *testing.T) {
	buffer := buildFindFixture([]string{"notes.txt", "reports"})
	srv := startFakeServer(t, fakeConfig{treeStatus: map[string]uint32{"C$": smb2.StatusSuccess}, findBuffer: buffer})
	c, err := Dial(optsFor(srv))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Disconnect()
	if err := c.Negotiate(); err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if result, err := c.Setup(); err != nil || !result.Accepted {
		t.Fatalf("setup accepted=%v err=%v", result.Accepted, err)
	}
	if err := c.TreeConnect("C$"); err != nil {
		t.Fatalf("tree connect: %v", err)
	}
	fileID, err := c.OpenDirectory("Users")
	if err != nil {
		t.Fatalf("open directory: %v", err)
	}
	wantID := [16]byte{0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF}
	if fileID != wantID {
		t.Fatalf("file id = %x, want %x", fileID, wantID)
	}
	page, err := c.FindFirstPage(fileID)
	if err != nil {
		t.Fatalf("find first page: %v", err)
	}
	if !reflect.DeepEqual(page, buffer) {
		t.Fatalf("find page = %x, want fixture %x", page, buffer)
	}
	c.CloseFile(fileID)
}

func TestFindWithoutEntries(t *testing.T) {
	srv := startFakeServer(t, fakeConfig{})
	c, err := Dial(optsFor(srv))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Disconnect()
	if err := c.Negotiate(); err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if _, err := c.Setup(); err != nil {
		t.Fatalf("setup: %v", err)
	}
	var fileID [16]byte
	page, err := c.FindFirstPage(fileID)
	if err != nil {
		t.Fatalf("find: %v", err)
	}
	if page != nil {
		t.Fatalf("find page = %x, want nil", page)
	}
}

func buildFindFixture(names []string) []byte {
	var out []byte
	for _, name := range names {
		entry := make([]byte, 64)
		encoded := ntlm.EncodeUTF16LE(name)
		ne := 64 + len(encoded)
		binary.LittleEndian.PutUint32(entry[0:], uint32(ne))
		binary.LittleEndian.PutUint32(entry[32:], 0x10)
		binary.LittleEndian.PutUint32(entry[60:], uint32(len(encoded)))
		out = append(out, entry...)
		for i := 0; i+1 < len(encoded); i += 2 {
			out = append(out, encoded[i], encoded[i+1])
		}
	}
	return out
}

func TestSetupRequestExactBytes(t *testing.T) {
	want := "5800000000000000000000005800200000000000000000004e544c4d53535000010000000702082000000000200000000000000020000000"
	got := hex.EncodeToString(setupRequest(ntlm.NegotiateMessage()))
	if got != want {
		t.Fatalf("setup request = %s, want %s", got, want)
	}
}

func TestTreeConnectRequestExactBytes(t *testing.T) {
	want := "09000000480016005c005c0068006f0073007400300035005c0043002400"
	got := hex.EncodeToString(treeConnectRequest(`\\host05\C$`))
	if got != want {
		t.Fatalf("tree connect request = %s, want %s", got, want)
	}
}

func TestCreateRequestExactBytes(t *testing.T) {
	want := "390000000200000000000000000000000000000000000000890000000000000007000000010000000100000078000a000000000000000000550073006500720073000000"
	got := hex.EncodeToString(createDirectoryRequest("Users"))
	if got != want {
		t.Fatalf("create request = %s, want %s", got, want)
	}
}

func TestFindRequestExactBytes(t *testing.T) {
	want := "21000100000000000102030405060708090a0b0c0d0e0f100000000000000100"
	var fileID [16]byte
	for i := range fileID {
		fileID[i] = byte(i + 1)
	}
	got := hex.EncodeToString(findRequest(fileID, 65536))
	if got != want {
		t.Fatalf("find request = %s, want %s", got, want)
	}
}

func TestDialRefused(t *testing.T) {
	_, err := Dial(Options{Host: "127.0.0.1", Port: 1, Timeout: 2 * time.Second})
	if err == nil {
		t.Fatal("dial refused port succeeded, want error")
	}
}
