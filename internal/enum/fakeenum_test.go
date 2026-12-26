package enum

import (
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fecailabs/smblick/internal/netbios"
	"github.com/fecailabs/smblick/internal/output"
	"github.com/fecailabs/smblick/internal/session"
	"github.com/fecailabs/smblick/internal/smb2"
)

type enumFake struct {
	t          *testing.T
	ln         net.Listener
	mu         sync.Mutex
	stop       chan struct{}
	treeOK     map[string]bool
	setupDeny  uint32
	setupSteps map[net.Conn]int
	findBuffer []byte
}

func startEnumFake(t *testing.T, treeOK map[string]bool, setupDeny uint32, findBuffer []byte) *enumFake {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	f := &enumFake{t: t, ln: ln, stop: make(chan struct{}), treeOK: treeOK, setupDeny: setupDeny, setupSteps: map[net.Conn]int{}, findBuffer: findBuffer}
	go f.serve()
	t.Cleanup(func() {
		close(f.stop)
		ln.Close()
	})
	return f
}

func (f *enumFake) options() session.Options {
	host, port, err := net.SplitHostPort(f.ln.Addr().String())
	if err != nil {
		f.t.Fatalf("split: %v", err)
	}
	var p int
	for _, c := range port {
		p = p*10 + int(c-'0')
	}
	return session.Options{Host: host, Port: p, Timeout: 2 * time.Second}
}

func (f *enumFake) serve() {
	for {
		conn, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(conn)
	}
}

func (f *enumFake) handle(conn net.Conn) {
	defer conn.Close()
	f.mu.Lock()
	f.setupSteps[conn] = 0
	f.mu.Unlock()
	for {
		frame, err := netbios.ReadFrame(conn)
		if err != nil {
			return
		}
		hdr, err := smb2.ParseHeader(frame)
		if err != nil {
			return
		}
		var resp []byte
		switch hdr.Command {
		case smb2.CommandNegotiate:
			resp = enumSimple(hdr.MessageID, smb2.CommandNegotiate, smb2.StatusSuccess, 0, 64, func(st []byte) {
				binary.LittleEndian.PutUint16(st[0:], 65)
				binary.LittleEndian.PutUint16(st[4:], smb2.Dialect202)
			})
		case smb2.CommandSessionSetup:
			f.mu.Lock()
			f.setupSteps[conn]++
			step := f.setupSteps[conn]
			f.mu.Unlock()
			if step == 1 {
				resp = enumBlobResponse(hdr.MessageID, smb2.StatusMoreProcessingRequired, 0, enumChallengeBlob())
			} else {
				flags := uint16(0x0002)
				resp = enumBlobResponse(hdr.MessageID, f.setupDenyFor(), flags, nil)
			}
		case smb2.CommandTreeConnect:
			share := enumShare(frame)
			status := smb2.StatusAccessDenied
			if f.treeOK[share] {
				status = smb2.StatusSuccess
			}
			resp = enumSimple(hdr.MessageID, smb2.CommandTreeConnect, status, 0x3344, 16, nil)
		case smb2.CommandCreate:
			resp = enumSimple(hdr.MessageID, smb2.CommandCreate, smb2.StatusSuccess, 0x3344, 80, func(st []byte) {
				for i := 0; i < 16; i++ {
					st[64+i] = byte(0x30 + i)
				}
			})
		case smb2.CommandFind:
			if f.findBuffer == nil {
				resp = enumSimple(hdr.MessageID, smb2.CommandFind, smb2.StatusNoMoreFiles, 0x3344, 9, nil)
			} else {
				h := enumHeader(smb2.CommandFind, hdr.MessageID, smb2.StatusSuccess, 0x3344)
				st := make([]byte, 8)
				binary.LittleEndian.PutUint16(st[0:], 9)
				binary.LittleEndian.PutUint16(st[2:], 72)
				binary.LittleEndian.PutUint32(st[4:], uint32(len(f.findBuffer)))
				resp = append(append(h, st...), f.findBuffer...)
			}
		default:
			resp = enumSimple(hdr.MessageID, hdr.Command, smb2.StatusSuccess, 0x3344, 4, nil)
		}
		if err := netbios.WriteFrame(conn, resp); err != nil {
			return
		}
	}
}

func (f *enumFake) setupDenyFor() uint32 {
	if f.setupDeny != 0 {
		return f.setupDeny
	}
	return smb2.StatusSuccess
}

func enumHeader(cmd uint16, msgID uint64, status uint32, treeID uint32) []byte {
	h := smb2.BuildHeader(cmd, msgID, treeID, 0)
	h[16] = 0x01
	h[8] = byte(status)
	h[9] = byte(status >> 8)
	h[10] = byte(status >> 16)
	h[11] = byte(status >> 24)
	binary.LittleEndian.PutUint64(h[40:], 0x7777)
	return h
}

func enumSimple(msgID uint64, cmd uint16, status uint32, treeID uint32, structLen int, fill func([]byte)) []byte {
	h := enumHeader(cmd, msgID, status, treeID)
	st := make([]byte, structLen)
	if fill != nil {
		fill(st)
	} else {
		binary.LittleEndian.PutUint16(st[0:], uint16(structLen))
	}
	return append(h, st...)
}

func enumBlobResponse(msgID uint64, status uint32, sessionFlags uint16, blob []byte) []byte {
	h := enumHeader(smb2.CommandSessionSetup, msgID, status, 0)
	st := make([]byte, 10)
	binary.LittleEndian.PutUint16(st[0:], 9)
	binary.LittleEndian.PutUint16(st[2:], sessionFlags)
	binary.LittleEndian.PutUint16(st[6:], 74)
	binary.LittleEndian.PutUint16(st[8:], uint16(len(blob)))
	return append(append(h, st...), blob...)
}

func enumChallengeBlob() []byte {
	blob := make([]byte, 44)
	copy(blob, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(blob[8:], 2)
	binary.LittleEndian.PutUint32(blob[20:], 0x00000001)
	copy(blob[24:32], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	return blob
}

func enumShare(frame []byte) string {
	off := int(binary.LittleEndian.Uint16(frame[smb2.HeaderLen+4:]))
	length := int(binary.LittleEndian.Uint16(frame[smb2.HeaderLen+6:]))
	if off+length > len(frame) {
		return ""
	}
	raw := frame[off : off+length]
	var sb strings.Builder
	for i := 0; i+1 < len(raw); i += 2 {
		sb.WriteRune(rune(uint16(raw[i]) | uint16(raw[i+1])<<8))
	}
	parts := strings.Split(sb.String(), "\\")
	return parts[len(parts)-1]
}

func TestProbeSharesEndToEnd(t *testing.T) {
	fake := startEnumFake(t, map[string]bool{"IPC$": true, "C$": true}, 0, nil)
	opts := fake.options()
	got := ProbeShares(opts, []string{"IPC$", "ADMIN$", "C$"}, 2)
	want := []output.ShareProbe{
		{Share: "IPC$", Verdict: "access", Status: "STATUS_SUCCESS"},
		{Share: "ADMIN$", Verdict: "denied", Status: "STATUS_ACCESS_DENIED"},
		{Share: "C$", Verdict: "access", Status: "STATUS_SUCCESS"},
	}
	if len(got) != 3 {
		t.Fatalf("results = %d, want 3", len(got))
	}
	for i, w := range want {
		if got[i] != w {
			t.Fatalf("result[%d] = %+v, want %+v", i, got[i], w)
		}
	}
}

func TestProbeSharesDeniedSetup(t *testing.T) {
	fake := startEnumFake(t, map[string]bool{}, smb2.StatusLogonFailure, nil)
	got := ProbeShares(fake.options(), []string{"IPC$", "C$"}, 4)
	for _, r := range got {
		if r.Verdict != "error" {
			t.Fatalf("share %s verdict = %s, want error", r.Share, r.Verdict)
		}
	}
}

func TestProbeSharesSingleWorkerOrder(t *testing.T) {
	fake := startEnumFake(t, map[string]bool{"data": true}, 0, nil)
	got := ProbeShares(fake.options(), []string{"data", "public", "backup"}, 1)
	wantVerdicts := []string{"access", "denied", "denied"}
	for i, want := range wantVerdicts {
		if got[i].Verdict != want {
			t.Fatalf("result[%d] verdict = %s, want %s", i, got[i].Verdict, want)
		}
	}
}

func TestListDirectoryEndToEnd(t *testing.T) {
	fix := hexB(t, "52000000000000000000000000000000000000000000000000000000000000000000000000000000d204000000000000d20400000000000020000000120000006e006f007400650073002e007400780074000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000e0000007200650070006f00720074007300")
	fake := startEnumFake(t, map[string]bool{"C$": true}, 0, fix)
	res, err := ListDirectory(fake.options(), "C$", "Users")
	if err != nil {
		t.Fatalf("ListDirectory: %v", err)
	}
	if res.Count != 2 || len(res.Entries) != 2 {
		t.Fatalf("count = %d, want 2", res.Count)
	}
	if res.Entries[0].Name != "notes.txt" || res.Entries[0].Dir || res.Entries[0].Size != 1234 {
		t.Fatalf("entry0 = %+v", res.Entries[0])
	}
	if res.Entries[1].Name != "reports" || !res.Entries[1].Dir {
		t.Fatalf("entry1 = %+v", res.Entries[1])
	}
	if res.Capped {
		t.Fatal("capped = true, want false")
	}
}

func TestListDirectoryEmptyPage(t *testing.T) {
	fake := startEnumFake(t, map[string]bool{"C$": true}, 0, nil)
	res, err := ListDirectory(fake.options(), "C$", "")
	if err != nil {
		t.Fatalf("ListDirectory: %v", err)
	}
	if res.Count != 0 || len(res.Entries) != 0 {
		t.Fatalf("count = %d, want 0", res.Count)
	}
}

func TestListDirectoryDeniedSetup(t *testing.T) {
	fake := startEnumFake(t, map[string]bool{}, smb2.StatusAccessDenied, nil)
	_, err := ListDirectory(fake.options(), "C$", "Users")
	if err == nil {
		t.Fatal("ListDirectory with denied setup succeeded, want error")
	}
}

func TestListDirectoryShareDenied(t *testing.T) {
	fake := startEnumFake(t, map[string]bool{}, 0, nil)
	_, err := ListDirectory(fake.options(), "C$", "Users")
	smbErr, ok := err.(*session.SMBError)
	if !ok || smbErr.Status != smb2.StatusAccessDenied {
		t.Fatalf("error = %v, want tree connect ACCESS_DENIED", err)
	}
}
