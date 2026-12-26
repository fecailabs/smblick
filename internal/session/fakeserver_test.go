package session

import (
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/fecailabs/smblick/internal/netbios"
	"github.com/fecailabs/smblick/internal/smb2"
)

type fakeConfig struct {
	setupDeny   uint32
	treeStatus  map[string]uint32
	findBuffer  []byte
	challenge   [8]byte
	signingMode uint16
}

type fakeServer struct {
	t          *testing.T
	ln         net.Listener
	cfg        fakeConfig
	mu         sync.Mutex
	stop       chan struct{}
	frames     [][]byte
	setupCount map[net.Conn]int
}

func startFakeServer(t *testing.T, cfg fakeConfig) *fakeServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("fake server listen: %v", err)
	}
	if cfg.challenge == ([8]byte{}) {
		copy(cfg.challenge[:], []byte{0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10})
	}
	if cfg.treeStatus == nil {
		cfg.treeStatus = map[string]uint32{}
	}
	s := &fakeServer{t: t, ln: ln, cfg: cfg, stop: make(chan struct{}), setupCount: map[net.Conn]int{}}
	go s.serve()
	t.Cleanup(func() {
		close(s.stop)
		ln.Close()
	})
	return s
}

func (s *fakeServer) hostPort() (string, int) {
	h, p, err := net.SplitHostPort(s.ln.Addr().String())
	if err != nil {
		s.t.Fatalf("split host port: %v", err)
	}
	var i int
	for _, c := range p {
		if c < '0' || c > '9' {
			s.t.Fatalf("bad port %q", p)
		}
		i = i*10 + int(c-'0')
	}
	return h, i
}

func (s *fakeServer) recorded() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]byte, len(s.frames))
	copy(out, s.frames)
	return out
}

func (s *fakeServer) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(conn)
	}
}

func (s *fakeServer) handle(conn net.Conn) {
	defer conn.Close()
	s.mu.Lock()
	s.setupCount[conn] = 0
	s.mu.Unlock()
	for {
		frame, err := netbios.ReadFrame(conn)
		if err != nil {
			return
		}
		hdr, err := smb2.ParseHeader(frame)
		if err != nil {
			return
		}
		s.mu.Lock()
		s.frames = append(s.frames, frame)
		s.mu.Unlock()
		var resp []byte
		switch hdr.Command {
		case smb2.CommandNegotiate:
			resp = fakeNegotiateResponse(hdr.MessageID, s.cfg.signingMode, fakeChallengeBlob(s.cfg.challenge))
		case smb2.CommandSessionSetup:
			s.mu.Lock()
			s.setupCount[conn]++
			step := s.setupCount[conn]
			s.mu.Unlock()
			if step == 1 {
				resp = fakeSetupResponse(hdr.MessageID, smb2.StatusMoreProcessingRequired, 0, fakeChallengeBlob(s.cfg.challenge))
			} else {
				anon := len(frame) >= 152 && binary.LittleEndian.Uint32(frame[148:152])&0x00000800 != 0
				flags := uint16(0)
				if anon {
					flags = 0x0002
				}
				status := smb2.StatusSuccess
				if s.cfg.setupDeny != 0 {
					status = s.cfg.setupDeny
				}
				resp = fakeSetupResponse(hdr.MessageID, status, flags, nil)
			}
		case smb2.CommandTreeConnect:
			share := treeShare(frame)
			status, ok := s.cfg.treeStatus[share]
			if !ok {
				status = smb2.StatusAccessDenied
			}
			treeID := uint32(0)
			if status == smb2.StatusSuccess {
				treeID = 0x2050
			}
			resp = fakeSimpleResponse(hdr.MessageID, smb2.CommandTreeConnect, status, treeID, 16)
		case smb2.CommandCreate:
			resp = fakeCreateResponse(hdr.MessageID)
		case smb2.CommandFind:
			if s.cfg.findBuffer == nil {
				resp = fakeSimpleResponse(hdr.MessageID, smb2.CommandFind, smb2.StatusNoMoreFiles, 0, 9)
			} else {
				resp = fakeFindResponse(hdr.MessageID, s.cfg.findBuffer)
			}
		default:
			resp = fakeSimpleResponse(hdr.MessageID, hdr.Command, smb2.StatusSuccess, 0, 4)
		}
		if err := netbios.WriteFrame(conn, resp); err != nil {
			return
		}
	}
}

func fakeChallengeBlob(challenge [8]byte) []byte {
	blob := make([]byte, 44)
	copy(blob, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(blob[8:], 2)
	binary.LittleEndian.PutUint32(blob[20:], 0x00000001)
	copy(blob[24:32], challenge[:])
	return blob
}

func smbHeader(cmd uint16, msgID uint64, status uint32, treeID uint32) []byte {
	h := smb2.BuildHeader(cmd, msgID, treeID, 0)
	h[16] = byte(smb2.FlagServerToClient)
	h[17] = 0
	h[18] = 0
	h[19] = 0
	for i := 0; i < 4; i++ {
		h[8+i] = byte(status >> (8 * i))
	}
	h[14] = 1
	h[15] = 0
	return h
}

func fakeNegotiateResponse(msgID uint64, signingMode uint16, blob []byte) []byte {
	h := smbHeader(smb2.CommandNegotiate, msgID, smb2.StatusSuccess, 0)
	st := make([]byte, 64)
	binary.LittleEndian.PutUint16(st[0:], 65)
	binary.LittleEndian.PutUint16(st[2:], signingMode)
	binary.LittleEndian.PutUint16(st[4:], smb2.Dialect202)
	copy(st[8:24], []byte("fakeserverguid00"))
	binary.LittleEndian.PutUint32(st[28:], 65536)
	binary.LittleEndian.PutUint32(st[32:], 65536)
	binary.LittleEndian.PutUint32(st[36:], 65536)
	binary.LittleEndian.PutUint16(st[56:], 128)
	binary.LittleEndian.PutUint16(st[58:], uint16(len(blob)))
	return append(append(h, st...), blob...)
}

func fakeSetupResponse(msgID uint64, status uint32, sessionFlags uint16, blob []byte) []byte {
	h := smbHeader(smb2.CommandSessionSetup, msgID, status, 0)
	st := make([]byte, 10)
	binary.LittleEndian.PutUint16(st[0:], 9)
	binary.LittleEndian.PutUint16(st[2:], sessionFlags)
	binary.LittleEndian.PutUint16(st[6:], 74)
	binary.LittleEndian.PutUint16(st[8:], uint16(len(blob)))
	frame := append(append(h, st...), blob...)
	binary.LittleEndian.PutUint64(frame[40:], 0xAAAA0000BBBB1111)
	return frame
}

func fakeSimpleResponse(msgID uint64, cmd uint16, status uint32, treeID uint32, structSize uint16) []byte {
	h := smbHeader(cmd, msgID, status, treeID)
	st := make([]byte, 4)
	binary.LittleEndian.PutUint16(st[0:], structSize)
	return append(h, st...)
}

func fakeCreateResponse(msgID uint64) []byte {
	h := smbHeader(smb2.CommandCreate, msgID, smb2.StatusSuccess, 0x2050)
	st := make([]byte, 80)
	binary.LittleEndian.PutUint16(st[0:], 34)
	binary.LittleEndian.PutUint32(st[4:], 2)
	binary.LittleEndian.PutUint32(st[56:], 0x10)
	for i := 0; i < 16; i++ {
		st[64+i] = byte(0xA0 + i)
	}
	return append(h, st...)
}

func fakeFindResponse(msgID uint64, buffer []byte) []byte {
	h := smbHeader(smb2.CommandFind, msgID, smb2.StatusSuccess, 0x2050)
	st := make([]byte, 8)
	binary.LittleEndian.PutUint16(st[0:], 9)
	binary.LittleEndian.PutUint16(st[2:], 72)
	binary.LittleEndian.PutUint32(st[4:], uint32(len(buffer)))
	return append(append(h, st...), buffer...)
}

func treeShare(frame []byte) string {
	if len(frame) < smb2.HeaderLen+8 {
		return ""
	}
	off := int(binary.LittleEndian.Uint16(frame[smb2.HeaderLen+4:]))
	length := int(binary.LittleEndian.Uint16(frame[smb2.HeaderLen+6:]))
	if off+length > len(frame) || off < smb2.HeaderLen {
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
