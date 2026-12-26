package session

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/fecailabs/smblick/internal/netbios"
	"github.com/fecailabs/smblick/internal/ntlm"
	"github.com/fecailabs/smblick/internal/smb2"
)

const (
	defaultWorkstation = netbios.DefaultCalling
	nullSessionFlag    = 0x0002
	guestSessionFlag   = 0x0001
)

type Options struct {
	Host     string
	Port     int
	Timeout  time.Duration
	Domain   string
	User     string
	Password string
}

type SMBError struct {
	Op     string
	Status uint32
}

func (e *SMBError) Error() string {
	return fmt.Sprintf("%s: %s", e.Op, smb2.StatusName(e.Status))
}

func newSMBError(op string, status uint32) *SMBError {
	return &SMBError{Op: op, Status: status}
}

type Conn struct {
	conn       net.Conn
	opts       Options
	nextID     uint64
	sessionID  uint64
	treeID     uint32
	GUID       [16]byte
	Negotiated *smb2.Negotiated
}

func Dial(opts Options) (*Conn, error) {
	if opts.Port == 0 {
		opts.Port = 445
	}
	if opts.Timeout == 0 {
		opts.Timeout = 10 * time.Second
	}
	addr := net.JoinHostPort(opts.Host, strconv.Itoa(opts.Port))
	nc, err := net.DialTimeout("tcp", addr, opts.Timeout)
	if err != nil {
		return nil, err
	}
	c := &Conn{conn: nc, opts: opts}
	c.cryptRandGUID()
	if opts.Port == 139 {
		if err := c.netBIOSSessionRequest(); err != nil {
			nc.Close()
			return nil, err
		}
	}
	return c, nil
}

func (c *Conn) cryptRandGUID() {
	if _, err := rand.Read(c.GUID[:]); err != nil {
		for i := range c.GUID {
			c.GUID[i] = byte(i * 7)
		}
	}
}

func (c *Conn) cryptRand() []byte {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		for i := range b {
			b[i] = byte(i * 13)
		}
	}
	return b
}

func (c *Conn) netBIOSSessionRequest() error {
	req := netbios.SessionRequest(netbios.DefaultCalled, defaultWorkstation)
	if _, err := c.conn.Write(req); err != nil {
		return err
	}
	return netbios.SessionEstablish(c.conn)
}

func (c *Conn) Close() error {
	return c.conn.Close()
}

func (c *Conn) Disconnect() {
	c.TreeDisconnect()
	c.Logoff()
	c.Close()
}

func (c *Conn) deadline() time.Time {
	return time.Now().Add(c.opts.Timeout)
}

func (c *Conn) sendRecv(cmd uint16, payload []byte) (smb2.Header, []byte, error) {
	hdr := smb2.BuildHeader(cmd, c.nextID, c.treeID, c.sessionID)
	c.nextID++
	if cmd == smb2.CommandNegotiate {
		hdr[14] = 0
		hdr[15] = 0
	}
	frame := append(hdr, payload...)
	if err := c.conn.SetDeadline(c.deadline()); err != nil {
		return smb2.Header{}, nil, err
	}
	if err := netbios.WriteFrame(c.conn, frame); err != nil {
		return smb2.Header{}, nil, err
	}
	resp, err := netbios.ReadFrame(c.conn)
	if err != nil {
		return smb2.Header{}, nil, err
	}
	rhdr, err := smb2.ParseHeader(resp)
	if err != nil {
		return smb2.Header{}, nil, err
	}
	return rhdr, resp, nil
}

func (c *Conn) Negotiate() error {
	hdr, resp, err := c.sendRecv(smb2.CommandNegotiate, smb2.NegotiateRequest(c.GUID)[smb2.HeaderLen:])
	if err != nil {
		return err
	}
	if hdr.Status != smb2.StatusSuccess {
		return newSMBError("negotiate", hdr.Status)
	}
	n, err := smb2.ParseNegotiateResponse(resp)
	if err != nil {
		return err
	}
	c.Negotiated = n
	return nil
}

type SetupResult struct {
	Accepted    bool
	Status      uint32
	Guest       bool
	NullSession bool
	Anonymous   bool
}

func Anonymous(opts Options) bool {
	return opts.User == "" && opts.Password == ""
}

func setupRequest(blob []byte) []byte {
	body := make([]byte, 24)
	binary.LittleEndian.PutUint16(body[0:], 88)
	binary.LittleEndian.PutUint16(body[12:], 88)
	binary.LittleEndian.PutUint16(body[14:], uint16(len(blob)))
	return append(body, blob...)
}

func (c *Conn) Setup() (SetupResult, error) {
	var result SetupResult
	result.Anonymous = Anonymous(c.opts)
	hdr, resp, err := c.sendRecv(smb2.CommandSessionSetup, setupRequest(ntlm.NegotiateMessage()))
	if err != nil {
		return result, err
	}
	if hdr.Status == smb2.StatusSuccess {
		result.Accepted = true
		result.Status = hdr.Status
		c.sessionID = hdr.SessionID
		result.Guest, result.NullSession = parseSessionFlags(resp)
		return result, nil
	}
	if hdr.Status != smb2.StatusMoreProcessingRequired {
		result.Status = hdr.Status
		return result, nil
	}
	chal, err := setupChallenge(resp)
	if err != nil {
		return result, err
	}
	var blob []byte
	if result.Anonymous {
		blob = ntlm.AnonymousAuthenticate()
	} else {
		blob = c.v2Authenticate(chal)
	}
	hdr2, resp2, err := c.sendRecv(smb2.CommandSessionSetup, setupRequest(blob))
	if err != nil {
		return result, err
	}
	result.Status = hdr2.Status
	if hdr2.Status == smb2.StatusSuccess {
		result.Accepted = true
		c.sessionID = hdr2.SessionID
		result.Guest, result.NullSession = parseSessionFlags(resp2)
	}
	return result, nil
}

func (c *Conn) v2Authenticate(chal *ntlm.Challenge) []byte {
	var clientTime [8]byte
	now := uint64(time.Now().Unix() + 11644473600)
	filetime := now * 10000000
	binary.LittleEndian.PutUint64(clientTime[:], filetime)
	var clientNonce [8]byte
	copy(clientNonce[:], c.cryptRand())
	creds := ntlm.Credentials{
		Domain:      c.opts.Domain,
		User:        c.opts.User,
		Password:    c.opts.Password,
		Workstation: defaultWorkstation,
	}
	return ntlm.AuthenticateV2(creds, chal.ServerChallenge, chal.TargetInfo, clientTime, clientNonce)
}

func parseSessionFlags(resp []byte) (bool, bool) {
	if len(resp) < smb2.HeaderLen+4 {
		return false, false
	}
	flags := binary.LittleEndian.Uint16(resp[smb2.HeaderLen+2:])
	return flags&guestSessionFlag != 0, flags&nullSessionFlag != 0
}

func setupChallenge(resp []byte) (*ntlm.Challenge, error) {
	if len(resp) < smb2.HeaderLen+10 {
		return nil, fmt.Errorf("session: setup response truncated")
	}
	off := int(binary.LittleEndian.Uint16(resp[smb2.HeaderLen+6:]))
	length := int(binary.LittleEndian.Uint16(resp[smb2.HeaderLen+8:]))
	if off+length > len(resp) {
		return nil, fmt.Errorf("session: setup security blob out of range")
	}
	return ntlm.ParseChallenge(resp[off : off+length])
}

func NullCheck(opts Options) (SetupResult, *smb2.Negotiated, error) {
	c, err := Dial(opts)
	if err != nil {
		return SetupResult{}, nil, err
	}
	defer c.Disconnect()
	if err := c.Negotiate(); err != nil {
		return SetupResult{}, nil, err
	}
	result, err := c.Setup()
	return result, c.Negotiated, err
}
