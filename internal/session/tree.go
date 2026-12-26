package session

import (
	"encoding/binary"
	"fmt"

	"github.com/fecailabs/smblick/internal/ntlm"
	"github.com/fecailabs/smblick/internal/smb2"
)

const (
	fileListDirectory    = 0x00000001
	fileReadEA           = 0x00000008
	fileReadAttributes   = 0x00000080
	shareAll             = 0x00000007
	fileOpen             = 0x00000001
	fileDirectoryFile    = 0x00000001
	impersonationLevel   = 0x00000002
	findDirectoryInfo    = 0x0001
	defaultFindMaxOutput = 0x10000
)

func treeConnectRequest(path string) []byte {
	p := ntlm.EncodeUTF16LE(path)
	body := make([]byte, 8)
	binary.LittleEndian.PutUint16(body[0:], 9)
	binary.LittleEndian.PutUint16(body[4:], 72)
	binary.LittleEndian.PutUint16(body[6:], uint16(len(p)))
	return append(body, p...)
}

func (c *Conn) TreeConnect(share string) error {
	path := "\\\\" + c.opts.Host + "\\" + share
	hdr, _, err := c.sendRecv(smb2.CommandTreeConnect, treeConnectRequest(path))
	if err != nil {
		return err
	}
	if hdr.Status != smb2.StatusSuccess {
		return newSMBError("tree connect "+share, hdr.Status)
	}
	c.treeID = hdr.TreeID
	return nil
}

func (c *Conn) TreeDisconnect() {
	if c.treeID == 0 {
		return
	}
	body := make([]byte, 4)
	binary.LittleEndian.PutUint16(body[0:], 4)
	c.sendRecv(smb2.CommandTreeDisconnect, body)
	c.treeID = 0
}

func createDirectoryRequest(name string) []byte {
	n := ntlm.EncodeUTF16LE(name)
	body := make([]byte, 56)
	binary.LittleEndian.PutUint16(body[0:], 57)
	binary.LittleEndian.PutUint32(body[4:], impersonationLevel)
	desired := uint32(fileListDirectory | fileReadEA | fileReadAttributes)
	binary.LittleEndian.PutUint32(body[24:], desired)
	binary.LittleEndian.PutUint32(body[28:], 0)
	binary.LittleEndian.PutUint32(body[32:], shareAll)
	binary.LittleEndian.PutUint32(body[36:], fileOpen)
	binary.LittleEndian.PutUint32(body[40:], fileDirectoryFile)
	binary.LittleEndian.PutUint16(body[44:], 120)
	binary.LittleEndian.PutUint16(body[46:], uint16(len(n)))
	return append(append(body, n...), 0x00, 0x00)
}

func (c *Conn) OpenDirectory(name string) ([16]byte, error) {
	var fileID [16]byte
	hdr, resp, err := c.sendRecv(smb2.CommandCreate, createDirectoryRequest(name))
	if err != nil {
		return fileID, err
	}
	if hdr.Status != smb2.StatusSuccess {
		return fileID, newSMBError("open directory "+name, hdr.Status)
	}
	if len(resp) < smb2.HeaderLen+80 {
		return fileID, fmt.Errorf("session: create response truncated")
	}
	copy(fileID[:], resp[smb2.HeaderLen+64:smb2.HeaderLen+80])
	return fileID, nil
}

func findRequest(fileID [16]byte, maxOutput uint32) []byte {
	body := make([]byte, 32)
	binary.LittleEndian.PutUint16(body[0:], 33)
	body[2] = findDirectoryInfo
	binary.LittleEndian.PutUint32(body[4:], 0)
	copy(body[8:24], fileID[:])
	binary.LittleEndian.PutUint32(body[28:], maxOutput)
	return body
}

func (c *Conn) FindFirstPage(fileID [16]byte) ([]byte, error) {
	hdr, resp, err := c.sendRecv(smb2.CommandFind, findRequest(fileID, defaultFindMaxOutput))
	if err != nil {
		return nil, err
	}
	if hdr.Status == smb2.StatusNoMoreFiles || hdr.Status == smb2.StatusNoMoreMatches {
		return nil, nil
	}
	if hdr.Status != smb2.StatusSuccess {
		return nil, newSMBError("find", hdr.Status)
	}
	if len(resp) < smb2.HeaderLen+8 {
		return nil, fmt.Errorf("session: find response truncated")
	}
	outOff := int(binary.LittleEndian.Uint16(resp[smb2.HeaderLen+2:]))
	outLen := int(binary.LittleEndian.Uint32(resp[smb2.HeaderLen+4:]))
	if outOff+outLen > len(resp) {
		return nil, fmt.Errorf("session: find output buffer out of range")
	}
	return resp[outOff : outOff+outLen], nil
}

func closeRequest(fileID [16]byte) []byte {
	body := make([]byte, 24)
	binary.LittleEndian.PutUint16(body[0:], 24)
	copy(body[8:24], fileID[:])
	return body
}

func (c *Conn) CloseFile(fileID [16]byte) {
	c.sendRecv(smb2.CommandClose, closeRequest(fileID))
}

func (c *Conn) Logoff() {
	body := make([]byte, 4)
	binary.LittleEndian.PutUint16(body[0:], 4)
	c.sendRecv(smb2.CommandLogoff, body)
	c.sessionID = 0
}
