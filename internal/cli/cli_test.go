package cli

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/fecailabs/smblick/internal/netbios"
	"github.com/fecailabs/smblick/internal/smb2"
)

type cliFake struct {
	ln net.Listener
}

func startCLIFake(t *testing.T) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	f := &cliFake{ln: ln}
	go f.serve()
	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	var p int
	for _, c := range port {
		p = p*10 + int(c-'0')
	}
	return host, p
}

func (f *cliFake) serve() {
	for {
		conn, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(conn)
	}
}

func (f *cliFake) handle(conn net.Conn) {
	defer conn.Close()
	steps := 0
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
			resp = cliResp(hdr.MessageID, smb2.CommandNegotiate, smb2.StatusSuccess, 0, 0, 64, func(st []byte) {
				binary.LittleEndian.PutUint16(st[0:], 65)
				binary.LittleEndian.PutUint16(st[4:], smb2.Dialect202)
			}, nil)
		case smb2.CommandSessionSetup:
			steps++
			if steps == 1 {
				resp = cliResp(hdr.MessageID, smb2.CommandSessionSetup, smb2.StatusMoreProcessingRequired, 0, 0, 10, func(st []byte) {
					binary.LittleEndian.PutUint16(st[0:], 9)
					binary.LittleEndian.PutUint16(st[6:], 74)
					binary.LittleEndian.PutUint16(st[8:], 44)
				}, cliChallenge())
			} else {
				resp = cliResp(hdr.MessageID, smb2.CommandSessionSetup, smb2.StatusSuccess, 0, 0, 10, func(st []byte) {
					binary.LittleEndian.PutUint16(st[0:], 9)
					binary.LittleEndian.PutUint16(st[2:], 0x0002)
				}, nil)
			}
		default:
			resp = cliResp(hdr.MessageID, hdr.Command, smb2.StatusSuccess, 0, 0, 4, nil, nil)
		}
		if err := netbios.WriteFrame(conn, resp); err != nil {
			return
		}
	}
}

func cliChallenge() []byte {
	blob := make([]byte, 44)
	copy(blob, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(blob[8:], 2)
	copy(blob[24:32], []byte{9, 8, 7, 6, 5, 4, 3, 2})
	return blob
}

func cliResp(msgID uint64, cmd uint16, status uint32, treeID uint32, sessionID uint64, structLen int, fill func([]byte), blob []byte) []byte {
	h := smb2.BuildHeader(cmd, msgID, treeID, sessionID)
	h[16] = 0x01
	for i := 0; i < 4; i++ {
		h[8+i] = byte(status >> (8 * i))
	}
	for i := 0; i < 8; i++ {
		h[40+i] = byte(0xBB >> (8 * i))
	}
	st := make([]byte, structLen)
	if fill != nil {
		fill(st)
	} else {
		binary.LittleEndian.PutUint16(st[0:], uint16(structLen))
	}
	return append(append(h, st...), blob...)
}

func TestRunMissingHost(t *testing.T) {
	for _, mode := range []string{"nullcheck", "shares", "list"} {
		var out, errW bytes.Buffer
		code := Run([]string{mode}, &out, &errW)
		if code != exitUsage {
			t.Fatalf("Run(%s without host) = %d, want %d", mode, code, exitUsage)
		}
		if !strings.Contains(errW.String(), "missing --host") {
			t.Fatalf("stderr = %q, want missing --host", errW.String())
		}
	}
}

func TestRunUnknownMode(t *testing.T) {
	var out, errW bytes.Buffer
	if code := Run([]string{"scan"}, &out, &errW); code != exitUsage {
		t.Fatalf("Run(unknown mode) = %d, want %d", code, exitUsage)
	}
	if !strings.Contains(errW.String(), "unknown mode") {
		t.Fatalf("stderr = %q, want unknown mode", errW.String())
	}
}

func TestRunNoArgs(t *testing.T) {
	var out, errW bytes.Buffer
	if code := Run(nil, &out, &errW); code != exitUsage {
		t.Fatalf("Run(nil) = %d, want %d", code, exitUsage)
	}
	if !strings.Contains(errW.String(), "usage: smblick") {
		t.Fatalf("stderr = %q, want usage", errW.String())
	}
}

func TestRunVersion(t *testing.T) {
	for _, args := range [][]string{{"nullcheck", "-version"}, {"nullcheck", "--version"}, {"-version"}, {"--version"}} {
		var out, errW bytes.Buffer
		if code := Run(args, &out, &errW); code != exitOK {
			t.Fatalf("Run(%v) = %d, want 0", args, code)
		}
		if strings.TrimSpace(out.String()) != "smblick 0.1.0" {
			t.Fatalf("stdout = %q, want version", out.String())
		}
	}
}

func TestRunBadPort(t *testing.T) {
	var out, errW bytes.Buffer
	code := Run([]string{"nullcheck", "--host", "h", "--port", "70000"}, &out, &errW)
	if code != exitUsage {
		t.Fatalf("Run(bad port) = %d, want %d", code, exitUsage)
	}
}

func TestRunListNeedsShare(t *testing.T) {
	var out, errW bytes.Buffer
	code := Run([]string{"list", "--host", "h"}, &out, &errW)
	if code != exitUsage {
		t.Fatalf("Run(list without share) = %d, want %d", code, exitUsage)
	}
	if !strings.Contains(errW.String(), "-s SHARE") {
		t.Fatalf("stderr = %q, want share hint", errW.String())
	}
}

func TestNullcheckJSONEndToEnd(t *testing.T) {
	host, port := startCLIFake(t)
	var out, errW bytes.Buffer
	args := []string{"nullcheck", "--host", host, "--port", itoa(port), "--json"}
	if code := Run(args, &out, &errW); code != exitOK {
		t.Fatalf("Run(nullcheck) = %d, stderr %s", code, errW.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("json decode: %v (%s)", err, out.String())
	}
	if parsed["mode"] != "nullcheck" || parsed["verdict"] != "accepted" || parsed["dialect"] != "2.0.2" {
		t.Fatalf("json = %v, want nullcheck accepted 2.0.2", parsed)
	}
	if parsed["null_session"] != true || parsed["auth"] != "anonymous" {
		t.Fatalf("json = %v, want null session anonymous", parsed)
	}
	if parsed["status"] != "STATUS_SUCCESS" || parsed["host"] != host {
		t.Fatalf("json = %v, want success for host", parsed)
	}
}

func TestNullcheckJSONWithCreds(t *testing.T) {
	host, port := startCLIFake(t)
	var out, errW bytes.Buffer
	args := []string{"nullcheck", "--host", host, "--port", itoa(port), "--json", "-D", "corp", "-u", "user", "-p", "pass", "-t", "2"}
	if code := Run(args, &out, &errW); code != exitOK {
		t.Fatalf("Run(nullcheck creds) = %d, stderr %s", code, errW.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("json decode: %v", err)
	}
	if parsed["auth"] != "ntlmv2" || parsed["verdict"] != "accepted" {
		t.Fatalf("json = %v, want ntlmv2 accepted", parsed)
	}
}

func TestNullcheckTextAndQuiet(t *testing.T) {
	host, port := startCLIFake(t)
	var out, errW bytes.Buffer
	args := []string{"nullcheck", "--host", host, "--port", itoa(port)}
	if code := Run(args, &out, &errW); code != exitOK {
		t.Fatalf("Run = %d", code)
	}
	if !strings.Contains(out.String(), "verdict ACCEPTED") {
		t.Fatalf("text output missing verdict: %s", out.String())
	}
	if !strings.Contains(out.String(), "┌─┐") {
		t.Fatalf("text output missing banner: %s", out.String())
	}
	var quiet bytes.Buffer
	args = append(args, "-q")
	if code := Run(args, &quiet, &errW); code != exitOK {
		t.Fatalf("Run quiet = %d", code)
	}
	if strings.Contains(quiet.String(), "┌─┐") {
		t.Fatal("quiet output must suppress banner")
	}
}

func TestNullcheckOutputFile(t *testing.T) {
	host, port := startCLIFake(t)
	path := t.TempDir() + "/report.json"
	var out, errW bytes.Buffer
	args := []string{"nullcheck", "--host", host, "--port", itoa(port), "--json", "-o", path}
	if code := Run(args, &out, &errW); code != exitOK {
		t.Fatalf("Run = %d", code)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	if !strings.Contains(string(data), `"verdict": "accepted"`) {
		t.Fatalf("report file = %s", data)
	}
}

func TestSharesJSONErrorShape(t *testing.T) {
	var out, errW bytes.Buffer
	args := []string{"shares", "--host", "127.0.0.1", "--port", "1", "--json", "-t", "1"}
	if code := Run(args, &out, &errW); code != exitFailure {
		t.Fatalf("Run(shares refused) = %d, want %d", code, exitFailure)
	}
	var parsed struct {
		Mode       string `json:"mode"`
		Port       int    `json:"port"`
		Accessible int    `json:"accessible"`
		Denied     int    `json:"denied"`
		Errors     int    `json:"errors"`
		Results    []struct {
			Share   string `json:"share"`
			Verdict string `json:"verdict"`
			Status  string `json:"status"`
		} `json:"results"`
	}
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("json decode: %v (%s)", err, out.String())
	}
	if parsed.Mode != "shares" || parsed.Port != 1 {
		t.Fatalf("json = %+v, want shares report for port 1", parsed)
	}
	if parsed.Accessible != 0 || parsed.Denied != 0 || parsed.Errors != 9 || len(parsed.Results) != 9 {
		t.Fatalf("tally = %+v, want 9 error probes", parsed)
	}
	if parsed.Results[0].Verdict != "error" || !strings.Contains(parsed.Results[0].Status, "connection refused") {
		t.Fatalf("probe0 = %+v, want transport error", parsed.Results[0])
	}
}

func TestSharesMissingWordlist(t *testing.T) {
	var out, errW bytes.Buffer
	args := []string{"shares", "--host", "h", "-s", "absent-wordlist.txt"}
	if code := Run(args, &out, &errW); code != exitFailure {
		t.Fatalf("Run(missing wordlist) = %d, want %d", code, exitFailure)
	}
}

func TestListDeniedEndToEnd(t *testing.T) {
	var out, errW bytes.Buffer
	args := []string{"list", "--host", "127.0.0.1", "--port", "1", "-s", "C$", "-t", "1"}
	if code := Run(args, &out, &errW); code != exitFailure {
		t.Fatalf("Run(list refused) = %d, want %d", code, exitFailure)
	}
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var digits []byte
	for v > 0 {
		digits = append([]byte{byte('0' + v%10)}, digits...)
		v /= 10
	}
	if neg {
		return "-" + string(digits)
	}
	return string(digits)
}
