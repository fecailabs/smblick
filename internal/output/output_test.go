package output

import (
	"bytes"
	"strings"
	"testing"
)

func TestWriteJSONNullcheckShape(t *testing.T) {
	var buf bytes.Buffer
	r := Nullcheck{
		Mode:        "nullcheck",
		Host:        "10.0.0.5",
		Port:        445,
		Auth:        "anonymous",
		Dialect:     "2.0.2",
		Signing:     "enabled",
		Verdict:     "accepted",
		Status:      "STATUS_SUCCESS",
		NullSession: true,
	}
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	out := buf.String()
	for _, key := range []string{`"mode": "nullcheck"`, `"host": "10.0.0.5"`, `"port": 445`, `"verdict": "accepted"`, `"null_session": true`, `"dialect": "2.0.2"`} {
		if !strings.Contains(out, key) {
			t.Fatalf("json missing %s in %s", key, out)
		}
	}
}

func TestWriteJSONSharesShape(t *testing.T) {
	var buf bytes.Buffer
	r := Shares{Mode: "shares", Host: "h", Port: 445, Auth: "anonymous", Workers: 8, Accessible: 1, Denied: 1, Errors: 0,
		Results: []ShareProbe{{Share: "IPC$", Verdict: "access", Status: "STATUS_SUCCESS"}, {Share: "C$", Verdict: "denied", Status: "STATUS_ACCESS_DENIED"}}}
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	out := buf.String()
	for _, key := range []string{`"share": "IPC$"`, `"verdict": "access"`, `"verdict": "denied"`, `"accessible": 1`, `"workers": 8`} {
		if !strings.Contains(out, key) {
			t.Fatalf("json missing %s in %s", key, out)
		}
	}
}

func TestWriteJSONListShape(t *testing.T) {
	var buf bytes.Buffer
	r := List{Mode: "list", Host: "h", Port: 445, Auth: "anonymous", Share: "C$", Path: "Users", Count: 2,
		Entries: []Entry{{Name: "notes.txt", Dir: false, Size: 1234}, {Name: "reports", Dir: true}}}
	if err := WriteJSON(&buf, r); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	out := buf.String()
	for _, key := range []string{`"name": "notes.txt"`, `"dir": true`, `"size": 1234`, `"capped": false`, `"count": 2`} {
		if !strings.Contains(out, key) {
			t.Fatalf("json missing %s in %s", key, out)
		}
	}
}

func TestWriteNullcheckText(t *testing.T) {
	var buf bytes.Buffer
	p := NewPalette(false)
	WriteNullcheck(&buf, p, Nullcheck{Host: "h", Port: 445, Auth: "anonymous", Dialect: "2.0.2", Signing: "enabled", Verdict: "accepted", Status: "STATUS_SUCCESS", NullSession: true})
	out := buf.String()
	if !strings.Contains(out, "verdict ACCEPTED (STATUS_SUCCESS) null session") {
		t.Fatalf("text missing verdict line: %s", out)
	}
	if !strings.Contains(out, "dialect 2.0.2") {
		t.Fatalf("text missing dialect: %s", out)
	}
}

func TestWriteSharesText(t *testing.T) {
	var buf bytes.Buffer
	p := NewPalette(false)
	WriteShares(&buf, p, Shares{Host: "h", Port: 445, Workers: 4, Auth: "anonymous", Accessible: 1, Denied: 1,
		Results: []ShareProbe{{Share: "IPC$", Verdict: "access", Status: "STATUS_SUCCESS"}, {Share: "C$", Verdict: "denied", Status: "STATUS_ACCESS_DENIED"}}})
	out := buf.String()
	if !strings.Contains(out, "IPC$") || !strings.Contains(out, "ACCESS") || !strings.Contains(out, "DENIED") {
		t.Fatalf("text missing rows: %s", out)
	}
	if !strings.Contains(out, "summary 1 accessible 1 denied 0 errors") {
		t.Fatalf("text missing summary: %s", out)
	}
}

func TestWriteListText(t *testing.T) {
	var buf bytes.Buffer
	p := NewPalette(false)
	WriteList(&buf, p, List{Host: "h", Port: 445, Share: "C$", Path: "Users", Auth: "anonymous", Count: 2,
		Entries: []Entry{{Name: "notes.txt", Size: 1234}, {Name: "reports", Dir: true}}})
	out := buf.String()
	if !strings.Contains(out, "notes.txt") || !strings.Contains(out, "1234") {
		t.Fatalf("text missing entry: %s", out)
	}
	if !strings.Contains(out, "2 entries") {
		t.Fatalf("text missing count: %s", out)
	}
}

func TestPaletteColorDisabled(t *testing.T) {
	p := NewPalette(false)
	if p.Good("x") != "x" || p.Bad("x") != "x" || p.Warn("x") != "x" {
		t.Fatal("palette without color must return plain text")
	}
}

func TestPaletteColorEnabled(t *testing.T) {
	p := NewPalette(true)
	if !strings.Contains(p.Good("x"), "\x1b[32m") {
		t.Fatal("green palette missing color escape")
	}
	if !strings.Contains(p.Bad("x"), "\x1b[31m") {
		t.Fatal("red palette missing color escape")
	}
}

func TestVerdictPaintUnknown(t *testing.T) {
	p := NewPalette(false)
	if VerdictPaint(p, "error") != "ERROR" {
		t.Fatalf("VerdictPaint(error) = %s", VerdictPaint(p, "error"))
	}
}

func TestWriteFailureText(t *testing.T) {
	var buf bytes.Buffer
	WriteFailure(&buf, NewPalette(false), Failure{Mode: "nullcheck", Host: "h", Port: 445, Error: "dial failed"})
	if !strings.Contains(buf.String(), "error dial failed") {
		t.Fatalf("failure text = %s", buf.String())
	}
}
