package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

type Nullcheck struct {
	Mode        string `json:"mode"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Auth        string `json:"auth"`
	Dialect     string `json:"dialect"`
	Signing     string `json:"signing"`
	Verdict     string `json:"verdict"`
	Status      string `json:"status"`
	Guest       bool   `json:"guest"`
	NullSession bool   `json:"null_session"`
}

type ShareProbe struct {
	Share   string `json:"share"`
	Verdict string `json:"verdict"`
	Status  string `json:"status"`
}

type Shares struct {
	Mode       string       `json:"mode"`
	Host       string       `json:"host"`
	Port       int          `json:"port"`
	Auth       string       `json:"auth"`
	Workers    int          `json:"workers"`
	Accessible int          `json:"accessible"`
	Denied     int          `json:"denied"`
	Errors     int          `json:"errors"`
	Results    []ShareProbe `json:"results"`
}

type Entry struct {
	Name string `json:"name"`
	Dir  bool   `json:"dir"`
	Size uint64 `json:"size"`
}

type List struct {
	Mode    string  `json:"mode"`
	Host    string  `json:"host"`
	Port    int     `json:"port"`
	Auth    string  `json:"auth"`
	Share   string  `json:"share"`
	Path    string  `json:"path"`
	Count   int     `json:"count"`
	Capped  bool    `json:"capped"`
	Entries []Entry `json:"entries"`
}

type Failure struct {
	Mode  string `json:"mode"`
	Host  string `json:"host"`
	Port  int    `json:"port"`
	Error string `json:"error"`
}

func WriteJSON(w io.Writer, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", data)
	return err
}

type Palette struct {
	Good  func(string) string
	Bad   func(string) string
	Warn  func(string) string
	Plain func(string) string
}

func NewPalette(color bool) Palette {
	plain := func(s string) string { return s }
	if !color {
		return Palette{Good: plain, Bad: plain, Warn: plain, Plain: plain}
	}
	return Palette{
		Good:  func(s string) string { return "\x1b[32m" + s + "\x1b[0m" },
		Bad:   func(s string) string { return "\x1b[31m" + s + "\x1b[0m" },
		Warn:  func(s string) string { return "\x1b[33m" + s + "\x1b[0m" },
		Plain: plain,
	}
}

func VerdictPaint(p Palette, verdict string) string {
	switch verdict {
	case "accepted", "access":
		return p.Good(strings.ToUpper(verdict))
	case "denied":
		return p.Bad(strings.ToUpper(verdict))
	default:
		return p.Warn(strings.ToUpper(verdict))
	}
}

func WriteNullcheck(w io.Writer, p Palette, r Nullcheck) {
	fmt.Fprintf(w, "target %s:%d auth %s\n", r.Host, r.Port, r.Auth)
	fmt.Fprintf(w, "negotiated dialect %s signing %s\n", r.Dialect, r.Signing)
	verdict := VerdictPaint(p, r.Verdict)
	detail := fmt.Sprintf("%s (%s)", verdict, r.Status)
	switch {
	case r.NullSession:
		detail += " null session"
	case r.Guest:
		detail += " guest session"
	}
	fmt.Fprintf(w, "verdict %s\n", detail)
}

func WriteShares(w io.Writer, p Palette, r Shares) {
	fmt.Fprintf(w, "target %s:%d workers %d auth %s\n", r.Host, r.Port, r.Workers, r.Auth)
	fmt.Fprintf(w, "%-14s %-8s %s\n", "SHARE", "VERDICT", "STATUS")
	for _, s := range r.Results {
		fmt.Fprintf(w, "%-14s %-8s %s\n", s.Share, VerdictPaint(p, s.Verdict), s.Status)
	}
	fmt.Fprintf(w, "summary %d accessible %d denied %d errors\n", r.Accessible, r.Denied, r.Errors)
}

func WriteList(w io.Writer, p Palette, r List) {
	fmt.Fprintf(w, "target %s:%d share %s path %s auth %s\n", r.Host, r.Port, r.Share, r.Path, r.Auth)
	fmt.Fprintf(w, "%-32s %-6s %s\n", "NAME", "TYPE", "SIZE")
	for _, e := range r.Entries {
		kind := "file"
		size := fmt.Sprintf("%d", e.Size)
		if e.Dir {
			kind = p.Good("dir")
			size = "-"
		}
		fmt.Fprintf(w, "%-32s %-6s %s\n", e.Name, kind, size)
	}
	suffix := ""
	if r.Capped {
		suffix = " capped at 64 (first page)"
	}
	fmt.Fprintf(w, "%d entries%s\n", r.Count, suffix)
}

func WriteFailure(w io.Writer, p Palette, r Failure) {
	fmt.Fprintf(w, "error %s\n", p.Warn(r.Error))
}
