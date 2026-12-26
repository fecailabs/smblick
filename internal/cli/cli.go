package cli

import (
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/fecailabs/smblick/internal/banner"
	"github.com/fecailabs/smblick/internal/enum"
	"github.com/fecailabs/smblick/internal/output"
	"github.com/fecailabs/smblick/internal/session"
	"github.com/fecailabs/smblick/internal/smb2"
)

const (
	exitOK       = 0
	exitFailure  = 1
	exitUsage    = 2
	defaultPort  = 445
	defaultClock = 10
)

type config struct {
	mode        string
	host        string
	port        int
	wordlist    string
	path        string
	workers     int
	domain      string
	user        string
	password    string
	timeoutSecs int
	jsonOut     bool
	outFile     string
	quiet       bool
	noColor     bool
	showVersion bool
}

func Run(args []string, stdout, stderr io.Writer) int {
	cfg := &config{}
	if len(args) > 0 && (args[0] == "-version" || args[0] == "--version") {
		fmt.Fprintln(stdout, banner.Line())
		return exitOK
	}
	if len(args) == 0 {
		writeUsage(stderr)
		return exitUsage
	}
	cfg.mode = args[0]
	fs := flag.NewFlagSet(cfg.mode, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfg.host, "host", "", "target host or address")
	fs.IntVar(&cfg.port, "port", defaultPort, "target port")
	fs.StringVar(&cfg.wordlist, "s", "", "shares mode: wordlist file (default builtin); list mode: share name")
	fs.StringVar(&cfg.path, "d", "", "list mode directory path")
	fs.IntVar(&cfg.workers, "c", 8, "shares mode concurrent workers")
	fs.StringVar(&cfg.domain, "D", "", "account domain")
	fs.StringVar(&cfg.user, "u", "", "account user")
	fs.StringVar(&cfg.password, "p", "", "account password")
	fs.IntVar(&cfg.timeoutSecs, "t", defaultClock, "io timeout seconds")
	fs.BoolVar(&cfg.jsonOut, "json", false, "emit machine readable json")
	fs.StringVar(&cfg.outFile, "o", "", "also write the report to this file")
	fs.BoolVar(&cfg.quiet, "q", false, "quiet output")
	fs.BoolVar(&cfg.noColor, "nc", false, "disable colors")
	fs.BoolVar(&cfg.showVersion, "version", false, "print version")
	if err := fs.Parse(args[1:]); err != nil {
		writeUsage(stderr)
		return exitUsage
	}
	if cfg.showVersion {
		fmt.Fprintln(stdout, banner.Line())
		return exitOK
	}
	switch cfg.mode {
	case "nullcheck", "shares", "list":
	default:
		fmt.Fprintf(stderr, "smblick: unknown mode %q\n", cfg.mode)
		writeUsage(stderr)
		return exitUsage
	}
	if cfg.host == "" {
		fmt.Fprintln(stderr, "smblick: missing --host")
		writeUsage(stderr)
		return exitUsage
	}
	if cfg.port < 1 || cfg.port > 65535 {
		fmt.Fprintln(stderr, "smblick: --port out of range")
		return exitUsage
	}
	if cfg.mode == "shares" && cfg.workers < 1 {
		fmt.Fprintln(stderr, "smblick: -c must be at least 1")
		return exitUsage
	}
	if cfg.mode == "list" && cfg.wordlist == "" {
		fmt.Fprintln(stderr, "smblick: list mode needs -s SHARE")
		return exitUsage
	}
	opts := session.Options{
		Host:     cfg.host,
		Port:     cfg.port,
		Timeout:  time.Duration(cfg.timeoutSecs) * time.Second,
		Domain:   cfg.domain,
		User:     cfg.user,
		Password: cfg.password,
	}
	palette := output.NewPalette(!cfg.noColor && isTerminal(stdout))
	switch cfg.mode {
	case "nullcheck":
		return runNullcheck(cfg, opts, stdout, stderr, palette)
	case "shares":
		return runShares(cfg, opts, stdout, stderr, palette)
	default:
		return runList(cfg, opts, stdout, stderr, palette)
	}
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func authLabel(cfg *config) string {
	if session.Anonymous(session.Options{User: cfg.user, Password: cfg.password}) {
		return "anonymous"
	}
	return "ntlmv2"
}

func writeUsage(w io.Writer) {
	fmt.Fprint(w, "usage: smblick <mode> [flags]\n"+
		"modes:\n"+
		"  nullcheck    negotiate and session setup verdict against --host\n"+
		"  shares       tree connect each candidate share (-s wordlist -c workers)\n"+
		"  list         connect and list one directory (-s share -d path)\n"+
		"flags:\n"+
		"  --host H     target host or address (required)\n"+
		"  --port N     target port (default 445)\n"+
		"  -s VALUE     shares mode: wordlist file; list mode: share name\n"+
		"  -d PATH      list mode directory path (default share root)\n"+
		"  -c N         shares mode worker count (default 8)\n"+
		"  -D DOMAIN    account domain\n"+
		"  -u USER      account user (empty user and password = anonymous)\n"+
		"  -p PASS      account password\n"+
		"  -t SECONDS   io timeout (default 10)\n"+
		"  --json       machine readable output\n"+
		"  -o FILE      also write the report to FILE\n"+
		"  -q           quiet\n"+
		"  -nc          no colors\n"+
		"  -version     print version\n")
}

func emit(cfg *config, stdout io.Writer, render func(io.Writer)) {
	render(stdout)
	if cfg.outFile != "" {
		f, err := os.Create(cfg.outFile)
		if err != nil {
			return
		}
		defer f.Close()
		render(f)
	}
}

func signingLabel(n *smb2.Negotiated) string {
	switch {
	case n.SigningRequired:
		return "required"
	case n.SigningEnabled:
		return "enabled"
	default:
		return "off"
	}
}

func runNullcheck(cfg *config, opts session.Options, stdout, stderr io.Writer, palette output.Palette) int {
	res, neg, err := session.NullCheck(opts)
	if err != nil {
		return reportFailure(cfg, stdout, stderr, err)
	}
	verdict := "denied"
	if res.Accepted {
		verdict = "accepted"
	}
	report := output.Nullcheck{
		Mode:        "nullcheck",
		Host:        cfg.host,
		Port:        cfg.port,
		Auth:        authLabel(cfg),
		Dialect:     smb2.DialectString(neg.Dialect),
		Signing:     signingLabel(neg),
		Verdict:     verdict,
		Status:      smb2.StatusName(res.Status),
		Guest:       res.Guest,
		NullSession: res.NullSession,
	}
	writeReport(cfg, stdout, palette, report)
	return exitOK
}

func runShares(cfg *config, opts session.Options, stdout, stderr io.Writer, palette output.Palette) int {
	shares := enum.DefaultShares()
	if cfg.wordlist != "" {
		loaded, err := enum.LoadShares(cfg.wordlist)
		if err != nil {
			return reportFailure(cfg, stdout, stderr, err)
		}
		shares = loaded
	}
	probes := enum.ProbeShares(opts, shares, cfg.workers)
	accessible, denied, errors := 0, 0, 0
	for _, p := range probes {
		switch p.Verdict {
		case "access":
			accessible++
		case "denied":
			denied++
		default:
			errors++
		}
	}
	report := output.Shares{
		Mode:       "shares",
		Host:       cfg.host,
		Port:       cfg.port,
		Auth:       authLabel(cfg),
		Workers:    cfg.workers,
		Accessible: accessible,
		Denied:     denied,
		Errors:     errors,
		Results:    probes,
	}
	writeReport(cfg, stdout, palette, report)
	code := exitOK
	if accessible == 0 && denied == 0 && errors > 0 {
		code = exitFailure
	}
	return code
}

func runList(cfg *config, opts session.Options, stdout, stderr io.Writer, palette output.Palette) int {
	report, err := enum.ListDirectory(opts, cfg.wordlist, cfg.path)
	if err != nil {
		return reportFailure(cfg, stdout, stderr, err)
	}
	report.Host = cfg.host
	report.Port = cfg.port
	report.Auth = authLabel(cfg)
	report.Mode = "list"
	writeReport(cfg, stdout, palette, report)
	return exitOK
}

func writeReport(cfg *config, stdout io.Writer, palette output.Palette, report any) {
	if !cfg.quiet && !cfg.jsonOut {
		fmt.Fprint(stdout, banner.Text())
	}
	emit(cfg, stdout, func(w io.Writer) {
		if cfg.jsonOut {
			output.WriteJSON(w, report)
			return
		}
		switch r := report.(type) {
		case output.Nullcheck:
			output.WriteNullcheck(w, palette, r)
		case output.Shares:
			output.WriteShares(w, palette, r)
		case output.List:
			output.WriteList(w, palette, r)
		}
	})
}

func reportFailure(cfg *config, stdout, stderr io.Writer, err error) int {
	failure := output.Failure{
		Mode:  cfg.mode,
		Host:  cfg.host,
		Port:  cfg.port,
		Error: err.Error(),
	}
	if cfg.jsonOut {
		emit(cfg, stdout, func(w io.Writer) {
			output.WriteJSON(w, failure)
		})
	} else {
		output.WriteFailure(stderr, output.NewPalette(!cfg.noColor), failure)
	}
	return exitFailure
}
