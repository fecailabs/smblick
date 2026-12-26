package enum

import (
	"encoding/binary"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"unicode/utf16"

	"github.com/fecailabs/smblick/internal/output"
	"github.com/fecailabs/smblick/internal/session"
	"github.com/fecailabs/smblick/internal/smb2"
)

const MaxEntries = 64

var builtinShares = []string{"IPC$", "ADMIN$", "C$", "SYSVOL", "NETLOGON", "public", "data", "backup", "shared"}

func DefaultShares() []string {
	out := make([]string, len(builtinShares))
	copy(out, builtinShares)
	return out
}

func LoadShares(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var shares []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		shares = append(shares, line)
	}
	if len(shares) == 0 {
		return nil, fmt.Errorf("enum: share wordlist %s is empty", path)
	}
	return shares, nil
}

type indexedProbe struct {
	index int
	probe output.ShareProbe
}

func errorProbe(share string, detail string) output.ShareProbe {
	return output.ShareProbe{Share: share, Verdict: "error", Status: detail}
}

func classifyTree(share string, err error) output.ShareProbe {
	if err == nil {
		return output.ShareProbe{Share: share, Verdict: "access", Status: smb2.StatusName(smb2.StatusSuccess)}
	}
	if smbErr, ok := err.(*session.SMBError); ok {
		return output.ShareProbe{Share: share, Verdict: "denied", Status: smb2.StatusName(smbErr.Status)}
	}
	return errorProbe(share, err.Error())
}

func ProbeShares(opts session.Options, shares []string, workers int) []output.ShareProbe {
	if workers < 1 {
		workers = 1
	}
	jobs := make(chan int)
	results := make([]indexedProbe, len(shares))
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := session.Dial(opts)
			ready := err == nil
			if ready {
				if err = conn.Negotiate(); err == nil {
					var res session.SetupResult
					res, err = conn.Setup()
					if err == nil && !res.Accepted {
						err = fmt.Errorf("session setup denied (%s)", smb2.StatusName(res.Status))
					}
				}
				ready = err == nil
			}
			for j := range jobs {
				if !ready {
					results[j] = indexedProbe{j, errorProbe(shares[j], err.Error())}
					continue
				}
				probe := classifyTree(shares[j], conn.TreeConnect(shares[j]))
				results[j] = indexedProbe{j, probe}
				if probe.Verdict == "access" {
					conn.TreeDisconnect()
				}
			}
		}()
	}
	for j := range shares {
		jobs <- j
	}
	close(jobs)
	wg.Wait()
	sort.Slice(results, func(i, k int) bool { return results[i].index < results[k].index })
	out := make([]output.ShareProbe, len(results))
	for i, r := range results {
		out[i] = r.probe
	}
	return out
}

func parseFindEntries(buf []byte, limit int) ([]output.Entry, bool, error) {
	var entries []output.Entry
	capped := false
	pos := 0
	if len(buf) > 0 && len(buf) < 64 {
		return nil, false, fmt.Errorf("enum: find buffer truncated at %d bytes", len(buf))
	}
	for pos+64 <= len(buf) {
		next := int(binary.LittleEndian.Uint32(buf[pos:]))
		attr := binary.LittleEndian.Uint32(buf[pos+56:])
		nameLen := int(binary.LittleEndian.Uint32(buf[pos+60:]))
		if nameLen < 0 || pos+64+nameLen > len(buf) {
			return nil, false, fmt.Errorf("enum: find entry name out of range at offset %d", pos)
		}
		raw := buf[pos+64 : pos+64+nameLen]
		size := binary.LittleEndian.Uint64(buf[pos+40:])
		e := output.Entry{
			Name: string(utf16.Decode(decodeUnits(raw))),
			Dir:  attr&0x10 != 0,
			Size: size,
		}
		if len(entries) < limit {
			entries = append(entries, e)
		} else {
			capped = true
		}
		if next == 0 {
			break
		}
		if next < 64 || pos+next > len(buf) {
			return nil, false, fmt.Errorf("enum: bad next entry offset %d at offset %d", next, pos)
		}
		pos += next
	}
	return entries, capped, nil
}

func decodeUnits(raw []byte) []uint16 {
	units := make([]uint16, 0, len(raw)/2)
	for i := 0; i+1 < len(raw); i += 2 {
		units = append(units, uint16(raw[i])|uint16(raw[i+1])<<8)
	}
	return units
}

func ListDirectory(opts session.Options, share string, path string) (output.List, error) {
	c, err := session.Dial(opts)
	if err != nil {
		return output.List{}, err
	}
	defer c.Disconnect()
	if err := c.Negotiate(); err != nil {
		return output.List{}, err
	}
	res, err := c.Setup()
	if err != nil {
		return output.List{}, err
	}
	if !res.Accepted {
		return output.List{}, fmt.Errorf("session setup denied (%s)", smb2.StatusName(res.Status))
	}
	if err := c.TreeConnect(share); err != nil {
		return output.List{}, err
	}
	fileID, err := c.OpenDirectory(strings.Trim(path, "\\"))
	if err != nil {
		return output.List{}, err
	}
	buf, err := c.FindFirstPage(fileID)
	c.CloseFile(fileID)
	if err != nil {
		return output.List{}, err
	}
	entries, capped, err := parseFindEntries(buf, MaxEntries)
	if err != nil {
		return output.List{}, err
	}
	return output.List{
		Mode:    "list",
		Share:   share,
		Path:    path,
		Count:   len(entries),
		Capped:  capped,
		Entries: entries,
	}, nil
}
