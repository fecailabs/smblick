package enum

import (
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func hexB(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad fixture hex: %v", err)
	}
	return b
}

func TestParseFindEntriesFixture(t *testing.T) {
	raw := hexB(t, "52000000000000000000000000000000000000000000000000000000000000000000000000000000d204000000000000d20400000000000020000000120000006e006f007400650073002e007400780074000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000e0000007200650070006f00720074007300")
	entries, capped, err := parseFindEntries(raw, MaxEntries)
	if err != nil {
		t.Fatalf("parseFindEntries: %v", err)
	}
	if capped {
		t.Fatal("capped = true, want false")
	}
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(entries))
	}
	if entries[0].Name != "notes.txt" || entries[0].Dir || entries[0].Size != 1234 {
		t.Fatalf("entry0 = %+v, want notes.txt file 1234", entries[0])
	}
	if entries[1].Name != "reports" || !entries[1].Dir || entries[1].Size != 0 {
		t.Fatalf("entry1 = %+v, want reports dir 0", entries[1])
	}
}

func TestParseFindEntriesOrder(t *testing.T) {
	buf := buildEntries([]fixtureEntry{
		{name: "zeta", dir: true},
		{name: "alpha.txt", dir: false, size: 7},
		{name: "mid", dir: true},
	})
	entries, _, err := parseFindEntries(buf, MaxEntries)
	if err != nil {
		t.Fatalf("parseFindEntries: %v", err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name)
	}
	if !reflect.DeepEqual(names, []string{"zeta", "alpha.txt", "mid"}) {
		t.Fatalf("names = %v, want wire order zeta alpha.txt mid", names)
	}
}

func TestParseFindEntriesCap(t *testing.T) {
	items := make([]fixtureEntry, 70)
	for i := range items {
		items[i] = fixtureEntry{name: "n", dir: i%2 == 0}
	}
	buf := buildEntries(items)
	entries, capped, err := parseFindEntries(buf, MaxEntries)
	if err != nil {
		t.Fatalf("parseFindEntries: %v", err)
	}
	if len(entries) != MaxEntries {
		t.Fatalf("entries = %d, want %d", len(entries), MaxEntries)
	}
	if !capped {
		t.Fatal("capped = false, want true")
	}
	if entries[0].Name != "n" || entries[63].Name != "n" {
		t.Fatal("capped entries must be the first page in order")
	}
}

func TestParseFindEntriesTruncatedName(t *testing.T) {
	buf := buildEntries([]fixtureEntry{{name: "abc", dir: false}})
	if _, _, err := parseFindEntries(buf[:40], MaxEntries); err == nil {
		t.Fatal("parseFindEntries(short buffer) succeeded, want error")
	}
	trunc := buildEntries([]fixtureEntry{{name: "abcdef", dir: false}})
	binary.LittleEndian.PutUint32(trunc[60:], 99)
	if _, _, err := parseFindEntries(trunc, MaxEntries); err == nil {
		t.Fatal("parseFindEntries(name out of range) succeeded, want error")
	}
}

func TestParseFindEntriesBadNextOffset(t *testing.T) {
	buf := buildEntries([]fixtureEntry{{name: "x", dir: false}, {name: "y", dir: false}})
	binary.LittleEndian.PutUint32(buf[0:], 7)
	if _, _, err := parseFindEntries(buf, MaxEntries); err == nil {
		t.Fatal("parseFindEntries(bad next offset) succeeded, want error")
	}
}

func TestParseFindEntriesEmpty(t *testing.T) {
	entries, capped, err := parseFindEntries(nil, MaxEntries)
	if err != nil || len(entries) != 0 || capped {
		t.Fatalf("empty buffer parse = %v %v %v, want empty nil nil", entries, capped, err)
	}
}

type fixtureEntry struct {
	name string
	dir  bool
	size uint64
}

func buildEntries(items []fixtureEntry) []byte {
	var out []byte
	for i, it := range items {
		encoded := encodeFixtureName(it.name)
		entry := make([]byte, 64)
		next := 64 + len(encoded)
		if i == len(items)-1 {
			next = 0
		}
		binary.LittleEndian.PutUint32(entry[0:], uint32(next))
		attr := uint32(0x20)
		if it.dir {
			attr = 0x10
		}
		binary.LittleEndian.PutUint32(entry[56:], attr)
		binary.LittleEndian.PutUint32(entry[60:], uint32(len(encoded)))
		binary.LittleEndian.PutUint64(entry[40:], it.size)
		out = append(out, entry...)
		out = append(out, encoded...)
	}
	return out
}

func encodeFixtureName(name string) []byte {
	var out []byte
	for _, r := range name {
		u := uint16(r)
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

func TestDefaultShares(t *testing.T) {
	want := []string{"IPC$", "ADMIN$", "C$", "SYSVOL", "NETLOGON", "public", "data", "backup", "shared"}
	got := DefaultShares()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("DefaultShares = %v, want %v", got, want)
	}
	got[0] = "changed"
	if DefaultShares()[0] != "IPC$" {
		t.Fatal("DefaultShares must return a copy")
	}
}

func TestLoadShares(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shares.txt")
	content := "# comment\nIPC$\n\n  C$  \nADMIN$\nSYSVOL\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write wordlist: %v", err)
	}
	got, err := LoadShares(path)
	if err != nil {
		t.Fatalf("LoadShares: %v", err)
	}
	want := []string{"IPC$", "C$", "ADMIN$", "SYSVOL"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("LoadShares = %v, want %v", got, want)
	}
}

func TestLoadSharesMissing(t *testing.T) {
	if _, err := LoadShares(filepath.Join(t.TempDir(), "absent.txt")); err == nil {
		t.Fatal("LoadShares(missing file) succeeded, want error")
	}
}

func TestLoadSharesEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.txt")
	if err := os.WriteFile(path, []byte("# only a comment\n\n"), 0o600); err != nil {
		t.Fatalf("write wordlist: %v", err)
	}
	if _, err := LoadShares(path); err == nil {
		t.Fatal("LoadShares(empty) succeeded, want error")
	}
}
