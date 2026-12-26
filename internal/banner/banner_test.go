package banner

import (
	"strings"
	"testing"
)

func TestVersion(t *testing.T) {
	if Version != "0.1.0" {
		t.Fatalf("Version = %s, want 0.1.0", Version)
	}
}

func TestLine(t *testing.T) {
	if Line() != "smblick 0.1.0" {
		t.Fatalf("Line = %s", Line())
	}
}

func TestText(t *testing.T) {
	if !strings.Contains(Text(), "0.1.0") || !strings.Contains(Text(), "smblick") {
		t.Fatalf("Text missing version or name: %s", Text())
	}
}
