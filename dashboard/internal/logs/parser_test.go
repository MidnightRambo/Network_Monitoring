package logs_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/schmitzcode/network-monitoring/internal/logs"
)

const sampleLine = `{"ClientAddr":"203.0.113.10:64004","ClientHost":"203.0.113.10","ClientPort":"64004","DownstreamContentSize":0,"DownstreamStatus":200,"Duration":876807,"OriginStatus":200,"RequestHost":"excalidraw.example.test","RequestMethod":"HEAD","RequestPath":"/","RequestProtocol":"HTTP/2.0","RequestScheme":"https","RouterName":"app@docker","ServiceAddr":"10.0.7.2:80","ServiceName":"app@docker","StartUTC":"2026-08-19T20:39:52Z","TLSCipher":"TLS_CHACHA20_POLY1305_SHA256","TLSVersion":"1.3","entryPointName":"https"}`

func TestParseLineRealisticTraefikJSON(t *testing.T) {
	entry, err := logs.ParseLine(sampleLine)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if entry.ClientHost != "203.0.113.10" {
		t.Fatalf("client host: %s", entry.ClientHost)
	}
	if entry.DownstreamStatus != 200 {
		t.Fatalf("status: %d", entry.DownstreamStatus)
	}
	if entry.RequestHost != "excalidraw.example.test" {
		t.Fatalf("host: %s", entry.RequestHost)
	}
	expected, _ := time.Parse(time.RFC3339, "2026-08-19T20:39:52Z")
	if !entry.StartUTC.Equal(expected) {
		t.Fatalf("time: %v", entry.StartUTC)
	}
}

func TestRotationAndGzip(t *testing.T) {
	dir := filepath.Join("testdata")
	r := logs.NewReader(dir)
	files, err := r.DiscoverFiles()
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 3 {
		t.Fatalf("expected rotated files, got %v", files)
	}

	count := 0
	for _, f := range files {
		_, err := r.ReadFrom(f, 0, func(e *logs.Entry) error {
			if e != nil {
				count++
			}
			return nil
		})
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
	}
	if count < 4 {
		t.Fatalf("expected >=4 entries, got %d", count)
	}
}

func TestGrowingActiveFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")
	if err := os.WriteFile(path, []byte(sampleLine+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := logs.NewReader(dir)
	n1 := 0
	_, _ = r.ReadFrom(path, 0, func(e *logs.Entry) error { n1++; return nil })

	appendLine := sampleLine[:len(sampleLine)-1] + `,"RequestPath":"/health"}` + "\n"
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	_, _ = f.WriteString(appendLine)
	f.Close()

	n2 := 0
	_, _ = r.ReadFrom(path, 0, func(e *logs.Entry) error { n2++; return nil })
	if n2 < n1 {
		t.Fatalf("expected more entries after append")
	}
}
