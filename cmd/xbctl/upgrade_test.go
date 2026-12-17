package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDownloadFileWithClientResumesPartial206(t *testing.T) {
	payload := []byte("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
	var gotRange string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRange = r.Header.Get("Range")
		if gotRange == "bytes=10-" {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 10-%d/%d", len(payload)-1, len(payload)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(payload[10:])
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	dir := t.TempDir()
	dest := filepath.Join(dir, "binary")
	if err := os.WriteFile(dest+".part", payload[:10], 0o644); err != nil {
		t.Fatal(err)
	}

	client := &http.Client{Timeout: 5 * time.Second}
	if err := downloadFileWithClient(client, srv.URL+"/bin", dest); err != nil {
		t.Fatalf("downloadFileWithClient: %v", err)
	}
	if gotRange != "bytes=10-" {
		t.Fatalf("Range header = %q, want bytes=10-", gotRange)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(payload) {
		t.Fatalf("downloaded %q, want %q", string(got), string(payload))
	}
}

func TestRollbackBinariesRestoresPrevBackup(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "xboardnodeplus")
	cli := filepath.Join(dir, "xbctl")

	if err := os.WriteFile(bin, []byte("broken-new"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin+".prev", []byte("good-prev"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cli, []byte("new-cli"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cli+".prev", []byte("good-cli"), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := rollbackBinaries(bin, cli); err != nil {
		t.Fatalf("rollbackBinaries: %v", err)
	}

	gotBin, _ := os.ReadFile(bin)
	gotCLI, _ := os.ReadFile(cli)
	if string(gotBin) != "good-prev" || string(gotCLI) != "good-cli" {
		t.Fatalf("unexpected restored contents: bin=%q cli=%q", string(gotBin), string(gotCLI))
	}
}
