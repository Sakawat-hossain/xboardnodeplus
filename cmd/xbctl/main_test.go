package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestResolveDownloadURLUsesXboardNodePlusReleases(t *testing.T) {
	gotLatest := resolveDownloadURL("xboardnodeplus-linux-amd64", "latest")
	wantLatest := "https://github.com/Sakawat-hossain/xboardnodeplus/releases/latest/download/xboardnodeplus-linux-amd64"
	if gotLatest != wantLatest {
		t.Fatalf("latest URL = %q, want %q", gotLatest, wantLatest)
	}

	gotTagged := resolveDownloadURL("xbctl-linux-arm64", "v0.1.0")
	wantTagged := "https://github.com/Sakawat-hossain/xboardnodeplus/releases/download/v0.1.0/xbctl-linux-arm64"
	if gotTagged != wantTagged {
		t.Fatalf("tagged URL = %q, want %q", gotTagged, wantTagged)
	}
}

func TestVerifyFileSHA256(t *testing.T) {
	tmpDir := t.TempDir()
	target := filepath.Join(tmpDir, "xboardnodeplus-linux-amd64")
	payload := []byte("synthetic-release-binary-payload")
	if err := os.WriteFile(target, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	checksums := []byte(hexSum + "  xboardnodeplus-linux-amd64\n" +
		"0000000000000000000000000000000000000000000000000000000000000000  xbctl-linux-amd64\n")

	if err := verifyFileSHA256(target, checksums, "xboardnodeplus-linux-amd64"); err != nil {
		t.Fatalf("expected valid checksum to pass, got %v", err)
	}

	badChecksums := []byte("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff  xboardnodeplus-linux-amd64\n")
	if err := verifyFileSHA256(target, badChecksums, "xboardnodeplus-linux-amd64"); err == nil {
		t.Fatal("expected checksum mismatch error")
	}

	if err := verifyFileSHA256(target, checksums, "missing-artifact"); err == nil {
		t.Fatal("expected missing checksum entry error")
	}
}
