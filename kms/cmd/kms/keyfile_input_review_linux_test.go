//go:build linux

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func readInputCLI(t *testing.T, path string, budget time.Duration) (string, error, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCLIProcess$", "--", "import", "--keyfile", path)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "KMS_TEST_CLI_PROCESS=1", "KMS_PASSWORD=public-disposable-go-dependency-test-password"}
	got, err := cmd.CombinedOutput()
	return string(got), err, ctx.Err() != nil
}
func TestKeyfileInputRegularBound(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "valid-looking.json")
	// In-repo public disposable v2 fixture; never use real key material.
	raw, err := os.ReadFile("../../testdata/DISPOSABLE-go1.21-keyfile-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(regular, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if out, err, timeout := readInputCLI(t, regular, 20*time.Second); timeout || err != nil || !strings.Contains(out, "keyfile decrypted OK") {
		t.Fatal("regular legacy disposable v2 backup must still import")
	}
	fifo := filepath.Join(dir, "fifo")
	if err = syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err = os.Symlink(regular, link); err != nil {
		t.Fatal(err)
	}
	oversized := filepath.Join(dir, "oversized")
	if err = os.WriteFile(oversized, append(append([]byte{}, raw...), []byte(strings.Repeat(" ", 65536))...), 0600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{fifo, link, oversized} {
		t.Run(filepath.Base(p), func(t *testing.T) {
			got, err, timeout := readInputCLI(t, p, 3*time.Second)
			if timeout || err == nil || !strings.Contains(got, "keyfile input") {
				t.Fatalf("expected bounded pre-password input refusal; timeout=%v", timeout)
			}
		})
	}
}
