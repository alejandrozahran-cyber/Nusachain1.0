package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/alejandrozahran-cyber/Nusachain1.0/kms"
)

func TestKeyfileOutputBoundaries(t *testing.T) {
	// A well-known disposable test mnemonic, never a user wallet.
	w, err := kms.WalletFromMnemonic("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", kms.Options{})
	if err != nil {
		t.Fatal("fixture wallet")
	}
	t.Setenv("KMS_PASSWORD", "disposable-fixture-password")
	t.Setenv("NUSA_WALLET_PASSWORD", "")
	if runtime.GOOS != "windows" {
		t.Run("force_refuses_symlink", func(t *testing.T) {
			d := t.TempDir()
			target := filepath.Join(d, "sentinel")
			out := filepath.Join(d, "out")
			if err := os.WriteFile(target, []byte("keep sentinel"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, out); err != nil {
				t.Fatal(err)
			}
			if err := writeKeyfile(out, w, true); err == nil {
				t.Error("forced keyfile accepted output symlink")
			}
			if b, err := os.ReadFile(target); err != nil || string(b) != "keep sentinel" {
				t.Error("unrelated fixture was modified")
			}
		})
		t.Run("force_refuses_dangling_symlink", func(t *testing.T) {
			d := t.TempDir()
			target := filepath.Join(d, "missing")
			out := filepath.Join(d, "out")
			if err := os.Symlink(target, out); err != nil {
				t.Fatal(err)
			}
			if err := writeKeyfile(out, w, true); err == nil {
				t.Error("forced keyfile accepted dangling symlink")
			}
			if _, err := os.Stat(target); !os.IsNotExist(err) {
				t.Error("target should remain absent")
			}
		})
		t.Run("force_preserves_hardlink_target", func(t *testing.T) {
			d := t.TempDir()
			target := filepath.Join(d, "sentinel")
			out := filepath.Join(d, "out")
			if err := os.WriteFile(target, []byte("keep sentinel"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Link(target, out); err != nil {
				t.Skipf("test filesystem does not support hardlink: %v", err)
			}
			if err := writeKeyfile(out, w, true); err != nil {
				t.Fatal(err)
			}
			if b, err := os.ReadFile(target); err != nil || string(b) != "keep sentinel" {
				t.Error("hardlinked unrelated fixture was overwritten")
			}
			a, _ := os.Stat(target)
			b, _ := os.Stat(out)
			if os.SameFile(a, b) {
				t.Error("output still refers to old inode")
			}
		})
		t.Run("force_output_restricts_mode", func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "out")
			if err := os.WriteFile(out, []byte("old fixture"), 0644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(out, 0644); err != nil {
				t.Fatal(err)
			}
			if err := writeKeyfile(out, w, true); err != nil {
				t.Fatal(err)
			}
			st, err := os.Stat(out)
			if err != nil || st.Mode().Perm() != 0600 {
				t.Error("new encrypted output not owner-only")
			}
			encrypted, err := os.ReadFile(out)
			if err != nil {
				t.Fatal("cannot read disposable encrypted output")
			}
			recovered, err := kms.ImportEncrypted(encrypted, "disposable-fixture-password")
			if err != nil || recovered.Address() != w.Address() {
				t.Error("forced output no longer recovers exact test wallet")
			}
		})
	}
	t.Run("normal_refuses_existing", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "out")
		if err := os.WriteFile(out, []byte("keep fixture"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := writeKeyfile(out, w, false); err == nil {
			t.Error("existing output accepted")
		}
		if b, err := os.ReadFile(out); err != nil || string(b) != "keep fixture" {
			t.Error("existing fixture changed")
		}
	})
}

func TestConcurrentFreshKeyfileOutputNeverOverwrites(t *testing.T) {
	t.Setenv("KMS_PASSWORD", "disposable-fixture-password")
	t.Setenv("NUSA_WALLET_PASSWORD", "")
	w1, err := kms.WalletFromMnemonic("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", kms.Options{Account: 1})
	if err != nil {
		t.Fatal("fixture wallet 1")
	}
	w2, err := kms.WalletFromMnemonic("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", kms.Options{Account: 2})
	if err != nil {
		t.Fatal("fixture wallet 2")
	}
	out := filepath.Join(t.TempDir(), "out")
	results := make(chan struct {
		address string
		err     error
	}, 2)
	for _, w := range []*kms.Wallet{w1, w2} {
		go func(w *kms.Wallet) {
			results <- struct {
				address string
				err     error
			}{w.Address(), writeKeyfile(out, w, false)}
		}(w)
	}
	first, second := <-results, <-results
	if (first.err == nil) == (second.err == nil) {
		t.Fatal("expected exactly one successful exclusive commit")
	}
	winner := first.address
	if first.err != nil {
		winner = second.address
	}
	bytes, err := os.ReadFile(out)
	if err != nil {
		t.Fatal("missing winning test output")
	}
	recovered, err := kms.ImportEncrypted(bytes, "disposable-fixture-password")
	if err != nil || recovered.Address() != winner {
		t.Fatal("winning output did not recover exact fixture identity")
	}
}
