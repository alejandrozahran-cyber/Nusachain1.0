package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise the real command dispatcher in a child process so an exit
// cannot terminate the test runner. All paths and mnemonic are test-only.
func TestCLIProcess(t *testing.T) {
	if os.Getenv("KMS_TEST_CLI_PROCESS") != "1" {
		return
	}
	for i, arg := range os.Args {
		if arg == "--" {
			os.Args = append([]string{"kms"}, os.Args[i+1:]...)
			main()
			os.Exit(0)
		}
	}
	os.Exit(99)
}

func localCLI(t *testing.T, policy *string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestCLIProcess$", "--"}, args...)...)
	for _, entry := range os.Environ() {
		name := strings.SplitN(entry, "=", 2)[0]
		switch name {
		case "NUSA_REQUIRE_PQ", "KMS_TEST_CLI_PROCESS", "KMS_MNEMONIC", "KMS_PASSPHRASE", "KMS_PASSWORD", "NUSA_WALLET_PASSWORD":
			continue
		}
		cmd.Env = append(cmd.Env, entry)
	}
	cmd.Env = append(cmd.Env, "KMS_TEST_CLI_PROCESS=1",
		"KMS_MNEMONIC=abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about")
	if policy != nil {
		cmd.Env = append(cmd.Env, "NUSA_REQUIRE_PQ="+*policy)
	}
	output, err := cmd.CombinedOutput()
	return string(output), err
}

func TestRequiredPQRefusesClassicalCommands(t *testing.T) {
	path := filepath.Join(t.TempDir(), "not-created.json")
	policy := " TrUE "
	cases := [][]string{
		{"create", "--out", path, "--show-mnemonic"},
		{"restore", "--out", path},
		{"export", "--out", path},
		{"import", "--keyfile", path},
		{"sign", "--keyfile", path, "--message", "test only"},
		{"verify", "--pubkey", "00", "--message", "test only", "--signature", "00"},
	}
	for _, args := range cases {
		t.Run(args[0], func(t *testing.T) {
			got, err := localCLI(t, &policy, args...)
			if err == nil || !strings.Contains(got, "PQ required") ||
				strings.Contains(got, "address:") || strings.Contains(got, "mnemonic:") ||
				strings.Contains(got, "password:") || strings.Contains(got, "no such file") {
				t.Fatalf("expected policy refusal before classical command work, got error=%v output=%q", err, got)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("policy refusal must not create output: %v", err)
			}
		})
	}
}

func TestRequiredPQPreservesExistingOutput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "existing.json")
	const sentinel = "test-only sentinel, not a keyfile"
	if err := os.WriteFile(path, []byte(sentinel), 0600); err != nil {
		t.Fatal(err)
	}
	policy := "true"
	for _, args := range [][]string{
		{"create", "--out", path, "--force"},
		{"restore", "--out", path, "--force"},
		{"export", "--out", path, "--force"},
		{"import", "--keyfile", path},
		{"sign", "--keyfile", path, "--message", "test only"},
	} {
		got, err := localCLI(t, &policy, args...)
		if err == nil || !strings.Contains(got, "PQ required") || strings.Contains(got, "password:") {
			t.Fatalf("expected refusal before touching existing output: %v %q", err, got)
		}
		bytes, err := os.ReadFile(path)
		if err != nil || string(bytes) != sentinel {
			t.Fatalf("existing output changed: %v", err)
		}
	}
}

func TestPQPolicyIsExplicit(t *testing.T) {
	for _, value := range []string{"", "yes", "1", "tru"} {
		got, err := localCLI(t, &value, "restore")
		if err == nil || !strings.Contains(got, "invalid local PQ policy") || strings.Contains(got, "address:") {
			t.Fatalf("invalid policy %q did not fail closed: error=%v output=%q", value, err, got)
		}
	}
	for _, value := range []*string{nil, func() *string { v := " False "; return &v }()} {
		got, err := localCLI(t, value, "restore")
		if err != nil || !strings.Contains(got, "nusa1twg5xnrarcpaqky5mn86ax4egvl6p2rygerakx") {
			t.Fatalf("classical recovery regression: error=%v output=%q", err, got)
		}
	}
	value := "true"
	got, err := localCLI(t, &value, "--help")
	if err != nil || !strings.Contains(got, "Usage:") {
		t.Fatalf("help must remain available: error=%v output=%q", err, got)
	}
}

func TestCommandIntentBeforeKeyWork(t *testing.T) {
	out := filepath.Join(t.TempDir(), "not-created.json")
	cases := [][]string{
		{"restore", "--account", "4294967296"},
		{"restore", "--account", "4294967297"},
		{"restore", "--account", "2147483648"},
		{"restore", "--account", "18446744073709551615"},
		{"restore", "--account", "010"},
		{"restore", "--account", "0x10"},
		{"restore", "--account", "1", "--account", "2"},
		{"restore", "-account=1", "--account=2"},
		{"restore", "--account", "1", "stray", "--account", "2"},
		{"restore", "--", "stray"},
		{"restore", "--force"},
		{"create", "--words", "014", "--out", out},
		{"create", "--out", out, "--out", out},
		{"create", "--out", out, "--help"},
		{"sign", "--keyfile", out, "--message", "first", "--message", "second"},
		{"sign", "--keyfile", out, "--message", "first", "stray"},
		{"sign", "--keyfile", out, "--message", "--bogus"},
		{"import", "--keyfile", out, "stray"},
		{"verify", "--pubkey", "00", "--pubkey", "01", "--message", "test", "--signature", "00"},
		{"help", "restore"},
	}
	for _, args := range cases {
		got, err := localCLI(t, nil, args...)
		if err == nil || strings.Contains(got, "address:") || strings.Contains(got, "signature:") || strings.Contains(got, "Mnemonic:") || strings.Contains(got, "Keyfile password:") || strings.Contains(got, "keyfile input must") {
			t.Fatalf("intent must fail before key work for %v: %v %q", args, err, got)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Fatalf("invalid intent must not create output: %v", err)
		}
	}
	for _, account := range []string{"0", "1", "2147483647"} {
		got, err := localCLI(t, nil, "restore", "--account="+account)
		if err != nil || !strings.Contains(got, "/"+account+"'/0'") {
			t.Fatalf("valid account %s rejected: %v %q", account, err, got)
		}
	}
	got, err := localCLI(t, nil, "create", "--help")
	if err != nil || !strings.Contains(got, "Usage of create") || strings.Contains(got, "address:") {
		t.Fatalf("pure help regression: %v %q", err, got)
	}
}
