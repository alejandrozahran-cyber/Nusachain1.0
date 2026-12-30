// Command kms is the CLI consumer of the kms library: create and
// restore HD wallets, sign and verify messages, and export/import
// encrypted (wallet-app v2) keyfiles.
//
// Secrets are never taken from argv (visible in process listings):
//   - keyfile password: $KMS_PASSWORD / $NUSA_WALLET_PASSWORD, else a
//     no-echo terminal prompt (confirmation required on create/export)
//   - mnemonic (restore/export): $KMS_MNEMONIC, else a no-echo prompt
//   - BIP39 passphrase: $KMS_PASSPHRASE (optional "25th word")
//
// The mnemonic is printed only by `create --show-mnemonic`, once, with
// a warning. Private keys/seeds are never printed.
package main

import (
	"bufio"
	"crypto/ed25519"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"

	"github.com/alejandrozahran-cyber/Nusachain1.0/kms"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	if err := preflightPQPolicy(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, "kms:", err)
		os.Exit(1)
	}
	var err error
	switch os.Args[1] {
	case "create":
		err = cmdCreate(os.Args[2:])
	case "restore":
		err = cmdRestore(os.Args[2:], false)
	case "export":
		err = cmdRestore(os.Args[2:], true)
	case "import":
		err = cmdImport(os.Args[2:])
	case "sign":
		err = cmdSign(os.Args[2:])
	case "verify":
		err = cmdVerify(os.Args[2:])
	case "-h", "--help", "help":
		if len(os.Args) != 2 {
			err = fmt.Errorf("help does not accept additional arguments")
		} else {
			usage()
		}
	default:
		// A misplaced private value must not be echoed into CLI logs.
		fmt.Fprintln(os.Stderr, "kms: unknown command")
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "kms:", err)
		os.Exit(1)
	}
}

// This CLI is classical-only. Respect the same explicit local policy as
// wallet-app before deriving keys, prompting, opening files, or verifying
// a classical signature. This does not discover or enforce node policy.
func preflightPQPolicy(command string) error {
	switch command {
	case "create", "restore", "export", "import", "sign", "verify":
		// Every operational KMS command is classical-only.
	default:
		return nil // help and unknown-command handling require no keys
	}
	raw, set := os.LookupEnv("NUSA_REQUIRE_PQ")
	if !set {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "false":
		return nil
	case "true":
		return fmt.Errorf("PQ required: KMS supports Ed25519 only; use a reviewed hybrid-capable tool")
	default:
		return fmt.Errorf("invalid local PQ policy; expected true or false")
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `kms — ZaraX HD wallet (BIP39 + SLIP-0010 Ed25519, m/44'/1313376900'/account'/0')

Usage:
  kms create  [--words 12|24] [--account N] [--out keyfile.json] [--show-mnemonic] [--force]
  kms restore [--account N] [--out keyfile.json] [--force]
  kms export  [--account N] --out keyfile.json [--force]   (mnemonic -> encrypted keyfile)
  kms import  --keyfile keyfile.json                       (decrypt, show address/pubkey only)
  kms sign    --keyfile keyfile.json --message TEXT
  kms verify  --pubkey HEX --message TEXT --signature HEX

Secrets via environment or no-echo prompt, never argv:
  KMS_PASSWORD / NUSA_WALLET_PASSWORD   keyfile password
  KMS_MNEMONIC                          mnemonic for restore/export
  KMS_PASSPHRASE                        optional BIP39 passphrase ("25th word")
  NUSA_REQUIRE_PQ                       true refuses classical KMS operations; false (default) permits them

The mnemonic is shown only by: kms create --show-mnemonic
`)
}

// The CLI may ask for several lines from a non-terminal stdin. Reuse one
// reader so read-ahead of a later confirmation is not lost between prompts.
var secretStdin = bufio.NewReader(os.Stdin)

// promptSecret reads a secret from the environment if set, otherwise
// prompts on the terminal without echo (falling back to a plain stdin
// line when stdin is not a terminal, e.g. a pipe).
func promptSecret(envNames []string, prompt string) (string, error) {
	for _, name := range envNames {
		if v := os.Getenv(name); v != "" {
			return v, nil
		}
	}
	fmt.Fprint(os.Stderr, prompt)
	if term.IsTerminal(int(os.Stdin.Fd())) {
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	line, err := secretStdin.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func keyfilePassword(confirm bool) (string, error) {
	password, err := promptSecret(
		[]string{"KMS_PASSWORD", "NUSA_WALLET_PASSWORD"}, "Keyfile password: ")
	if err != nil {
		return "", err
	}
	if password == "" {
		return "", fmt.Errorf("keyfile password must be non-empty")
	}
	// Confirm only when the password was typed interactively; an
	// env-provided password is already exactly what the caller set.
	fromEnv := os.Getenv("KMS_PASSWORD") != "" || os.Getenv("NUSA_WALLET_PASSWORD") != ""
	if confirm && !fromEnv {
		again, err := promptSecret(nil, "Confirm password: ")
		if err != nil {
			return "", err
		}
		if again != password {
			return "", fmt.Errorf("passwords do not match")
		}
	}
	return password, nil
}

// The directory is trusted by the operator. We never truncate or follow an
// existing destination. A fresh path is committed exclusively, while an
// explicitly forced replacement installs a new owner-only file.
func writeKeyfile(path string, wallet *kms.Wallet, force bool) error {
	checkDestination := func() error {
		st, err := os.Lstat(path)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if !force {
			return fmt.Errorf("%s already exists (use --force to overwrite)", path)
		}
		if !st.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular output file; existing path preserved", path)
		}
		return nil
	}
	if err := checkDestination(); err != nil {
		return err
	}
	password, err := keyfilePassword(true)
	if err != nil {
		return err
	}
	data, err := wallet.ExportEncrypted(password)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".kms-keyfile-*")
	if err != nil {
		return err
	}
	temporary := f.Name()
	defer os.Remove(temporary) // only the temp file created by this call
	if _, err := f.Write(append(data, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if force {
		if err := checkDestination(); err != nil {
			return err
		}
		// Rename replaces the directory entry, not the old file's
		// inode (which could have hardlinks elsewhere).
		if err := os.Rename(temporary, path); err != nil {
			return err
		}
	} else {
		// Link fails if a different process created any destination
		// entry since the preflight, so a fresh write never overwrites.
		if err := os.Link(temporary, path); err != nil {
			return err
		}
	}
	fmt.Printf("keyfile: %s (encrypted, scrypt + AES-256-GCM)\n", path)
	return nil
}

func printWallet(wallet *kms.Wallet) {
	fmt.Printf("address: %s\n", wallet.Address())
	fmt.Printf("pubkey:  0x%s\n", hex.EncodeToString(wallet.PublicKey()))
	if wallet.FromMnemonic() {
		fmt.Printf("path:    %s\n", kms.DerivationPath(wallet.Account()))
	}
}

// Validate the complete option stream before flag.Parse applies it. The Go
// flag package ordinarily accepts repeated flags and stops at the first
// positional operand; neither behavior is safe for key or signature intent.
func parseCommandFlags(fs *flag.FlagSet, args []string) error {
	seen := map[string]bool{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" && i == len(args)-1 {
			break
		}
		if arg == "-h" || arg == "--help" || arg == "-help" || arg == "--h" {
			if len(args) != 1 {
				return fmt.Errorf("help must be requested alone")
			}
			return fs.Parse(args)
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" || arg == "--" {
			return fmt.Errorf("unexpected positional argument")
		}
		name, value, explicit := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-"), "=")
		f := fs.Lookup(name)
		if f == nil {
			return fmt.Errorf("unknown command option")
		}
		if seen[name] {
			return fmt.Errorf("repeated option --%s", name)
		}
		seen[name] = true
		if b, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && b.IsBoolFlag() {
			// flag.Parse reports the raw value on a malformed boolean. Validate
			// with the same grammar first; a pasted private value is not a diagnostic.
			if explicit {
				if _, err := strconv.ParseBool(value); err != nil {
					return fmt.Errorf("invalid boolean value for --%s", name)
				}
			}
			continue
		}
		if !explicit {
			if i+1 == len(args) || strings.HasPrefix(args[i+1], "-") {
				return fmt.Errorf("missing value for --%s (use --%s=VALUE for values starting with '-')", name, name)
			}
			i++
		}
	}
	return fs.Parse(args)
}

// Parse the account in the documented hardened index range before narrowing
// to uint32. Refuse octal, hex, and noncanonical leading zeros rather than
// silently interpreting an existing operator argument as another account.
func parseAccount(raw string) (uint32, error) {
	if raw == "" || (len(raw) > 1 && raw[0] == '0') {
		return 0, fmt.Errorf("account must be a canonical decimal index in [0, 2^31)")
	}
	for _, ch := range raw {
		if ch < '0' || ch > '9' {
			return 0, fmt.Errorf("account must be a canonical decimal index in [0, 2^31)")
		}
	}
	n, err := strconv.ParseUint(raw, 10, 31)
	if err != nil {
		return 0, fmt.Errorf("account must be a canonical decimal index in [0, 2^31)")
	}
	return uint32(n), nil
}

func cmdCreate(args []string) error {
	fs := flag.NewFlagSet("create", flag.ExitOnError)
	words := fs.String("words", "24", "mnemonic length: 12 or 24")
	account := fs.String("account", "0", "canonical decimal account index [0, 2^31)")
	out := fs.String("out", "", "write encrypted keyfile to this path")
	showMnemonic := fs.Bool("show-mnemonic", false, "print the mnemonic once (write it down offline)")
	force := fs.Bool("force", false, "overwrite --out if it exists")
	if err := parseCommandFlags(fs, args); err != nil {
		return err
	}

	index, err := parseAccount(*account)
	if err != nil {
		return err
	}
	if *words != "12" && *words != "24" {
		return fmt.Errorf("words must be 12 or 24")
	}
	if *force && *out == "" {
		return fmt.Errorf("--force requires --out")
	}
	wordCount, _ := strconv.Atoi(*words)
	if *out == "" && !*showMnemonic {
		return fmt.Errorf("refusing to create an unrecoverable wallet: " +
			"pass --out keyfile.json and/or --show-mnemonic")
	}
	wallet, mnemonic, err := kms.NewWallet(kms.Options{
		Words: wordCount, Account: index,
		Passphrase: os.Getenv("KMS_PASSPHRASE"),
	})
	if err != nil {
		return err
	}
	printWallet(wallet)
	if *out != "" {
		if err := writeKeyfile(*out, wallet, *force); err != nil {
			return err
		}
	}
	if *showMnemonic {
		fmt.Println("\nWARNING: write this mnemonic down offline. Anyone who")
		fmt.Println("reads it controls the funds. It will not be shown again.")
		fmt.Printf("\nmnemonic: %s\n", mnemonic)
	} else if *out != "" {
		fmt.Println("mnemonic not shown (re-run create with --show-mnemonic " +
			"for a new wallet if you need a paper backup)")
	}
	return nil
}

// cmdRestore implements restore (show address, optionally save a
// keyfile) and export (mnemonic -> encrypted keyfile, --out required).
func cmdRestore(args []string, export bool) error {
	name := "restore"
	if export {
		name = "export"
	}
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	account := fs.String("account", "0", "canonical decimal account index [0, 2^31)")
	out := fs.String("out", "", "write encrypted keyfile to this path")
	force := fs.Bool("force", false, "overwrite --out if it exists")
	if err := parseCommandFlags(fs, args); err != nil {
		return err
	}
	index, err := parseAccount(*account)
	if err != nil {
		return err
	}
	if *force && *out == "" {
		return fmt.Errorf("--force requires --out")
	}
	if export && *out == "" {
		return fmt.Errorf("export requires --out keyfile.json")
	}
	mnemonic, err := promptSecret([]string{"KMS_MNEMONIC"}, "Mnemonic: ")
	if err != nil {
		return err
	}
	wallet, err := kms.WalletFromMnemonic(mnemonic, kms.Options{
		Account: index, Passphrase: os.Getenv("KMS_PASSPHRASE"),
	})
	if err != nil {
		return err
	}
	printWallet(wallet)
	if *out != "" {
		return writeKeyfile(*out, wallet, *force)
	}
	return nil
}

func readKeyfileInput(path string) ([]byte, error) {
	// Reject known non-regular paths before opening. Linux additionally uses
	// nonblocking/no-follow open; elsewhere the directory must be trusted.
	initial, err := os.Lstat(path)
	if err != nil || !initial.Mode().IsRegular() || initial.Size() < 1 || initial.Size() > kms.MaxEncryptedKeyfileBytes {
		return nil, fmt.Errorf("keyfile input must be a bounded regular file")
	}
	file, err := openKeyfileRead(path)
	if err != nil {
		return nil, fmt.Errorf("keyfile input could not be opened")
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() || !os.SameFile(initial, st) ||
		st.Size() != initial.Size() || !st.ModTime().Equal(initial.ModTime()) || st.Size() < 1 || st.Size() > kms.MaxEncryptedKeyfileBytes {
		return nil, fmt.Errorf("keyfile input changed before read")
	}
	data, err := io.ReadAll(io.LimitReader(file, st.Size()+1))
	after, statErr := file.Stat()
	if err != nil || statErr != nil || int64(len(data)) != st.Size() ||
		after.Size() != st.Size() || !after.ModTime().Equal(st.ModTime()) {
		clear(data)
		return nil, fmt.Errorf("keyfile input changed while reading")
	}
	return data, nil
}

func loadKeyfile(path string) (*kms.Wallet, error) {
	data, err := readKeyfileInput(path)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("keyfile input is not valid UTF-8")
	}
	password, err := keyfilePassword(false)
	if err != nil {
		return nil, err
	}
	return kms.ImportEncrypted(data, password)
}

func cmdImport(args []string) error {
	fs := flag.NewFlagSet("import", flag.ExitOnError)
	keyfile := fs.String("keyfile", "", "encrypted keyfile path")
	if err := parseCommandFlags(fs, args); err != nil {
		return err
	}
	if *keyfile == "" {
		return fmt.Errorf("import requires --keyfile")
	}
	wallet, err := loadKeyfile(*keyfile)
	if err != nil {
		return err
	}
	printWallet(wallet)
	fmt.Println("keyfile decrypted OK (seed not shown)")
	return nil
}

func cmdSign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keyfile := fs.String("keyfile", "", "encrypted keyfile path")
	message := fs.String("message", "", "message to sign")
	if err := parseCommandFlags(fs, args); err != nil {
		return err
	}
	if *keyfile == "" || *message == "" {
		return fmt.Errorf("sign requires --keyfile and --message")
	}
	wallet, err := loadKeyfile(*keyfile)
	if err != nil {
		return err
	}
	printWallet(wallet)
	fmt.Printf("signature: 0x%s\n", hex.EncodeToString(wallet.Sign([]byte(*message))))
	return nil
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	pubkeyHex := fs.String("pubkey", "", "Ed25519 public key, hex")
	message := fs.String("message", "", "message that was signed")
	signatureHex := fs.String("signature", "", "Ed25519 signature, hex")
	if err := parseCommandFlags(fs, args); err != nil {
		return err
	}
	if *pubkeyHex == "" || *message == "" || *signatureHex == "" {
		return fmt.Errorf("verify requires --pubkey, --message and --signature")
	}
	pubkey, err := hex.DecodeString(strings.TrimPrefix(*pubkeyHex, "0x"))
	if err != nil || len(pubkey) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid --pubkey (want %d bytes hex)", ed25519.PublicKeySize)
	}
	signature, err := hex.DecodeString(strings.TrimPrefix(*signatureHex, "0x"))
	if err != nil || len(signature) != ed25519.SignatureSize {
		return fmt.Errorf("invalid --signature (want %d bytes hex)", ed25519.SignatureSize)
	}
	address, err := kms.AddressFromPubKey(ed25519.PublicKey(pubkey))
	if err != nil {
		return err
	}
	fmt.Printf("address: %s\n", address)
	if !kms.Verify(ed25519.PublicKey(pubkey), []byte(*message), signature) {
		return fmt.Errorf("signature INVALID")
	}
	fmt.Println("signature valid")
	return nil
}
