// Command moltsign is a zero-dependency Ed25519 signing CLI for molt releases.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/molt"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	var err error
	switch args[0] {
	case "keygen":
		err = runKeygen(args[1:], stdout, stderr)
	case "sign":
		err = runSign(args[1:], stdout, stderr)
	case "verify":
		err = runVerify(args[1:], stdout, stderr)
	case "sign-keys":
		err = runSignKeys(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "moltsign: unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}

	if err != nil {
		_, _ = fmt.Fprintf(stderr, "moltsign: %v\n", err)
		return 1
	}
	return 0
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `Usage: moltsign <command> [flags] [args]

Commands:
  keygen     Generate an Ed25519 key pair
  sign       Sign one app's release file and write a detached .sig file
  verify     Verify a file against a detached .sig file and public key
  sign-keys  Validate and sign a signing-keys.json rotation manifest

sign and verify require --app and --version; sign-keys requires --app. A signed
checksums file may list only this app's files from this release: a cumulative
file, or one covering several apps, defeats the signature.`)
}

func appVersion(app, version string) (string, molt.Version, error) {
	if strings.TrimSpace(app) == "" {
		return "", molt.Version{}, errors.New("--app is required")
	}
	ver, err := molt.ParseVersion(version)
	if err != nil {
		return "", molt.Version{}, fmt.Errorf("--version: %w", err)
	}
	return app, ver, nil
}

func runKeygen(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	kid := fs.String("kid", fmt.Sprintf("key-%s", time.Now().UTC().Format("20060102")), "key identifier")
	outPriv := fs.String("out-priv", "", "write PKCS#8 PEM private key to file (0600)")
	outPub := fs.String("out-pub", "", "write PKIX PEM public key to file (0644)")
	jsonOut := fs.Bool("json", false, "output key metadata as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	pub, priv, err := molt.GenerateKeypair()
	if err != nil {
		return fmt.Errorf("generating keypair: %w", err)
	}
	pubPEM, err := molt.EncodePublicKeyPEM(pub)
	if err != nil {
		return err
	}
	privPEM, err := molt.EncodePrivateKeyPEM(priv)
	if err != nil {
		return err
	}
	pubB64 := molt.EncodePublicKeyBase64(pub)

	if *outPriv != "" {
		if err := os.WriteFile(*outPriv, privPEM, 0o600); err != nil {
			return fmt.Errorf("writing private key %s: %w", *outPriv, err)
		}
	}
	if *outPub != "" {
		if err := os.WriteFile(*outPub, pubPEM, 0o644); err != nil {
			return fmt.Errorf("writing public key %s: %w", *outPub, err)
		}
	}

	if *jsonOut {
		payload := map[string]string{
			"kid":        *kid,
			"public_b64": pubB64,
			"public_pem": string(pubPEM),
		}
		if *outPriv == "" {
			payload["private_pem"] = string(privPEM)
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(payload)
	}

	_, _ = fmt.Fprintf(stdout, "KID: %s\n", *kid)
	_, _ = fmt.Fprintf(stdout, "Public (base64): %s\n", pubB64)
	if *outPub != "" {
		_, _ = fmt.Fprintf(stdout, "Public key written to: %s\n", *outPub)
	} else {
		_, _ = fmt.Fprintf(stdout, "\n%s", string(pubPEM))
	}
	if *outPriv != "" {
		_, _ = fmt.Fprintf(stdout, "Private key written to: %s\n", *outPriv)
	} else {
		_, _ = fmt.Fprintf(stdout, "\n%s", string(privPEM))
	}
	return nil
}

func runSign(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keySpec := fs.String("key", "", "private key file path or environment variable name (or env:VAR)")
	kid := fs.String("kid", "", "signing key identifier")
	app := fs.String("app", "", "application name the release is signed for")
	versionFlag := fs.String("version", "", "release version the file belongs to")
	outPath := fs.String("out", "", "signature output file path (defaults to <file>.sig)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("sign requires exactly one file argument")
	}
	if strings.TrimSpace(*keySpec) == "" {
		return fmt.Errorf("--key is required")
	}
	if strings.TrimSpace(*kid) == "" {
		return fmt.Errorf("--kid is required")
	}
	appName, ver, err := appVersion(*app, *versionFlag)
	if err != nil {
		return err
	}

	target := fs.Arg(0)
	privRaw, err := loadKeyMaterial(*keySpec)
	if err != nil {
		return fmt.Errorf("loading private key: %w", err)
	}
	priv, err := molt.ParsePrivateKey(privRaw)
	if err != nil {
		return fmt.Errorf("parsing private key: %w", err)
	}

	payload, err := os.ReadFile(target)
	if err != nil {
		return fmt.Errorf("reading %s: %w", target, err)
	}
	sigBytes, err := molt.Sign(priv, *kid, appName, ver, payload)
	if err != nil {
		return fmt.Errorf("signing %s: %w", target, err)
	}
	sigBytes = append(sigBytes, '\n')

	dst := *outPath
	if dst == "" {
		dst = target + ".sig"
	}
	if err := os.WriteFile(dst, sigBytes, 0o644); err != nil {
		return fmt.Errorf("writing signature %s: %w", dst, err)
	}
	_, _ = fmt.Fprintf(stdout, "Signed %s -> %s (kid=%s)\n", target, dst, *kid)
	return nil
}

func runVerify(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pubSpec := fs.String("pub", "", "public key file path, env:VAR, or base64/hex key")
	sigPath := fs.String("sig", "", "detached signature file path (defaults to <file>.sig)")
	kid := fs.String("kid", "", "expected key identifier (optional; defaults to kid in signature)")
	app := fs.String("app", "", "application name the release was signed for")
	versionFlag := fs.String("version", "", "release version the file belongs to")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("verify requires exactly one file argument")
	}
	if strings.TrimSpace(*pubSpec) == "" {
		return fmt.Errorf("--pub is required")
	}
	appName, ver, err := appVersion(*app, *versionFlag)
	if err != nil {
		return err
	}

	target := fs.Arg(0)
	sigFile := *sigPath
	if sigFile == "" {
		sigFile = target + ".sig"
	}

	sigBytes, err := os.ReadFile(sigFile)
	if err != nil {
		return fmt.Errorf("reading signature %s: %w", sigFile, err)
	}
	parsedSig, _, err := molt.ParseSignature(sigBytes)
	if err != nil {
		return err
	}

	effectiveKID := strings.TrimSpace(*kid)
	if effectiveKID == "" {
		effectiveKID = parsedSig.KID
	}

	pubRaw, err := loadKeyMaterial(*pubSpec)
	if err != nil {
		return fmt.Errorf("loading public key: %w", err)
	}
	pubKey, err := molt.ParsePublicKey(effectiveKID, pubRaw)
	if err != nil {
		return err
	}

	payload, err := os.ReadFile(target)
	if err != nil {
		return fmt.Errorf("reading %s: %w", target, err)
	}

	verifier := &molt.Verifier{PublicKeys: []molt.PublicKey{pubKey}}
	verifiedKID, err := verifier.Verify(appName, ver, payload, sigBytes, nil, nil)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "Verified %s (kid=%s)\n", target, verifiedKID)
	return nil
}

func runSignKeys(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("sign-keys", flag.ContinueOnError)
	fs.SetOutput(stderr)
	rootKeySpec := fs.String("root-key", "", "root private key file path or environment variable name (or env:VAR)")
	rootKID := fs.String("root-kid", "", "root key identifier")
	app := fs.String("app", "", "application name the key list is signed for")
	outPath := fs.String("out", "", "signature output file path (defaults to <signing-keys.json>.sig)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("sign-keys requires exactly one signing-keys.json file argument")
	}
	appName := strings.TrimSpace(*app)
	if appName == "" {
		return fmt.Errorf("--app is required")
	}
	if strings.TrimSpace(*rootKeySpec) == "" {
		return fmt.Errorf("--root-key is required")
	}
	if strings.TrimSpace(*rootKID) == "" {
		return fmt.Errorf("--root-kid is required")
	}

	target := fs.Arg(0)
	docBytes, err := os.ReadFile(target)
	if err != nil {
		return fmt.Errorf("reading %s: %w", target, err)
	}
	privRaw, err := loadKeyMaterial(*rootKeySpec)
	if err != nil {
		return fmt.Errorf("loading root private key: %w", err)
	}
	priv, err := molt.ParsePrivateKey(privRaw)
	if err != nil {
		return fmt.Errorf("parsing root private key: %w", err)
	}

	sigBytes, err := molt.SignSigningKeys(priv, *rootKID, appName, docBytes)
	if err != nil {
		return fmt.Errorf("signing %s: %w", target, err)
	}
	sigBytes = append(sigBytes, '\n')

	dst := *outPath
	if dst == "" {
		dst = target + ".sig"
	}
	if err := os.WriteFile(dst, sigBytes, 0o644); err != nil {
		return fmt.Errorf("writing signature %s: %w", dst, err)
	}
	_, _ = fmt.Fprintf(stdout, "Signed %s -> %s (root-kid=%s)\n", target, dst, *rootKID)
	return nil
}

func loadKeyMaterial(spec string) (string, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return "", fmt.Errorf("empty key specification")
	}
	if varName, ok := strings.CutPrefix(spec, "env:"); ok {
		val := strings.TrimSpace(os.Getenv(varName))
		if val == "" {
			return "", fmt.Errorf("environment variable %q is empty", varName)
		}
		return val, nil
	}
	if data, err := os.ReadFile(spec); err == nil {
		return string(data), nil
	}
	if envVal := strings.TrimSpace(os.Getenv(spec)); envVal != "" {
		return envVal, nil
	}
	// Allow inline PEM/base64/hex public key material directly.
	if strings.Contains(spec, "-----BEGIN") || len(spec) >= 40 {
		return spec, nil
	}
	return "", fmt.Errorf("key %q not found as file or environment variable", spec)
}
