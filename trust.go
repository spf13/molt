package molt

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
)

// DomainSeparator is prepended to all payloads before Ed25519 signing and verification.
const DomainSeparator = "molt-v1\x00"

// PublicKey pairs a stable key identifier with an Ed25519 public key.
type PublicKey struct {
	KID string
	Key ed25519.PublicKey
}

// Signature is the detached JSON signature format produced by Sign and moltsign.
type Signature struct {
	Version int    `json:"v"`
	KID     string `json:"kid"`
	Sig     string `json:"sig"`
}

// SigningKeysDoc is the root-signed rotation document for Tier 2 (offline root + online CI keys).
type SigningKeysDoc struct {
	Version     int               `json:"v"`
	Keys        []SigningKeyEntry `json:"keys"`
	RevokedKIDs []string          `json:"revoked_kids,omitempty"`
}

// SigningKeyEntry represents a time-bounded CI signing key in SigningKeysDoc.
type SigningKeyEntry struct {
	KID       string `json:"kid"`
	Pub       string `json:"pub"`
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
}

// GenerateKeypair generates a fresh Ed25519 key pair using crypto/rand.
func GenerateKeypair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// EncodePublicKeyPEM encodes an Ed25519 public key as a PKIX PEM block.
func EncodePublicKeyPEM(pub ed25519.PublicKey) ([]byte, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid ed25519 public key length %d", len(pub))
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("marshaling public key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// EncodePrivateKeyPEM encodes an Ed25519 private key as a PKCS#8 PEM block.
func EncodePrivateKeyPEM(priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid ed25519 private key length %d", len(priv))
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshaling private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// EncodePublicKeyBase64 encodes an Ed25519 public key as standard base64.
func EncodePublicKeyBase64(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

// EncodePrivateKeyBase64 encodes an Ed25519 private key as standard base64.
func EncodePrivateKeyBase64(priv ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(priv)
}

// ParsePublicKey parses an Ed25519 public key encoded as PEM, hex, or base64.
func ParsePublicKey(kid, encoded string) (PublicKey, error) {
	kid = strings.TrimSpace(kid)
	if kid == "" {
		return PublicKey{}, fmt.Errorf("empty key ID")
	}
	pub, err := parseRawPublicKey(encoded)
	if err != nil {
		return PublicKey{}, fmt.Errorf("parsing public key %q: %w", kid, err)
	}
	return PublicKey{KID: kid, Key: pub}, nil
}

func parseRawPublicKey(encoded string) (ed25519.PublicKey, error) {
	s := strings.TrimSpace(encoded)
	if s == "" {
		return nil, fmt.Errorf("empty public key")
	}
	if strings.Contains(s, "-----BEGIN") {
		block, _ := pem.Decode([]byte(s))
		if block == nil {
			return nil, fmt.Errorf("invalid PEM block")
		}
		if len(block.Bytes) == ed25519.PublicKeySize {
			return ed25519.PublicKey(slices.Clone(block.Bytes)), nil
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parsing PKIX public key: %w", err)
		}
		pub, ok := parsed.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("PEM key is %T, want ed25519.PublicKey", parsed)
		}
		return pub, nil
	}

	if len(s) == ed25519.PublicKeySize*2 {
		if raw, err := hex.DecodeString(s); err == nil && len(raw) == ed25519.PublicKeySize {
			return ed25519.PublicKey(raw), nil
		}
	}

	if raw, err := decodeBase64Any(s); err == nil && len(raw) == ed25519.PublicKeySize {
		return ed25519.PublicKey(raw), nil
	}
	return nil, fmt.Errorf("unsupported public key encoding")
}

// ParsePrivateKey parses an Ed25519 private key encoded as PEM (PKCS#8), hex,
// or base64 (either 32-byte seed or 64-byte expanded private key).
func ParsePrivateKey(encoded string) (ed25519.PrivateKey, error) {
	s := strings.TrimSpace(encoded)
	if s == "" {
		return nil, fmt.Errorf("empty private key")
	}
	if strings.Contains(s, "-----BEGIN") {
		block, _ := pem.Decode([]byte(s))
		if block == nil {
			return nil, fmt.Errorf("invalid PEM block")
		}
		if len(block.Bytes) == ed25519.PrivateKeySize {
			return ed25519.PrivateKey(slices.Clone(block.Bytes)), nil
		}
		if len(block.Bytes) == ed25519.SeedSize {
			return ed25519.NewKeyFromSeed(block.Bytes), nil
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parsing PKCS8 private key: %w", err)
		}
		priv, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("PEM key is %T, want ed25519.PrivateKey", parsed)
		}
		return priv, nil
	}

	if len(s) == ed25519.PrivateKeySize*2 || len(s) == ed25519.SeedSize*2 {
		if raw, err := hex.DecodeString(s); err == nil {
			if len(raw) == ed25519.PrivateKeySize {
				return ed25519.PrivateKey(raw), nil
			}
			if len(raw) == ed25519.SeedSize {
				return ed25519.NewKeyFromSeed(raw), nil
			}
		}
	}

	if raw, err := decodeBase64Any(s); err == nil {
		if len(raw) == ed25519.PrivateKeySize {
			return ed25519.PrivateKey(raw), nil
		}
		if len(raw) == ed25519.SeedSize {
			return ed25519.NewKeyFromSeed(raw), nil
		}
	}

	return nil, fmt.Errorf("unsupported private key encoding")
}

func decodeBase64Any(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

func domainPayload(payload []byte) []byte {
	msg := make([]byte, len(DomainSeparator)+len(payload))
	copy(msg, DomainSeparator)
	copy(msg[len(DomainSeparator):], payload)
	return msg
}

// Sign signs payload with domain separation ("molt-v1\x00" || payload) and returns
// compact detached JSON signature bytes.
func Sign(priv ed25519.PrivateKey, kid string, payload []byte) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid ed25519 private key length %d", len(priv))
	}
	kid = strings.TrimSpace(kid)
	if kid == "" {
		return nil, fmt.Errorf("empty key ID")
	}
	sig := ed25519.Sign(priv, domainPayload(payload))
	doc := Signature{
		Version: 1,
		KID:     kid,
		Sig:     base64.StdEncoding.EncodeToString(sig),
	}
	return json.Marshal(doc)
}

// Verifier verifies detached Ed25519 signatures using Tier 1 embedded PublicKeys
// and/or Tier 2 offline RootKeys delegating to a signed signing-keys.json document.
type Verifier struct {
	PublicKeys []PublicKey
	RootKeys   []PublicKey
	Now        func() time.Time
}

func (v *Verifier) now() time.Time {
	if v != nil && v.Now != nil {
		return v.Now().UTC()
	}
	return time.Now().UTC()
}

// ParseSignature decodes and validates the structure of a detached signature.
func ParseSignature(sigBytes []byte) (Signature, []byte, error) {
	trimmed := bytes.TrimSpace(sigBytes)
	if len(trimmed) == 0 {
		return Signature{}, nil, ErrSignatureMissing
	}
	var sig Signature
	if err := json.Unmarshal(trimmed, &sig); err != nil {
		return Signature{}, nil, fmt.Errorf("%w: %v", ErrSignatureInvalid, err)
	}
	if sig.Version != 1 {
		return Signature{}, nil, fmt.Errorf("%w: unsupported version %d", ErrSignatureInvalid, sig.Version)
	}
	if strings.TrimSpace(sig.KID) == "" {
		return Signature{}, nil, fmt.Errorf("%w: empty kid", ErrSignatureInvalid)
	}
	rawSig, err := base64.StdEncoding.DecodeString(sig.Sig)
	if err != nil || len(rawSig) != ed25519.SignatureSize {
		return Signature{}, nil, fmt.Errorf("%w: malformed signature bytes", ErrSignatureInvalid)
	}
	return sig, rawSig, nil
}

// VerifySigningKeys verifies signing-keys.json using its detached signature against RootKeys.
func (v *Verifier) VerifySigningKeys(docBytes, sigBytes []byte) (*SigningKeysDoc, error) {
	if len(v.RootKeys) == 0 {
		return nil, ErrKeyUnknown
	}
	sig, rawSig, err := ParseSignature(sigBytes)
	if err != nil {
		return nil, err
	}
	rootKey, ok := lookupKey(v.RootKeys, sig.KID)
	if !ok {
		return nil, fmt.Errorf("%w: root kid %q", ErrKeyUnknown, sig.KID)
	}
	if !ed25519.Verify(rootKey, domainPayload(docBytes), rawSig) {
		return nil, fmt.Errorf("%w: signing-keys.json root signature failed", ErrSignatureInvalid)
	}

	var doc SigningKeysDoc
	if err := json.Unmarshal(docBytes, &doc); err != nil {
		return nil, fmt.Errorf("%w: invalid signing-keys.json: %v", ErrSignatureInvalid, err)
	}
	if doc.Version != 1 {
		return nil, fmt.Errorf("%w: unsupported signing-keys.json version %d", ErrSignatureInvalid, doc.Version)
	}
	return &doc, nil
}

// Verify checks sigBytes over payload. When RootKeys are configured and
// signingKeysJSON is supplied, it verifies signing-keys.json against RootKeys,
// enforces revoked_kids and key validity windows, and supports rotated CI keys.
// Returns the verified signing key ID on success.
func (v *Verifier) Verify(payload, sigBytes, signingKeysJSON, signingKeysSig []byte) (string, error) {
	sig, rawSig, err := ParseSignature(sigBytes)
	if err != nil {
		return "", err
	}

	var verifiedDoc *SigningKeysDoc
	if len(v.RootKeys) > 0 && (len(bytes.TrimSpace(signingKeysJSON)) > 0 || len(bytes.TrimSpace(signingKeysSig)) > 0) {
		if len(bytes.TrimSpace(signingKeysJSON)) == 0 {
			return "", fmt.Errorf("%w: signing-keys.json empty", ErrSignatureInvalid)
		}
		doc, err := v.VerifySigningKeys(signingKeysJSON, signingKeysSig)
		if err != nil {
			return "", err
		}
		verifiedDoc = doc

		if slices.Contains(doc.RevokedKIDs, sig.KID) {
			return "", fmt.Errorf("%w: %q", ErrKeyRevoked, sig.KID)
		}
	}

	// Check rotated keys from verified signing-keys.json first if present.
	if verifiedDoc != nil {
		if entry, ok := lookupSigningKeyEntry(verifiedDoc.Keys, sig.KID); ok {
			pub, err := parseRawPublicKey(entry.Pub)
			if err != nil {
				return "", fmt.Errorf("%w: invalid public key for %q: %v", ErrSignatureInvalid, sig.KID, err)
			}
			notBefore, err := time.Parse(time.RFC3339, entry.NotBefore)
			if err != nil {
				return "", fmt.Errorf("%w: invalid not_before for %q: %v", ErrSignatureInvalid, sig.KID, err)
			}
			notAfter, err := time.Parse(time.RFC3339, entry.NotAfter)
			if err != nil {
				return "", fmt.Errorf("%w: invalid not_after for %q: %v", ErrSignatureInvalid, sig.KID, err)
			}
			now := v.now()
			if notAfter.Before(notBefore) || now.Before(notBefore) || now.After(notAfter) {
				return "", fmt.Errorf("%w: %q valid [%s, %s], now %s",
					ErrKeyExpired, sig.KID, notBefore.Format(time.RFC3339), notAfter.Format(time.RFC3339), now.Format(time.RFC3339))
			}
			if !ed25519.Verify(pub, domainPayload(payload), rawSig) {
				return "", fmt.Errorf("%w: signature mismatch for %q", ErrSignatureInvalid, sig.KID)
			}
			return sig.KID, nil
		}
	}

	// Fall back to Tier 1 embedded PublicKeys (still subject to revocation check above).
	if pub, ok := lookupKey(v.PublicKeys, sig.KID); ok {
		if !ed25519.Verify(pub, domainPayload(payload), rawSig) {
			return "", fmt.Errorf("%w: signature mismatch for %q", ErrSignatureInvalid, sig.KID)
		}
		return sig.KID, nil
	}

	return "", fmt.Errorf("%w: %q", ErrKeyUnknown, sig.KID)
}

func lookupKey(keys []PublicKey, kid string) (ed25519.PublicKey, bool) {
	for _, k := range keys {
		if k.KID == kid && len(k.Key) == ed25519.PublicKeySize {
			return k.Key, true
		}
	}
	return nil, false
}

func lookupSigningKeyEntry(entries []SigningKeyEntry, kid string) (SigningKeyEntry, bool) {
	for _, e := range entries {
		if e.KID == kid {
			return e, true
		}
	}
	return SigningKeyEntry{}, false
}

// ParseChecksums parses a standard SHA-256 checksums file (GoReleaser / sha256sum format).
func ParseChecksums(data []byte) (map[string]string, error) {
	out := make(map[string]string)
	sc := bufio.NewScanner(bytes.NewReader(data))
	lineNum := 0
	for sc.Scan() {
		lineNum++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return nil, fmt.Errorf("checksums line %d: expected '<sha256> <filename>'", lineNum)
		}
		sum := strings.ToLower(fields[0])
		if !isValidSHA256Hex(sum) {
			return nil, fmt.Errorf("checksums line %d: invalid sha256 %q", lineNum, fields[0])
		}
		// Preserve filenames containing spaces by taking everything after the hash + separator.
		rest := strings.TrimSpace(line[len(fields[0]):])
		name := strings.TrimPrefix(rest, "*")
		name = strings.TrimPrefix(name, "./")
		if name == "" {
			return nil, fmt.Errorf("checksums line %d: empty filename", lineNum)
		}
		out[name] = sum
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scanning checksums: %w", err)
	}
	return out, nil
}

func isValidSHA256Hex(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// SHA256Bytes returns the lowercase hex SHA-256 digest of data.
func SHA256Bytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// SHA256File computes the lowercase hex SHA-256 digest of the file at path.
func SHA256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VerifySHA256 verifies that the file at path matches expectedHex in constant time.
func VerifySHA256(path, expectedHex string) (string, error) {
	want := strings.ToLower(strings.TrimSpace(expectedHex))
	if !isValidSHA256Hex(want) {
		return "", fmt.Errorf("%w: invalid expected sha256 %q", ErrChecksumMismatch, expectedHex)
	}
	got, err := SHA256File(path)
	if err != nil {
		return "", err
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return got, fmt.Errorf("%w: got %s, want %s", ErrChecksumMismatch, got, want)
	}
	return got, nil
}
