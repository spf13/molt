package molt

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// testVer parses a version used by the security tests.
func testVer(t *testing.T, s string) Version {
	t.Helper()
	v, err := ParseVersion(s)
	if err != nil {
		t.Fatalf("ParseVersion(%q): %v", s, err)
	}
	return v
}

// signRelease signs a release payload for app and version.
func signRelease(t *testing.T, priv ed25519.PrivateKey, kid, app, version string, payload []byte) []byte {
	t.Helper()
	sig, err := Sign(priv, kid, app, testVer(t, version), payload)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return sig
}

// signKeyList signs a signing-keys.json document for app.
func signKeyList(t *testing.T, priv ed25519.PrivateKey, kid, app string, doc []byte) []byte {
	t.Helper()
	sig, err := SignSigningKeys(priv, kid, app, doc)
	if err != nil {
		t.Fatalf("SignSigningKeys: %v", err)
	}
	return sig
}

func TestKeyParsingFormats(t *testing.T) {
	pub, priv, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	pubPEM, err := EncodePublicKeyPEM(pub)
	if err != nil {
		t.Fatalf("EncodePublicKeyPEM: %v", err)
	}
	privPEM, err := EncodePrivateKeyPEM(priv)
	if err != nil {
		t.Fatalf("EncodePrivateKeyPEM: %v", err)
	}

	pubInputs := map[string]string{
		"pem":    string(pubPEM),
		"base64": EncodePublicKeyBase64(pub),
		"hex":    hex.EncodeToString(pub),
	}
	for name, enc := range pubInputs {
		t.Run("pub_"+name, func(t *testing.T) {
			pk, err := ParsePublicKey("k1", enc)
			if err != nil {
				t.Fatalf("ParsePublicKey(%s): %v", name, err)
			}
			if !pk.Key.Equal(pub) {
				t.Fatalf("parsed public key mismatch")
			}
		})
	}

	privInputs := map[string]string{
		"pem":      string(privPEM),
		"base64":   EncodePrivateKeyBase64(priv),
		"hex":      hex.EncodeToString(priv),
		"seed_hex": hex.EncodeToString(priv.Seed()),
		"seed_b64": EncodePublicKeyBase64(ed25519.PublicKey(priv.Seed())),
	}
	for name, enc := range privInputs {
		t.Run("priv_"+name, func(t *testing.T) {
			got, err := ParsePrivateKey(enc)
			if err != nil {
				t.Fatalf("ParsePrivateKey(%s): %v", name, err)
			}
			if !got.Equal(priv) {
				t.Fatalf("parsed private key mismatch")
			}
		})
	}
}

func TestVerifierFailClosedAndRotation(t *testing.T) {
	rootPub, rootPriv, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("root keygen: %v", err)
	}
	ciPub, ciPriv, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("ci keygen: %v", err)
	}
	oldPub, oldPriv, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("old keygen: %v", err)
	}
	unknownPub, unknownPriv, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("unknown keygen: %v", err)
	}
	_ = unknownPub

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	payload := []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  app_1.0.0_linux_amd64.tar.gz\n")

	keysDoc := SigningKeysDoc{
		Version: 2,
		Keys: []SigningKeyEntry{
			{
				KID:       "ci-2026-q2",
				Pub:       EncodePublicKeyBase64(ciPub),
				NotBefore: now.Add(-24 * time.Hour).Format(time.RFC3339),
				NotAfter:  now.Add(24 * time.Hour).Format(time.RFC3339),
			},
			{
				KID:       "ci-expired",
				Pub:       EncodePublicKeyBase64(oldPub),
				NotBefore: now.Add(-72 * time.Hour).Format(time.RFC3339),
				NotAfter:  now.Add(-1 * time.Hour).Format(time.RFC3339),
			},
		},
		RevokedKIDs: []string{"revoked-kid"},
	}
	keysDocBytes, err := json.Marshal(keysDoc)
	if err != nil {
		t.Fatalf("marshal keys doc: %v", err)
	}
	keysDocSig := signKeyList(t, rootPriv, "root-1", "demo", keysDocBytes)

	v := &Verifier{
		PublicKeys: []PublicKey{
			{KID: "revoked-kid", Key: oldPub},
			{KID: "pinned-1", Key: oldPub},
		},
		RootKeys: []PublicKey{{KID: "root-1", Key: rootPub}},
		Now:      func() time.Time { return now },
	}

	t.Run("missing signature fails closed", func(t *testing.T) {
		_, err := v.Verify("demo", testVer(t, "v0.2.0"), payload, nil, nil, nil)
		if !errors.Is(err, ErrSignatureMissing) {
			t.Fatalf("got err=%v, want ErrSignatureMissing", err)
		}
	})

	t.Run("malformed signature fails closed", func(t *testing.T) {
		_, err := v.Verify("demo", testVer(t, "v0.2.0"), payload, []byte("{not-json"), nil, nil)
		if !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("got err=%v, want ErrSignatureInvalid", err)
		}
	})

	t.Run("valid root-to-CI rotation succeeds", func(t *testing.T) {
		sig := signRelease(t, ciPriv, "ci-2026-q2", "demo", "v0.2.0", payload)
		kid, err := v.Verify("demo", testVer(t, "v0.2.0"), payload, sig, keysDocBytes, keysDocSig)
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if kid != "ci-2026-q2" {
			t.Fatalf("kid = %q, want ci-2026-q2", kid)
		}
	})

	t.Run("1-byte tampered payload fails", func(t *testing.T) {
		sig := signRelease(t, ciPriv, "ci-2026-q2", "demo", "v0.2.0", payload)
		tampered := append([]byte(nil), payload...)
		tampered[0] ^= 0x01
		_, err := v.Verify("demo", testVer(t, "v0.2.0"), tampered, sig, keysDocBytes, keysDocSig)
		if !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("got err=%v, want ErrSignatureInvalid", err)
		}
	})

	t.Run("unknown kid fails", func(t *testing.T) {
		sig := signRelease(t, unknownPriv, "unknown-kid", "demo", "v0.2.0", payload)
		_, err := v.Verify("demo", testVer(t, "v0.2.0"), payload, sig, keysDocBytes, keysDocSig)
		if !errors.Is(err, ErrKeyUnknown) {
			t.Fatalf("got err=%v, want ErrKeyUnknown", err)
		}
	})

	t.Run("expired CI key fails", func(t *testing.T) {
		sig := signRelease(t, oldPriv, "ci-expired", "demo", "v0.2.0", payload)
		_, err := v.Verify("demo", testVer(t, "v0.2.0"), payload, sig, keysDocBytes, keysDocSig)
		if !errors.Is(err, ErrKeyExpired) {
			t.Fatalf("got err=%v, want ErrKeyExpired", err)
		}
	})

	t.Run("not-yet-valid CI key fails", func(t *testing.T) {
		earlyVerifier := &Verifier{
			RootKeys: []PublicKey{{KID: "root-1", Key: rootPub}},
			Now:      func() time.Time { return now.Add(-48 * time.Hour) },
		}
		sig := signRelease(t, ciPriv, "ci-2026-q2", "demo", "v0.2.0", payload)
		_, err := earlyVerifier.Verify("demo", testVer(t, "v0.2.0"), payload, sig, keysDocBytes, keysDocSig)
		if !errors.Is(err, ErrKeyExpired) {
			t.Fatalf("got err=%v, want ErrKeyExpired", err)
		}
	})

	t.Run("revoked kid fails even if pinned in PublicKeys", func(t *testing.T) {
		sig := signRelease(t, oldPriv, "revoked-kid", "demo", "v0.2.0", payload)
		_, err := v.Verify("demo", testVer(t, "v0.2.0"), payload, sig, keysDocBytes, keysDocSig)
		if !errors.Is(err, ErrKeyRevoked) {
			t.Fatalf("got err=%v, want ErrKeyRevoked", err)
		}
	})

	t.Run("tampered signing-keys.json fails root verification", func(t *testing.T) {
		sig := signRelease(t, ciPriv, "ci-2026-q2", "demo", "v0.2.0", payload)
		tamperedDoc := append([]byte(nil), keysDocBytes...)
		tamperedDoc[len(tamperedDoc)-1] = ' '
		_, err := v.Verify("demo", testVer(t, "v0.2.0"), payload, sig, tamperedDoc, keysDocSig)
		if !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("got err=%v, want ErrSignatureInvalid", err)
		}
	})

	t.Run("domain separation prevents raw Ed25519 signature reuse", func(t *testing.T) {
		// Sign the bare payload, without the framing the verifier builds.
		rawSig := ed25519.Sign(oldPriv, payload)
		rawDoc, _ := json.Marshal(Signature{
			Version: signatureFormat,
			KID:     "pinned-1",
			Sig:     EncodePublicKeyBase64(ed25519.PublicKey(rawSig)),
		})
		publicOnly := &Verifier{PublicKeys: []PublicKey{{KID: "pinned-1", Key: oldPub}}}
		_, err := publicOnly.Verify("demo", testVer(t, "v0.2.0"), payload, rawDoc, nil, nil)
		if !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("got err=%v, want ErrSignatureInvalid", err)
		}
	})
}
