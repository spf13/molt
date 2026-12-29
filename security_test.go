package molt

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Security tests for the v0.3.0 signing format. Each one is an attack the
// fix must refuse.

func mustKeypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	return pub, priv
}

func secSigDoc(t *testing.T, priv ed25519.PrivateKey, kid string, payload []byte, msgDomain string, fields ...string) []byte {
	t.Helper()
	doc, err := marshalSignature(kid, ed25519.Sign(priv, signedMessage(msgDomain, payload, fields...)))
	if err != nil {
		t.Fatalf("marshalSignature: %v", err)
	}
	return doc
}

func TestSignatureFormat(t *testing.T) {
	pub, priv := mustKeypair(t)
	payload := []byte("checksums\n")
	ver := testVer(t, "v0.2.0")
	v := &Verifier{PublicKeys: []PublicKey{{KID: "k1", Key: pub}}}

	t.Run("v1 refused as retired", func(t *testing.T) {
		sig := secSigDoc(t, priv, "k1", payload, releaseDomain, "demo", "v0.2.0")
		sig = []byte(strings.Replace(string(sig), `"v":2`, `"v":1`, 1))
		_, err := v.Verify("demo", ver, payload, sig, nil, nil)
		if !errors.Is(err, ErrSignatureInvalid) || !strings.Contains(err.Error(), "retired") {
			t.Fatalf("v1 err = %v, want ErrSignatureInvalid mentioning retired", err)
		}
	})

	for _, n := range []string{"0", "3"} {
		t.Run("version "+n+" refused", func(t *testing.T) {
			sig := secSigDoc(t, priv, "k1", payload, releaseDomain, "demo", "v0.2.0")
			sig = []byte(strings.Replace(string(sig), `"v":2`, `"v":`+n, 1))
			if _, err := v.Verify("demo", ver, payload, sig, nil, nil); !errors.Is(err, ErrSignatureInvalid) {
				t.Fatalf("v%s err = %v, want ErrSignatureInvalid", n, err)
			}
		})
	}

	t.Run("empty kid refused", func(t *testing.T) {
		sig := []byte(fmt.Sprintf(`{"v":2,"kid":"","sig":%q}`, EncodePublicKeyBase64(make([]byte, ed25519.SignatureSize))))
		if _, err := v.Verify("demo", ver, payload, sig, nil, nil); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("err = %v, want ErrSignatureInvalid", err)
		}
	})

	t.Run("bad length refused", func(t *testing.T) {
		sig := []byte(fmt.Sprintf(`{"v":2,"kid":"k1","sig":%q}`, EncodePublicKeyBase64(make([]byte, 63))))
		if _, err := v.Verify("demo", ver, payload, sig, nil, nil); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("err = %v, want ErrSignatureInvalid", err)
		}
	})

	t.Run("trailing data refused", func(t *testing.T) {
		sig := append(signRelease(t, priv, "k1", "demo", "v0.2.0", payload), []byte(`{"v":2}`)...)
		if _, err := v.Verify("demo", ver, payload, sig, nil, nil); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("err = %v, want ErrSignatureInvalid", err)
		}
	})

	t.Run("unknown kid refused", func(t *testing.T) {
		sig := signRelease(t, priv, "other-kid", "demo", "v0.2.0", payload)
		if _, err := v.Verify("demo", ver, payload, sig, nil, nil); !errors.Is(err, ErrKeyUnknown) {
			t.Fatalf("err = %v, want ErrKeyUnknown", err)
		}
	})

	t.Run("empty signature refused", func(t *testing.T) {
		if _, err := v.Verify("demo", ver, payload, nil, nil, nil); !errors.Is(err, ErrSignatureMissing) {
			t.Fatalf("err = %v, want ErrSignatureMissing", err)
		}
	})
}

func TestSignedMessageBounds(t *testing.T) {
	pub, priv := mustKeypair(t)
	payload := []byte("checksums\n")

	t.Run("lengths stop an app and version boundary shift", func(t *testing.T) {
		left := signedMessage(releaseDomain, payload, "ab", "v1.0.0")
		right := signedMessage(releaseDomain, payload, "a", "bv1.0.0")
		if string(left) == string(right) {
			t.Fatal("app/version framing collides without the length prefixes")
		}
		v := &Verifier{PublicKeys: []PublicKey{{KID: "k1", Key: pub}}}
		sig := signRelease(t, priv, "k1", "ab", "v1.0.0", payload)
		if _, err := v.Verify("a", testVer(t, "v1.0.0"), payload, sig, nil, nil); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("app shift err = %v, want ErrSignatureInvalid", err)
		}
	})

	t.Run("build metadata must match exactly", func(t *testing.T) {
		v := &Verifier{PublicKeys: []PublicKey{{KID: "k1", Key: pub}}}
		sig := signRelease(t, priv, "k1", "demo", "v1.2.3+build.1", payload)
		if _, err := v.Verify("demo", testVer(t, "v1.2.3+build.2"), payload, sig, nil, nil); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("build mismatch err = %v, want ErrSignatureInvalid", err)
		}
		if _, err := v.Verify("demo", testVer(t, "v1.2.3"), payload, sig, nil, nil); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("build dropped err = %v, want ErrSignatureInvalid", err)
		}
	})

	t.Run("1.2.3 and v1.2.3 agree", func(t *testing.T) {
		v := &Verifier{PublicKeys: []PublicKey{{KID: "k1", Key: pub}}}
		sig := signRelease(t, priv, "k1", "demo", "1.2.3", payload)
		if _, err := v.Verify("demo", testVer(t, "v1.2.3"), payload, sig, nil, nil); err != nil {
			t.Fatalf("Verify: %v", err)
		}
	})

	t.Run("empty app and zero version refused", func(t *testing.T) {
		if _, err := Sign(priv, "k1", "  ", testVer(t, "v1.0.0"), payload); err == nil {
			t.Fatal("Sign accepted an empty app")
		}
		if _, err := Sign(priv, "k1", "demo", Version{}, payload); err == nil {
			t.Fatal("Sign accepted a zero version")
		}
		if _, err := SignSigningKeys(priv, "k1", "", []byte(`{"v":2,"keys":[]}`)); err == nil {
			t.Fatal("SignSigningKeys accepted an empty app")
		}
		v := &Verifier{PublicKeys: []PublicKey{{KID: "k1", Key: pub}}}
		sig := signRelease(t, priv, "k1", "demo", "v1.0.0", payload)
		if _, err := v.Verify("", testVer(t, "v1.0.0"), payload, sig, nil, nil); err == nil {
			t.Fatal("Verify accepted an empty app")
		}
		if _, err := v.Verify("demo", Version{}, payload, sig, nil, nil); err == nil {
			t.Fatal("Verify accepted a zero version")
		}
	})
}

func TestSignatureReuseAcrossForms(t *testing.T) {
	rootPub, rootPriv := mustKeypair(t)
	relPub, relPriv := mustKeypair(t)
	doc := []byte(`{"v":2,"keys":[{"kid":"k1","pub":"` + EncodePublicKeyBase64(relPub) + `","not_before":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z"}]}`)
	payload := []byte("checksums\n")
	v := &Verifier{
		PublicKeys: []PublicKey{{KID: "k1", Key: relPub}},
		RootKeys:   []PublicKey{{KID: "root-1", Key: rootPub}},
		Now:        func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) },
	}

	t.Run("release signature cannot sign a key list", func(t *testing.T) {
		relSig := signRelease(t, relPriv, "root-1", "demo", "v0.2.0", doc)
		if _, err := v.VerifySigningKeys("demo", doc, relSig); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("err = %v, want ErrSignatureInvalid", err)
		}
	})

	t.Run("key list signature cannot sign a release", func(t *testing.T) {
		// Same key, same kid, but signed under the key-list domain.
		keysDomainSig := secSigDoc(t, rootPriv, "k1", payload, keysDomain, "demo")
		publicOnly := &Verifier{PublicKeys: []PublicKey{{KID: "k1", Key: rootPub}}}
		if _, err := publicOnly.Verify("demo", testVer(t, "v0.2.0"), payload, keysDomainSig, nil, nil); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("err = %v, want ErrSignatureInvalid", err)
		}
	})

	t.Run("another app's release is refused", func(t *testing.T) {
		sig := signRelease(t, relPriv, "k1", "otherapp", "v0.2.0", payload)
		keysSig := signKeyList(t, rootPriv, "root-1", "demo", doc)
		if _, err := v.Verify("demo", testVer(t, "v0.2.0"), payload, sig, doc, keysSig); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("err = %v, want ErrSignatureInvalid", err)
		}
	})

	t.Run("another app's key list is refused", func(t *testing.T) {
		keysSig := signKeyList(t, rootPriv, "root-1", "otherapp", doc)
		if _, err := v.VerifySigningKeys("demo", doc, keysSig); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("err = %v, want ErrSignatureInvalid", err)
		}
		if _, err := v.VerifySigningKeys("otherapp", doc, keysSig); err != nil {
			t.Fatalf("the same list must verify for the app it was signed for: %v", err)
		}
	})

	t.Run("key list signed by a release key is refused", func(t *testing.T) {
		keysSig := signKeyList(t, relPriv, "root-1", "demo", doc)
		if _, err := v.VerifySigningKeys("demo", doc, keysSig); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("err = %v, want ErrSignatureInvalid", err)
		}
	})
}

func TestKeyListChecks(t *testing.T) {
	rootPub, rootPriv := mustKeypair(t)
	ciPub, ciPriv := mustKeypair(t)
	otherPub, _ := mustKeypair(t)
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	v := &Verifier{
		PublicKeys: []PublicKey{{KID: "ci-1", Key: ciPub}},
		RootKeys:   []PublicKey{{KID: "root-1", Key: rootPub}},
		Now:        func() time.Time { return now },
	}
	payload := []byte("checksums\n")
	entry := func(kid string, pub ed25519.PublicKey, nb, na string) string {
		return fmt.Sprintf(`{"kid":%q,"pub":%q,"not_before":%q,"not_after":%q}`, kid, EncodePublicKeyBase64(pub), nb, na)
	}
	docOf := func(revoked []string, entries ...string) []byte {
		rev, _ := json.Marshal(revoked)
		return []byte(`{"v":2,"keys":[` + strings.Join(entries, ",") + `],"revoked_kids":` + string(rev) + `}`)
	}
	valid := func(kid string, pub ed25519.PublicKey) string {
		return entry(kid, pub, "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z")
	}

	t.Run("empty or padded key ID refused", func(t *testing.T) {
		for name, doc := range map[string][]byte{
			"padded kid":         docOf(nil, entry(" ci-1", ciPub, "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z")),
			"empty kid":          docOf(nil, entry("", ciPub, "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z")),
			"padded revoked kid": docOf([]string{"ci-1 "}, valid("ci-1", ciPub)),
			"empty revoked kid":  docOf([]string{""}, valid("ci-1", ciPub)),
		} {
			if _, err := SignSigningKeys(rootPriv, "root-1", "demo", doc); !errors.Is(err, ErrSignatureInvalid) {
				t.Fatalf("%s: SignSigningKeys err = %v, want ErrSignatureInvalid", name, err)
			}
			sig := secSigDoc(t, rootPriv, "root-1", doc, keysDomain, "demo")
			if _, err := v.VerifySigningKeys("demo", doc, sig); !errors.Is(err, ErrSignatureInvalid) {
				t.Fatalf("%s: VerifySigningKeys err = %v, want ErrSignatureInvalid", name, err)
			}
		}
	})

	t.Run("duplicate key ID refused", func(t *testing.T) {
		doc := docOf(nil, valid("ci-1", ciPub), valid("ci-1", otherPub))
		if _, err := SignSigningKeys(rootPriv, "root-1", "demo", doc); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("SignSigningKeys err = %v, want ErrSignatureInvalid", err)
		}
		sig := secSigDoc(t, rootPriv, "root-1", doc, keysDomain, "demo")
		if _, err := v.VerifySigningKeys("demo", doc, sig); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("VerifySigningKeys err = %v, want ErrSignatureInvalid", err)
		}
	})

	t.Run("one key under two IDs refused even when one ID is revoked", func(t *testing.T) {
		doc := docOf([]string{"ci-2"}, valid("ci-1", ciPub), valid("ci-2", ciPub))
		sig := secSigDoc(t, rootPriv, "root-1", doc, keysDomain, "demo")
		if _, err := v.VerifySigningKeys("demo", doc, sig); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("err = %v, want ErrSignatureInvalid", err)
		}
	})

	t.Run("missing and zero not_after refused", func(t *testing.T) {
		for _, na := range []string{"", "0001-01-01T00:00:00Z"} {
			doc := docOf(nil, entry("ci-1", ciPub, "2026-01-01T00:00:00Z", na))
			sig := secSigDoc(t, rootPriv, "root-1", doc, keysDomain, "demo")
			if _, err := v.VerifySigningKeys("demo", doc, sig); !errors.Is(err, ErrSignatureInvalid) {
				t.Fatalf("not_after %q err = %v, want ErrSignatureInvalid", na, err)
			}
		}
	})

	t.Run("bad key material refused at sign time", func(t *testing.T) {
		cases := map[string]string{
			"unparsable pub":  `{"kid":"ci-1","pub":"not-a-key","not_before":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z"}`,
			"bad not_before":  entry("ci-1", ciPub, "2026-13-01T00:00:00Z", "2027-01-01T00:00:00Z"),
			"inverted window": entry("ci-1", ciPub, "2026-07-01T00:00:00Z", "2026-05-01T00:00:00Z"),
		}
		for name, e := range cases {
			if _, err := SignSigningKeys(rootPriv, "root-1", "demo", docOf(nil, e)); !errors.Is(err, ErrSignatureInvalid) {
				t.Fatalf("%s: SignSigningKeys err = %v, want ErrSignatureInvalid", name, err)
			}
		}
	})

	t.Run("windows refused", func(t *testing.T) {
		sig := signRelease(t, ciPriv, "ci-1", "demo", "v0.2.0", payload)
		for name, e := range map[string]string{
			"expired": entry("ci-1", ciPub, "2026-01-01T00:00:00Z", "2026-05-01T00:00:00Z"),
			"future":  entry("ci-1", ciPub, "2026-07-01T00:00:00Z", "2027-01-01T00:00:00Z"),
		} {
			doc := docOf(nil, e)
			keysSig := signKeyList(t, rootPriv, "root-1", "demo", doc)
			if _, err := v.Verify("demo", testVer(t, "v0.2.0"), payload, sig, doc, keysSig); !errors.Is(err, ErrKeyExpired) {
				t.Fatalf("%s window err = %v, want ErrKeyExpired", name, err)
			}
		}
		// An inverted window cannot even be signed, and a list carrying one is
		// refused on verification too.
		doc := docOf(nil, entry("ci-1", ciPub, "2026-07-01T00:00:00Z", "2026-05-01T00:00:00Z"))
		if _, err := SignSigningKeys(rootPriv, "root-1", "demo", doc); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("inverted window signed, err = %v", err)
		}
		keysSig := secSigDoc(t, rootPriv, "root-1", doc, keysDomain, "demo")
		if _, err := v.VerifySigningKeys("demo", doc, keysSig); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("inverted window list accepted, err = %v", err)
		}
	})

	t.Run("v1 key list refused as retired", func(t *testing.T) {
		doc := []byte(`{"v":1,"keys":[` + valid("ci-1", ciPub) + `]}`)
		sig := secSigDoc(t, rootPriv, "root-1", doc, keysDomain, "demo")
		_, err := v.VerifySigningKeys("demo", doc, sig)
		if !errors.Is(err, ErrSignatureInvalid) || !strings.Contains(err.Error(), "retired") {
			t.Fatalf("err = %v, want ErrSignatureInvalid mentioning retired", err)
		}
	})

	t.Run("missing or bad key list refused while an embedded key is set", func(t *testing.T) {
		sig := signRelease(t, ciPriv, "ci-1", "demo", "v0.2.0", payload)
		if _, err := v.Verify("demo", testVer(t, "v0.2.0"), payload, sig, nil, nil); !errors.Is(err, ErrKeyUnknown) {
			t.Fatalf("missing list err = %v, want ErrKeyUnknown", err)
		}
		doc := docOf(nil, valid("ci-1", ciPub))
		if _, err := v.Verify("demo", testVer(t, "v0.2.0"), payload, sig, doc, nil); !errors.Is(err, ErrKeyUnknown) {
			t.Fatalf("missing list signature err = %v, want ErrKeyUnknown", err)
		}
		bad := secSigDoc(t, rootPriv, "root-1", doc, keysDomain, "otherapp")
		if _, err := v.Verify("demo", testVer(t, "v0.2.0"), payload, sig, doc, bad); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("bad list signature err = %v, want ErrSignatureInvalid", err)
		}
	})

	t.Run("embedded key absent from a valid list refused", func(t *testing.T) {
		doc := docOf(nil, valid("other", otherPub))
		keysSig := signKeyList(t, rootPriv, "root-1", "demo", doc)
		sig := signRelease(t, ciPriv, "ci-1", "demo", "v0.2.0", payload)
		if _, err := v.Verify("demo", testVer(t, "v0.2.0"), payload, sig, doc, keysSig); !errors.Is(err, ErrKeyUnknown) {
			t.Fatalf("err = %v, want ErrKeyUnknown", err)
		}
	})

	t.Run("revoked listed key refused", func(t *testing.T) {
		doc := docOf([]string{"ci-1"}, valid("ci-1", ciPub))
		keysSig := signKeyList(t, rootPriv, "root-1", "demo", doc)
		sig := signRelease(t, ciPriv, "ci-1", "demo", "v0.2.0", payload)
		if _, err := v.Verify("demo", testVer(t, "v0.2.0"), payload, sig, doc, keysSig); !errors.Is(err, ErrKeyRevoked) {
			t.Fatalf("err = %v, want ErrKeyRevoked", err)
		}
	})
}

func TestRevokedKIDs(t *testing.T) {
	rootPub, rootPriv := mustKeypair(t)
	relPub, relPriv := mustKeypair(t)
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	doc := []byte(`{"v":2,"keys":[{"kid":"ci-1","pub":"` + EncodePublicKeyBase64(relPub) + `","not_before":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z"}]}`)
	keysSig := signKeyList(t, rootPriv, "root-1", "demo", doc)
	payload := []byte("checksums\n")
	sig := signRelease(t, relPriv, "ci-1", "demo", "v0.2.0", payload)
	ver := testVer(t, "v0.2.0")
	newVerifier := func(revoked ...string) *Verifier {
		return &Verifier{
			RootKeys:    []PublicKey{{KID: "root-1", Key: rootPub}},
			RevokedKIDs: revoked,
			Now:         func() time.Time { return now },
		}
	}

	t.Run("root-signed list still allowing a revoked release key is refused", func(t *testing.T) {
		if _, err := newVerifier("ci-1").Verify("demo", ver, payload, sig, doc, keysSig); !errors.Is(err, ErrKeyRevoked) {
			t.Fatalf("err = %v, want ErrKeyRevoked", err)
		}
	})

	t.Run("same list and release verify without RevokedKIDs", func(t *testing.T) {
		kid, err := newVerifier().Verify("demo", ver, payload, sig, doc, keysSig)
		if err != nil || kid != "ci-1" {
			t.Fatalf("kid = %q, err = %v, want ci-1 and nil", kid, err)
		}
	})

	t.Run("revoked root key refuses the key list signature", func(t *testing.T) {
		if _, err := newVerifier("root-1").VerifySigningKeys("demo", doc, keysSig); !errors.Is(err, ErrKeyRevoked) {
			t.Fatalf("VerifySigningKeys err = %v, want ErrKeyRevoked", err)
		}
		if _, err := newVerifier("root-1").Verify("demo", ver, payload, sig, doc, keysSig); !errors.Is(err, ErrKeyRevoked) {
			t.Fatalf("Verify err = %v, want ErrKeyRevoked", err)
		}
	})

	t.Run("missing key list or signature refused as ErrKeyUnknown", func(t *testing.T) {
		for name, pair := range map[string][2][]byte{
			"key list missing": {nil, keysSig},
			"list sig missing": {doc, nil},
			"both missing":     {nil, nil},
		} {
			if _, err := newVerifier("unrelated-kid").Verify("demo", ver, payload, sig, pair[0], pair[1]); !errors.Is(err, ErrKeyUnknown) {
				t.Fatalf("%s: err = %v, want ErrKeyUnknown", name, err)
			}
		}
	})

	t.Run("empty or padded RevokedKIDs rejected by New", func(t *testing.T) {
		src, err := NewManifestSource(ManifestConfig{URL: "https://example.com/manifest.json"})
		if err != nil {
			t.Fatalf("NewManifestSource: %v", err)
		}
		for _, bad := range []string{"", " kid "} {
			if _, err := New(Config{Source: src, InsecureSkipVerifySignature: true, RevokedKIDs: []string{bad}}); err == nil {
				t.Fatalf("New accepted RevokedKIDs entry %q", bad)
			}
		}
		if _, err := New(Config{Source: src, InsecureSkipVerifySignature: true, RevokedKIDs: []string{"ci-1", "ci-1"}}); err != nil {
			t.Fatalf("New rejected valid RevokedKIDs: %v", err)
		}
	})

	t.Run("existing v2 release signature still verifies without RootKeys", func(t *testing.T) {
		v := &Verifier{PublicKeys: []PublicKey{{KID: "ci-1", Key: relPub}}}
		kid, err := v.Verify("demo", ver, payload, sig, nil, nil)
		if err != nil || kid != "ci-1" {
			t.Fatalf("kid = %q, err = %v, want ci-1 and nil", kid, err)
		}
	})
}

// secUpdateServer serves a release over GitHub or a manifest for the updater tests.
type secUpdateServer struct {
	archiveName    string
	archiveBytes   []byte
	checksumsBytes []byte
	checksumsSig   []byte
	tagVersion     string
	onlyDirectSig  bool
	keysDoc        []byte
	keysSig        []byte
	manifest       []byte
	manifestSig    []byte
	useManifest    bool
	prepare        func(baseURL string)
}

func (s *secUpdateServer) start(t *testing.T) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/repos/acme/demo/releases/latest",
			strings.HasPrefix(r.URL.Path, "/repos/acme/demo/releases/tags/"):
			assets := []map[string]any{
				{"name": s.archiveName, "browser_download_url": srv.URL + "/dl/" + s.archiveName},
			}
			if s.onlyDirectSig {
				assets = append(assets, map[string]any{"name": s.archiveName + ".sig", "browser_download_url": srv.URL + "/dl/" + s.archiveName + ".sig"})
			} else {
				assets = append(assets,
					map[string]any{"name": "checksums.txt", "browser_download_url": srv.URL + "/dl/checksums.txt"},
					map[string]any{"name": "checksums.txt.sig", "browser_download_url": srv.URL + "/dl/checksums.txt.sig"},
				)
			}
			if s.keysDoc != nil {
				assets = append(assets,
					map[string]any{"name": "signing-keys.json", "browser_download_url": srv.URL + "/dl/signing-keys.json"},
					map[string]any{"name": "signing-keys.json.sig", "browser_download_url": srv.URL + "/dl/signing-keys.json.sig"},
				)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"tag_name": s.tagVersion, "assets": assets})
		case r.URL.Path == "/manifest.json":
			_, _ = w.Write(s.manifest)
		case r.URL.Path == "/manifest.json.sig":
			_, _ = w.Write(s.manifestSig)
		case r.URL.Path == "/dl/"+s.archiveName:
			_, _ = w.Write(s.archiveBytes)
		case r.URL.Path == "/dl/"+s.archiveName+".sig":
			_, _ = w.Write(s.checksumsSig)
		case r.URL.Path == "/dl/checksums.txt":
			_, _ = w.Write(s.checksumsBytes)
		case r.URL.Path == "/dl/checksums.txt.sig":
			_, _ = w.Write(s.checksumsSig)
		case r.URL.Path == "/dl/signing-keys.json":
			_, _ = w.Write(s.keysDoc)
		case r.URL.Path == "/dl/signing-keys.json.sig":
			_, _ = w.Write(s.keysSig)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	if s.prepare != nil {
		s.prepare(srv.URL)
	}
	return srv
}

func secUpdater(t *testing.T, s *secUpdateServer, cfg Config) (*Updater, error) {
	t.Helper()
	srv := s.start(t)
	var src Source
	var err error
	if s.useManifest {
		src, err = NewManifestSource(ManifestConfig{URL: srv.URL + "/manifest.json", HTTPClient: srv.Client()})
	} else {
		src, err = NewGitHubSource(GitHubConfig{Owner: "acme", Repo: "demo", BaseURL: srv.URL, HTTPClient: srv.Client()})
	}
	if err != nil {
		t.Fatalf("source: %v", err)
	}
	cfg.Source = src
	cfg.ExecutablePath = writeFakeBinary(t, "old")
	if cfg.AppName == "" {
		cfg.AppName = "demo"
	}
	if cfg.CurrentVersion == "" {
		cfg.CurrentVersion = "v0.1.0"
	}
	if cfg.detectFn == nil {
		cfg.detectFn = func(string) ManagerInfo { return ManagerInfo{Kind: ManagerNone} }
	}
	return New(cfg)
}

func TestUpdaterRefusesUnboundReleases(t *testing.T) {
	rootPub, rootPriv := mustKeypair(t)

	newServer := func(t *testing.T) (*secUpdateServer, *releaseFixture, []PublicKey) {
		t.Helper()
		fx := buildReleaseFixture(t, "v0.2.0", []byte("#!/bin/sh\necho v2\n"))
		s := &secUpdateServer{
			archiveName:    fx.archiveName,
			archiveBytes:   fx.archiveBytes,
			checksumsBytes: fx.checksumsBytes,
			checksumsSig:   fx.checksumsSig,
			tagVersion:     "v0.2.0",
		}
		return s, fx, []PublicKey{{KID: fx.kid, Key: fx.pub}}
	}
	t.Run("release offering only a directly signed file", func(t *testing.T) {
		s, _, keys := newServer(t)
		s.onlyDirectSig = true
		u, err := secUpdater(t, s, Config{PublicKeys: keys})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if _, err := u.Apply(t.Context()); !errors.Is(err, ErrSignatureMissing) {
			t.Fatalf("err = %v, want ErrSignatureMissing", err)
		}
	})

	t.Run("relabelled GitHub tag", func(t *testing.T) {
		s, _, keys := newServer(t)
		s.tagVersion = "v9.9.9"
		u, err := secUpdater(t, s, Config{PublicKeys: keys})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if _, err := u.Apply(t.Context()); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("err = %v, want ErrSignatureInvalid", err)
		}
	})

	t.Run("pinned GitHub tag served as another version", func(t *testing.T) {
		s, _, keys := newServer(t)
		s.tagVersion = "v9.9.9"
		u, err := secUpdater(t, s, Config{PublicKeys: keys, TargetVersion: "v0.3.0"})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if _, err := u.Apply(t.Context()); !errors.Is(err, ErrVersionMismatch) {
			t.Fatalf("err = %v, want ErrVersionMismatch", err)
		}
	})

	t.Run("relabelled manifest version with a checksums file", func(t *testing.T) {
		s, _, keys := newServer(t)
		s.useManifest = true
		s.prepare = func(base string) {
			s.manifest, _ = json.Marshal(Manifest{
				Version:      "v9.9.9",
				Assets:       []Asset{{Name: s.archiveName, URL: base + "/dl/" + s.archiveName}},
				ChecksumsURL: base + "/dl/checksums.txt",
			})
		}
		u, err := secUpdater(t, s, Config{PublicKeys: keys})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if _, err := u.Apply(t.Context()); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("err = %v, want ErrSignatureInvalid", err)
		}
	})

	t.Run("manifest entry with no sha256", func(t *testing.T) {
		s, fx, keys := newServer(t)
		s.useManifest = true
		s.prepare = func(base string) {
			s.manifest, _ = json.Marshal(Manifest{
				Version: "v0.2.0",
				Assets:  []Asset{{Name: s.archiveName, URL: base + "/dl/" + s.archiveName}},
			})
			s.manifestSig, _ = Sign(fx.priv, fx.kid, "demo", testVer(t, "v0.2.0"), s.manifest)
		}
		u, err := secUpdater(t, s, Config{PublicKeys: keys})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if _, err := u.Apply(t.Context()); !errors.Is(err, ErrChecksumMissing) {
			t.Fatalf("err = %v, want ErrChecksumMissing", err)
		}
	})

	t.Run("release key revoked in this build", func(t *testing.T) {
		s, fx, _ := newServer(t)
		s.keysDoc = []byte(`{"v":2,"keys":[{"kid":"` + fx.kid + `","pub":"` + EncodePublicKeyBase64(fx.pub) + `","not_before":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z"}]}`)
		s.keysSig, _ = SignSigningKeys(rootPriv, "root-1", "demo", s.keysDoc)
		u, err := secUpdater(t, s, Config{
			RootKeys:    []PublicKey{{KID: "root-1", Key: rootPub}},
			RevokedKIDs: []string{fx.kid},
			Now:         func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) },
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if _, err := u.Apply(t.Context()); !errors.Is(err, ErrKeyRevoked) {
			t.Fatalf("err = %v, want ErrKeyRevoked", err)
		}
	})

	t.Run("key list absent while RootKeys are set", func(t *testing.T) {
		s, fx, _ := newServer(t)
		u, err := secUpdater(t, s, Config{
			PublicKeys: []PublicKey{{KID: fx.kid, Key: fx.pub}},
			RootKeys:   []PublicKey{{KID: "root-1", Key: rootPub}},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if _, err := u.Apply(t.Context()); !errors.Is(err, ErrKeyUnknown) {
			t.Fatalf("err = %v, want ErrKeyUnknown", err)
		}
	})

	t.Run("key list without the embedded key", func(t *testing.T) {
		s, fx, _ := newServer(t)
		otherPub, _ := mustKeypair(t)
		s.keysDoc = []byte(`{"v":2,"keys":[{"kid":"other","pub":"` + EncodePublicKeyBase64(otherPub) + `","not_before":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z"}]}`)
		s.keysSig, _ = SignSigningKeys(rootPriv, "root-1", "demo", s.keysDoc)
		u, err := secUpdater(t, s, Config{
			PublicKeys: []PublicKey{{KID: fx.kid, Key: fx.pub}},
			RootKeys:   []PublicKey{{KID: "root-1", Key: rootPub}},
			Now:        func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) },
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if _, err := u.Apply(t.Context()); !errors.Is(err, ErrKeyUnknown) {
			t.Fatalf("err = %v, want ErrKeyUnknown", err)
		}
	})

	t.Run("pinned version the manifest did not offer", func(t *testing.T) {
		s, fx, keys := newServer(t)
		s.useManifest = true
		s.prepare = func(base string) {
			s.manifest, _ = json.Marshal(Manifest{
				Version: "v0.2.0",
				Assets:  []Asset{{Name: s.archiveName, URL: base + "/dl/" + s.archiveName, SHA256: SHA256Bytes(s.archiveBytes)}},
			})
			s.manifestSig, _ = Sign(fx.priv, fx.kid, "demo", testVer(t, "v0.2.0"), s.manifest)
		}
		u, err := secUpdater(t, s, Config{PublicKeys: keys, TargetVersion: "v0.3.0"})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if _, err := u.Apply(t.Context()); !errors.Is(err, ErrVersionMismatch) {
			t.Fatalf("err = %v, want ErrVersionMismatch", err)
		}
	})

	t.Run("pinned version older than current without AllowDowngrade", func(t *testing.T) {
		s, fx, keys := newServer(t)
		s.tagVersion = "v0.1.0"
		s.checksumsSig = signRelease(t, fx.priv, fx.kid, "demo", "v0.1.0", s.checksumsBytes)
		u, err := secUpdater(t, s, Config{PublicKeys: keys, CurrentVersion: "v0.2.0", TargetVersion: "v0.1.0"})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if _, err := u.Apply(t.Context()); !errors.Is(err, ErrDowngrade) {
			t.Fatalf("err = %v, want ErrDowngrade", err)
		}
	})

	t.Run("malformed TargetVersion fails New", func(t *testing.T) {
		s, _, keys := newServer(t)
		srv := s.start(t)
		src, _ := NewGitHubSource(GitHubConfig{Owner: "acme", Repo: "demo", BaseURL: srv.URL, HTTPClient: srv.Client()})
		if _, err := New(Config{Source: src, PublicKeys: keys, TargetVersion: "v1.2"}); err == nil {
			t.Fatal("New accepted a malformed TargetVersion")
		}
	})

	t.Run("AppName is required when signatures are on", func(t *testing.T) {
		s, _, keys := newServer(t)
		srv := s.start(t)
		src, _ := NewGitHubSource(GitHubConfig{Owner: "acme", Repo: "demo", BaseURL: srv.URL, HTTPClient: srv.Client()})
		if _, err := New(Config{Source: src, PublicKeys: keys}); err == nil {
			t.Fatal("New accepted an empty AppName with signatures on")
		}
	})
}

func TestChecksumsAndManifestDoNotSubstitute(t *testing.T) {
	if _, err := ParseChecksums([]byte(`{"version":"v9.9.9","assets":[]}`)); err == nil {
		t.Fatal("manifest accepted as a checksums list")
	}
	srv := zzServer(t, map[string][]byte{"/manifest.json": []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  x\n")})
	src, err := NewManifestSource(ManifestConfig{URL: srv.URL + "/manifest.json", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatalf("NewManifestSource: %v", err)
	}
	if _, err := src.Latest(t.Context(), CheckRequest{}); err == nil {
		t.Fatal("checksums file accepted as a manifest")
	}
}

func zzServer(t *testing.T, routes map[string][]byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := routes[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}
