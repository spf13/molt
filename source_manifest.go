package molt

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"
	"time"
)

// ManifestConfig configures ManifestSource for generic HTTPS JSON release manifests
// (e.g., hosted on Cloudflare R2, S3, or any static CDN).
type ManifestConfig struct {
	URL                     string
	SignatureURL            string // Defaults to URL + ".sig"
	SigningKeysURL          string // Optional URL to signing-keys.json
	SigningKeysSignatureURL string // Defaults to SigningKeysURL + ".sig"
	HeaderFunc              func(context.Context) (http.Header, error)
	HTTPClient              *http.Client
	AllowInsecureHTTP       bool
}

// Manifest is the JSON document format served to ManifestSource.
type Manifest struct {
	Version                 string    `json:"version"`
	Tag                     string    `json:"tag,omitempty"`
	Notes                   string    `json:"notes,omitempty"`
	URL                     string    `json:"url,omitempty"`
	PublishedAt             time.Time `json:"published_at,omitzero"`
	UpgradeRequired         bool      `json:"upgrade_required,omitempty"`
	Assets                  []Asset   `json:"assets"`
	ChecksumsURL            string    `json:"checksums_url,omitempty"`
	SignatureURL            string    `json:"signature_url,omitempty"`
	SigningKeysURL          string    `json:"signing_keys_url,omitempty"`
	SigningKeysSignatureURL string    `json:"signing_keys_signature_url,omitempty"`
}

// ManifestSource fetches release metadata from an HTTPS JSON manifest with ETag
// support and optional per-request headers (e.g. Bearer tokens via HeaderFunc).
type ManifestSource struct {
	cfg            ManifestConfig
	client         *http.Client
	downloadClient *http.Client
	// downloadIdleTimeout bounds how long reading a download body may stall
	// without receiving bytes. Total transfer time stays unlimited while bytes flow.
	downloadIdleTimeout time.Duration
}

// NewManifestSource constructs a zero-dependency ManifestSource.
func NewManifestSource(cfg ManifestConfig) (*ManifestSource, error) {
	cfg.URL = strings.TrimSpace(cfg.URL)
	if cfg.URL == "" {
		return nil, fmt.Errorf("molt: manifest URL is required")
	}
	if _, err := validateURL(cfg.URL, cfg.AllowInsecureHTTP); err != nil {
		return nil, err
	}
	return &ManifestSource{
		cfg:                 cfg,
		client:              safeHTTPClient(cfg.HTTPClient, cfg.AllowInsecureHTTP),
		downloadClient:      safeDownloadClient(cfg.HTTPClient, cfg.AllowInsecureHTTP),
		downloadIdleTimeout: defaultHTTPTimeout,
	}, nil
}

// Latest fetches and decodes the manifest, returning NotModified on HTTP 304.
func (s *ManifestSource) Latest(ctx context.Context, req CheckRequest) (*Release, error) {
	httpReq, err := s.newRequest(ctx, s.cfg.URL, req.ETag)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("fetching manifest: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotModified {
		return &Release{
			NotModified: true,
			ETag:        resp.Header.Get("ETag"),
		}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("manifest %s returned status %d", s.cfg.URL, resp.StatusCode)
	}

	rawBytes, err := readBounded(resp.Body, defaultMaxMetadataSize)
	if err != nil {
		return nil, fmt.Errorf("reading manifest: %w", err)
	}

	var doc Manifest
	if err := json.Unmarshal(rawBytes, &doc); err != nil {
		return nil, fmt.Errorf("decoding manifest: %w", err)
	}
	ver, err := ParseVersion(doc.Version)
	if err != nil {
		return nil, fmt.Errorf("manifest version %q: %w", doc.Version, err)
	}

	rel := &Release{
		Version:         ver,
		Tag:             doc.Tag,
		Notes:           doc.Notes,
		URL:             doc.URL,
		PublishedAt:     doc.PublishedAt,
		UpgradeRequired: doc.UpgradeRequired,
		ETag:            resp.Header.Get("ETag"),
		ManifestBytes:   rawBytes,
	}
	if rel.Tag == "" {
		rel.Tag = ver.String()
	}

	for _, a := range doc.Assets {
		cp := a
		if cp.Name == "" && cp.URL != "" {
			cp.Name = path.Base(cp.URL)
		}
		if cp.Kind == "" || cp.Format == "" || cp.OS == "" || cp.Arch == "" {
			classifyAsset(&cp)
		}
		rel.Assets = append(rel.Assets, cp)
	}

	if doc.ChecksumsURL != "" {
		sigURL := doc.SignatureURL
		if sigURL == "" {
			sigURL = doc.ChecksumsURL + ".sig"
		}
		rel.ChecksumsAsset = &Asset{
			Name:         path.Base(doc.ChecksumsURL),
			URL:          doc.ChecksumsURL,
			Kind:         AssetKindChecksum,
			SignatureURL: sigURL,
		}
		rel.SignatureAsset = &Asset{
			Name: path.Base(sigURL),
			URL:  sigURL,
			Kind: AssetKindSig,
		}
	} else {
		sigURL := s.cfg.SignatureURL
		if sigURL == "" {
			sigURL = doc.SignatureURL
		}
		if sigURL == "" {
			sigURL = s.cfg.URL + ".sig"
		}
		rel.SignatureAsset = &Asset{
			Name: path.Base(sigURL),
			URL:  sigURL,
			Kind: AssetKindSig,
		}
	}

	keysURL := s.cfg.SigningKeysURL
	if keysURL == "" {
		keysURL = doc.SigningKeysURL
	}
	if keysURL != "" {
		keysSigURL := s.cfg.SigningKeysSignatureURL
		if keysSigURL == "" {
			keysSigURL = doc.SigningKeysSignatureURL
		}
		if keysSigURL == "" {
			keysSigURL = keysURL + ".sig"
		}
		rel.SigningKeysAsset = &Asset{
			Name:         path.Base(keysURL),
			URL:          keysURL,
			Kind:         AssetKindKeys,
			SignatureURL: keysSigURL,
		}
	}

	return rel, nil
}

// Open streams a release asset from its URL using the configured HeaderFunc.
func (s *ManifestSource) Open(ctx context.Context, asset Asset) (io.ReadCloser, error) {
	httpReq, err := s.newRequest(ctx, asset.URL, "")
	if err != nil {
		return nil, err
	}
	resp, err := s.downloadClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("downloading %s: %w", asset.Name, err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("downloading %s: %w", asset.Name, &httpStatusError{URL: asset.URL, StatusCode: resp.StatusCode})
	}
	return withIdleTimeout(resp.Body, s.downloadIdleTimeout), nil
}

func (s *ManifestSource) newRequest(ctx context.Context, rawURL, etag string) (*http.Request, error) {
	u, err := validateURL(rawURL, s.cfg.AllowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "molt")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if s.cfg.HeaderFunc != nil {
		headers, err := s.cfg.HeaderFunc(ctx)
		if err != nil {
			return nil, fmt.Errorf("building request headers: %w", err)
		}
		for k, vals := range headers {
			if strings.EqualFold(k, "Authorization") && !strings.EqualFold(u.Scheme, "https") {
				continue
			}
			for _, v := range vals {
				req.Header.Add(k, v)
			}
		}
	}
	return req, nil
}
