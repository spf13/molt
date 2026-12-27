package molt

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
)

const (
	defaultGitHubAPIBase = "https://api.github.com"
	maxGitHubListPages   = 10
)

// GitHubConfig configures GitHubSource.
type GitHubConfig struct {
	Owner              string
	Repo               string
	BaseURL            string // Defaults to https://api.github.com
	Token              string // Optional; sent ONLY over HTTPS, never logged
	IncludePrereleases bool
	BinaryName         string
	HTTPClient         *http.Client
	AllowInsecureHTTP  bool
}

// GitHubSource fetches releases and assets from the GitHub Releases API using net/http.
type GitHubSource struct {
	cfg            GitHubConfig
	base           string
	baseURL        *url.URL
	client         *http.Client
	downloadClient *http.Client
	// downloadIdleTimeout bounds how long reading a download body may stall
	// without receiving bytes. Total transfer time stays unlimited while bytes flow.
	downloadIdleTimeout time.Duration
}

// NewGitHubSource constructs a zero-dependency GitHub Releases Source.
func NewGitHubSource(cfg GitHubConfig) (*GitHubSource, error) {
	cfg.Owner = strings.TrimSpace(cfg.Owner)
	cfg.Repo = strings.TrimSpace(cfg.Repo)
	if cfg.Owner == "" || cfg.Repo == "" {
		return nil, fmt.Errorf("molt: GitHub owner and repo are required")
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = defaultGitHubAPIBase
	}
	baseURL, err := validateURL(base, cfg.AllowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	return &GitHubSource{
		cfg:                 cfg,
		base:                base,
		baseURL:             baseURL,
		client:              safeHTTPClient(cfg.HTTPClient, cfg.AllowInsecureHTTP),
		downloadClient:      safeDownloadClient(cfg.HTTPClient, cfg.AllowInsecureHTTP),
		downloadIdleTimeout: defaultHTTPTimeout,
	}, nil
}

type ghRelease struct {
	TagName     string    `json:"tag_name"`
	Name        string    `json:"name"`
	Body        string    `json:"body"`
	HTMLURL     string    `json:"html_url"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt time.Time `json:"published_at"`
	Assets      []ghAsset `json:"assets"`
}

type ghAsset struct {
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	BrowserDownloadURL string `json:"browser_download_url"`
	URL                string `json:"url"`
}

// Latest queries GitHub Releases for the latest matching release (or a specific tag
// when req.TargetVersion is set), supporting If-None-Match ETag caching.
func (s *GitHubSource) Latest(ctx context.Context, req CheckRequest) (*Release, error) {
	if req.TargetVersion != "" {
		return s.fetchByTargetVersion(ctx, req)
	}
	if s.cfg.IncludePrereleases || (req.Channel != "" && !strings.EqualFold(req.Channel, "stable")) {
		return s.fetchFromList(ctx, req)
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/releases/latest",
		s.base, url.PathEscape(s.cfg.Owner), url.PathEscape(s.cfg.Repo))
	return s.fetchSingleRelease(ctx, endpoint, req.ETag)
}

func (s *GitHubSource) fetchByTargetVersion(ctx context.Context, req CheckRequest) (*Release, error) {
	tag := strings.TrimSpace(req.TargetVersion)
	candidates := []string{tag}
	if !strings.HasPrefix(tag, "v") {
		candidates = []string{"v" + tag, tag}
	}
	var lastErr error
	for _, cand := range candidates {
		endpoint := fmt.Sprintf("%s/repos/%s/%s/releases/tags/%s",
			s.base, url.PathEscape(s.cfg.Owner), url.PathEscape(s.cfg.Repo), url.PathEscape(cand))
		rel, status, err := s.fetchSingleReleaseStatus(ctx, endpoint, req.ETag)
		if err == nil {
			return rel, nil
		}
		lastErr = err
		if status != http.StatusNotFound {
			return nil, err
		}
	}
	return nil, lastErr
}

func (s *GitHubSource) fetchSingleRelease(ctx context.Context, endpoint, etag string) (*Release, error) {
	rel, _, err := s.fetchSingleReleaseStatus(ctx, endpoint, etag)
	return rel, err
}

func (s *GitHubSource) fetchSingleReleaseStatus(ctx context.Context, endpoint, etag string) (*Release, int, error) {
	httpReq, err := s.newRequest(ctx, endpoint, etag, "application/vnd.github+json")
	if err != nil {
		return nil, 0, err
	}
	resp, err := s.client.Do(httpReq)
	if err != nil {
		return nil, 0, fmt.Errorf("fetching GitHub release: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotModified {
		return &Release{
			NotModified: true,
			ETag:        resp.Header.Get("ETag"),
		}, resp.StatusCode, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, fmt.Errorf("github api %s returned status %d", endpoint, resp.StatusCode)
	}

	body, err := readBounded(resp.Body, defaultMaxMetadataSize)
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("reading GitHub release: %w", err)
	}
	var raw ghRelease
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("decoding GitHub release: %w", err)
	}
	rel, err := convertGHRelease(raw, resp.Header.Get("ETag"))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return rel, resp.StatusCode, nil
}

func (s *GitHubSource) fetchFromList(ctx context.Context, req CheckRequest) (*Release, error) {
	nextURL := fmt.Sprintf("%s/repos/%s/%s/releases?per_page=30",
		s.base, url.PathEscape(s.cfg.Owner), url.PathEscape(s.cfg.Repo))

	channel := strings.ToLower(strings.TrimSpace(req.Channel))
	var best *Release
	var firstETag string

	for page := 0; page < maxGitHubListPages && nextURL != ""; page++ {
		pageETag := ""
		if page == 0 {
			pageETag = req.ETag
		}
		list, etag, linkNext, notModified, err := s.fetchReleasesPage(ctx, nextURL, pageETag)
		if err != nil {
			return nil, err
		}
		if notModified {
			return &Release{
				NotModified: true,
				ETag:        etag,
			}, nil
		}
		if page == 0 {
			firstETag = etag
		}
		for _, item := range list {
			if item.Draft {
				continue
			}
			rel, err := convertGHRelease(item, firstETag)
			if err != nil {
				continue
			}
			if channel != "" && channel != "prerelease" && channel != "all" {
				if rel.Version.IsPrerelease() && !strings.Contains(strings.ToLower(rel.Version.Prerelease()), channel) {
					continue
				}
			}
			if best == nil || best.Version.Less(rel.Version) {
				best = rel
			}
		}
		if len(list) == 0 || linkNext == "" {
			break
		}
		resolvedNext, err := s.resolveNextPageURL(nextURL, linkNext)
		if err != nil {
			return nil, err
		}
		nextURL = resolvedNext
	}
	if best == nil {
		return nil, fmt.Errorf("molt: no matching GitHub release found")
	}
	return best, nil
}

func (s *GitHubSource) fetchReleasesPage(ctx context.Context, endpoint, etag string) (list []ghRelease, respETag, nextLink string, notModified bool, err error) {
	httpReq, err := s.newRequest(ctx, endpoint, etag, "application/vnd.github+json")
	if err != nil {
		return nil, "", "", false, err
	}
	resp, err := s.client.Do(httpReq)
	if err != nil {
		return nil, "", "", false, fmt.Errorf("listing GitHub releases: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotModified {
		return nil, resp.Header.Get("ETag"), "", true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", "", false, fmt.Errorf("github api %s returned status %d", endpoint, resp.StatusCode)
	}

	body, err := readBounded(resp.Body, defaultMaxMetadataSize)
	if err != nil {
		return nil, "", "", false, fmt.Errorf("reading GitHub releases list: %w", err)
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, "", "", false, fmt.Errorf("decoding GitHub releases list: %w", err)
	}
	return list, resp.Header.Get("ETag"), parseNextLink(resp.Header.Get("Link")), false, nil
}

func (s *GitHubSource) resolveNextPageURL(currentURL, nextLink string) (string, error) {
	cur, err := url.Parse(currentURL)
	if err != nil {
		return "", err
	}
	ref, err := url.Parse(strings.TrimSpace(nextLink))
	if err != nil {
		return "", fmt.Errorf("invalid Link next URL %q: %w", nextLink, err)
	}
	resolved := cur.ResolveReference(ref)
	if _, err := validateURL(resolved.String(), s.cfg.AllowInsecureHTTP); err != nil {
		return "", err
	}
	if s.baseURL != nil && (!strings.EqualFold(resolved.Scheme, s.baseURL.Scheme) || !strings.EqualFold(resolved.Host, s.baseURL.Host)) {
		return "", fmt.Errorf("%w: pagination Link next crossed origin to %s", ErrInsecureURL, resolved.Host)
	}
	return resolved.String(), nil
}

// parseNextLink extracts the target URL of the RFC 5988 rel="next" entry from a Link header.
func parseNextLink(header string) string {
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if !strings.HasPrefix(part, "<") {
			continue
		}
		end := strings.IndexByte(part, '>')
		if end <= 1 {
			continue
		}
		target := strings.TrimSpace(part[1:end])
		params := part[end+1:]
		for _, param := range strings.Split(params, ";") {
			param = strings.TrimSpace(param)
			kv := strings.SplitN(param, "=", 2)
			if len(kv) != 2 || !strings.EqualFold(strings.TrimSpace(kv[0]), "rel") {
				continue
			}
			val := strings.Trim(strings.TrimSpace(kv[1]), `"`)
			for _, rel := range strings.Fields(val) {
				if strings.EqualFold(rel, "next") {
					return target
				}
			}
		}
	}
	return ""
}

// Open streams a release asset from its download URL.
func (s *GitHubSource) Open(ctx context.Context, asset Asset) (io.ReadCloser, error) {
	if _, err := validateURL(asset.URL, s.cfg.AllowInsecureHTTP); err != nil {
		return nil, err
	}
	accept := "application/octet-stream"
	httpReq, err := s.newRequest(ctx, asset.URL, "", accept)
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

func (s *GitHubSource) newRequest(ctx context.Context, rawURL, etag, accept string) (*http.Request, error) {
	u, err := validateURL(rawURL, s.cfg.AllowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "molt")
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	// Never send auth tokens over plain HTTP.
	if s.cfg.Token != "" && strings.EqualFold(u.Scheme, "https") {
		req.Header.Set("Authorization", "Bearer "+s.cfg.Token)
	}
	return req, nil
}

func convertGHRelease(raw ghRelease, etag string) (*Release, error) {
	ver, err := ParseVersion(raw.TagName)
	if err != nil {
		return nil, fmt.Errorf("release tag %q: %w", raw.TagName, err)
	}
	rel := &Release{
		Version:     ver,
		Tag:         raw.TagName,
		Notes:       raw.Body,
		URL:         raw.HTMLURL,
		PublishedAt: raw.PublishedAt,
		ETag:        etag,
	}

	sigByBase := make(map[string]Asset)
	for _, a := range raw.Assets {
		dlURL := a.BrowserDownloadURL
		if dlURL == "" {
			dlURL = a.URL
		}
		if strings.HasSuffix(strings.ToLower(a.Name), ".sig") {
			base := a.Name[:len(a.Name)-4]
			sigByBase[base] = Asset{
				Name: a.Name,
				URL:  dlURL,
				Size: a.Size,
				Kind: AssetKindSig,
			}
		}
	}

	for _, a := range raw.Assets {
		dlURL := a.BrowserDownloadURL
		if dlURL == "" {
			dlURL = a.URL
		}
		lower := strings.ToLower(a.Name)
		asset := Asset{
			Name: a.Name,
			URL:  dlURL,
			Size: a.Size,
		}
		// A "<name>.sig" beside an asset names its detached signature: the
		// checksums and signing-keys assets read this to find theirs.
		if sigAsset, ok := sigByBase[a.Name]; ok {
			asset.SignatureURL = sigAsset.URL
		}

		switch {
		case strings.HasSuffix(lower, ".sig"):
			asset.Kind = AssetKindSig
		case lower == "signing-keys.json":
			asset.Kind = AssetKindKeys
			cp := asset
			rel.SigningKeysAsset = &cp
		case isChecksumsFilename(lower):
			asset.Kind = AssetKindChecksum
			cp := asset
			rel.ChecksumsAsset = &cp
			if sigAsset, ok := sigByBase[a.Name]; ok {
				sigCopy := sigAsset
				rel.SignatureAsset = &sigCopy
			}
		default:
			classifyAsset(&asset)
		}
		rel.Assets = append(rel.Assets, asset)
	}

	return rel, nil
}

func isChecksumsFilename(lower string) bool {
	return lower == "checksums.txt" ||
		lower == "sha256sums.txt" ||
		(strings.Contains(lower, "checksum") && strings.HasSuffix(lower, ".txt"))
}

func classifyAsset(a *Asset) {
	lower := strings.ToLower(a.Name)
	switch {
	case strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"):
		a.Format = AssetFormatTarGz
		a.Kind = AssetKindArchive
	case strings.HasSuffix(lower, ".zip"):
		a.Format = AssetFormatZip
		a.Kind = AssetKindArchive
	default:
		a.Format = AssetFormatRaw
		a.Kind = AssetKindBinary
	}

	tokens := tokenizeAssetName(lower)
	if a.OS == "" {
		a.OS = detectOSFromTokens(tokens)
	}
	if a.Arch == "" {
		a.Arch = detectArchFromTokens(tokens)
	}
}

func tokenizeAssetName(name string) []string {
	// Strip known compound archive suffix first so "tar" and "gz" do not pollute tokens.
	base := name
	for _, suf := range []string{".tar.gz", ".tgz", ".zip", ".exe"} {
		if strings.HasSuffix(base, suf) {
			base = strings.TrimSuffix(base, suf)
			break
		}
	}
	return strings.FieldsFunc(base, func(r rune) bool {
		return r == '_' || r == '-' || r == '.' || r == '/'
	})
}

func detectOSFromTokens(tokens []string) string {
	for _, tok := range tokens {
		switch tok {
		case "darwin", "macos", "osx", "apple":
			return "darwin"
		case "linux":
			return "linux"
		case "windows", "win", "win64", "win32":
			return "windows"
		case "freebsd":
			return "freebsd"
		}
	}
	return ""
}

func detectArchFromTokens(tokens []string) string {
	// Check compound "x86" + "64" before standalone "x86" so x86_64 maps to amd64, not 386.
	for i := 0; i+1 < len(tokens); i++ {
		if tokens[i] == "x86" && tokens[i+1] == "64" {
			return "amd64"
		}
	}
	for _, tok := range tokens {
		switch tok {
		case "amd64", "x86_64", "x64", "win64":
			return "amd64"
		case "arm64", "aarch64":
			return "arm64"
		case "386", "i386", "x86", "win32":
			return "386"
		case "arm", "armv7", "armv6":
			return "arm"
		case "universal", "all":
			return "universal"
		}
	}
	return ""
}

func isNonExecutableMetadata(name string) bool {
	lower := strings.ToLower(path.Base(name))
	if strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".zip") {
		return false
	}
	for _, suf := range []string{
		".sig", ".asc", ".minisig", ".sha256", ".sha512",
		".txt", ".json", ".sbom", ".spdx", ".cdx",
		".deb", ".rpm", ".apk", ".pkg", ".dmg", ".msi", ".msix",
		".tar.xz", ".txz", ".tar.bz2", ".tbz2", ".tar.zst", ".tzst", ".tar",
		".xz", ".gz", ".bz2", ".zst", ".7z", ".rar", ".lz4",
	} {
		if strings.HasSuffix(lower, suf) {
			return true
		}
	}
	return false
}

// MatchAsset selects the best matching downloadable binary/archive asset for goos/goarch.
func MatchAsset(assets []Asset, goos, goarch, binaryName string) (Asset, error) {
	goos = strings.ToLower(strings.TrimSpace(goos))
	goarch = strings.ToLower(strings.TrimSpace(goarch))
	binLower := strings.ToLower(strings.TrimSpace(binaryName))

	var best Asset
	bestScore := -1

	for _, a := range assets {
		if a.Kind == AssetKindChecksum || a.Kind == AssetKindSig || a.Kind == AssetKindKeys {
			continue
		}
		if isNonExecutableMetadata(a.Name) {
			continue
		}
		cand := a
		if cand.OS == "" || cand.Arch == "" || cand.Format == "" {
			classifyAsset(&cand)
		}

		if cand.OS != goos {
			continue
		}

		score := 0
		switch {
		case cand.Arch == goarch:
			score += 100
		case cand.Arch == "universal" && goos == "darwin":
			score += 60
		case cand.Arch == "universal":
			score += 50
		default:
			continue
		}

		// Prefer standard archives on each platform, then raw binaries.
		switch cand.Format {
		case AssetFormatTarGz:
			if goos != "windows" {
				score += 20
			} else {
				score += 10
			}
		case AssetFormatZip:
			if goos == "windows" {
				score += 20
			} else {
				score += 15
			}
		case AssetFormatRaw:
			score += 12
		}

		if binLower != "" && strings.Contains(strings.ToLower(cand.Name), binLower) {
			score += 10
		}

		if score > bestScore {
			bestScore = score
			best = cand
		}
	}

	if bestScore < 0 {
		return Asset{}, fmt.Errorf("%w: os=%s arch=%s", ErrNoMatchingAsset, goos, goarch)
	}
	return best, nil
}
