package molt

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultCacheTTL       = 24 * time.Hour
	defaultRefreshTimeout = 2 * time.Second
)

// CacheEntry is persisted to os.UserCacheDir()/<app>/update-check.json.
type CacheEntry struct {
	CheckedAt     time.Time `json:"checked_at"`
	ETag          string    `json:"etag,omitempty"`
	LatestVersion string    `json:"latest_version,omitempty"`
	ReleaseURL    string    `json:"release_url,omitempty"`
}

// IsTerminal reports whether w is backed by a real terminal character device
// (excluding null devices such as /dev/null or NUL).
func IsTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok || f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	if fi.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	if devNull, err := os.Stat(os.DevNull); err == nil && os.SameFile(fi, devNull) {
		return false
	}
	return true
}

// ShouldSkipCheck reports whether automatic background update checks must be
// suppressed (producing zero network requests).
func ShouldSkipCheck(appName, currentVersion string, isTTY bool, getenv func(string) string) bool {
	if !isTTY {
		return true
	}
	cv := strings.TrimSpace(currentVersion)
	if cv == "" || strings.EqualFold(cv, "dev") {
		return true
	}
	if getenv == nil {
		getenv = os.Getenv
	}
	if isTruthyEnv(getenv("NO_UPDATE_CHECK")) {
		return true
	}
	if appName != "" {
		envKey := sanitizeEnvPrefix(appName) + "_NO_UPDATE_CHECK"
		if isTruthyEnv(getenv(envKey)) {
			return true
		}
	}
	if isTruthyEnv(getenv("CI")) {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(getenv("GITHUB_ACTIONS")), "true") {
		return true
	}
	return false
}

func isTruthyEnv(v string) bool {
	s := strings.ToLower(strings.TrimSpace(v))
	return s == "1" || s == "true" || s == "yes"
}

func sanitizeEnvPrefix(appName string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(appName)) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func resolveCacheFilePath(appName, cacheDir string) (string, error) {
	if strings.TrimSpace(cacheDir) != "" {
		return filepath.Join(cacheDir, "update-check.json"), nil
	}
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	dirName := sanitizeBaseName(appName)
	if dirName == "" {
		dirName = "molt"
	}
	return filepath.Join(base, dirName, "update-check.json"), nil
}

func readCacheFile(path string) (*CacheEntry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var entry CacheEntry
	if err := json.Unmarshal(data, &entry); err != nil {
		return nil, err
	}
	return &entry, nil
}

func writeCacheFileAtomic(path string, entry CacheEntry) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("creating cache dir: %w", err)
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".update-check-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
