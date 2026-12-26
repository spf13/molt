package molt

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	defaultHTTPTimeout     = 30 * time.Second
	defaultMaxDownloadSize = 256 << 20 // 256 MiB
	defaultMaxExtractSize  = 512 << 20 // 512 MiB
	defaultMaxMetadataSize = 10 << 20  // 10 MiB
	maxRedirects           = 10
)

type httpStatusError struct {
	URL        string
	StatusCode int
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("HTTP %d for %s", e.StatusCode, e.URL)
}

func validateURL(rawURL string, allowInsecureHTTP bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("invalid URL %q: %w", rawURL, err)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("invalid URL %q: missing host", rawURL)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return u, nil
	case "http":
		if allowInsecureHTTP {
			return u, nil
		}
		return nil, fmt.Errorf("%w: %s", ErrInsecureURL, rawURL)
	default:
		return nil, fmt.Errorf("%w: unsupported scheme %q in %s", ErrInsecureURL, u.Scheme, rawURL)
	}
}

func safeHTTPClient(base *http.Client, allowInsecureHTTP bool) *http.Client {
	c := cloneHTTPClient(base, allowInsecureHTTP)
	if c.Timeout == 0 {
		c.Timeout = defaultHTTPTimeout
	}
	return c
}

// safeDownloadClient builds an HTTP client for streaming artifact downloads.
// It applies the same redirect and Authorization-stripping guards as safeHTTPClient
// while avoiding a short whole-request Client.Timeout that would abort large downloads.
// If the caller explicitly configured base.Timeout > 0, that timeout is respected;
// otherwise ResponseHeaderTimeout is bounded to defaultHTTPTimeout on cloneable transports.
func safeDownloadClient(base *http.Client, allowInsecureHTTP bool) *http.Client {
	c := cloneHTTPClient(base, allowInsecureHTTP)
	if c.Timeout == 0 {
		switch tr := c.Transport.(type) {
		case nil:
			if def, ok := http.DefaultTransport.(*http.Transport); ok {
				cloned := def.Clone()
				if cloned.ResponseHeaderTimeout == 0 {
					cloned.ResponseHeaderTimeout = defaultHTTPTimeout
				}
				c.Transport = cloned
			}
		case *http.Transport:
			cloned := tr.Clone()
			if cloned.ResponseHeaderTimeout == 0 {
				cloned.ResponseHeaderTimeout = defaultHTTPTimeout
			}
			c.Transport = cloned
		}
	}
	return c
}

func cloneHTTPClient(base *http.Client, allowInsecureHTTP bool) *http.Client {
	var c http.Client
	if base != nil {
		c = *base
	}
	origCheck := c.CheckRedirect
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return fmt.Errorf("stopped after %d redirects", maxRedirects)
		}
		if _, err := validateURL(req.URL.String(), allowInsecureHTTP); err != nil {
			return err
		}
		// Never leak Authorization headers across hosts or onto insecure HTTP.
		if len(via) > 0 {
			prev := via[len(via)-1]
			if !strings.EqualFold(prev.URL.Host, req.URL.Host) || !strings.EqualFold(req.URL.Scheme, "https") {
				req.Header.Del("Authorization")
			}
		}
		if origCheck != nil {
			return origCheck(req, via)
		}
		return nil
	}
	return &c
}

// downloadIdleTimeout bounds how long reading a download body may stall without
// receiving bytes. Total transfer time stays unlimited while bytes flow. Test seam.
var downloadIdleTimeout = defaultHTTPTimeout

type idleTimeoutBody struct {
	rc      io.ReadCloser
	timeout time.Duration
	mu      sync.Mutex
	timer   *time.Timer
	closed  bool
}

// withIdleTimeout wraps a response body so a stalled Read fails after timeout by
// closing the underlying body. Each Read that receives bytes resets the timer.
func withIdleTimeout(rc io.ReadCloser, timeout time.Duration) io.ReadCloser {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	b := &idleTimeoutBody{rc: rc, timeout: timeout}
	b.timer = time.AfterFunc(timeout, b.expire)
	return b
}

func (b *idleTimeoutBody) expire() {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	b.mu.Unlock()
	_ = b.rc.Close()
}

func (b *idleTimeoutBody) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	b.mu.Lock()
	if err != nil {
		if !b.closed {
			b.closed = true
			b.timer.Stop()
		}
	} else if n > 0 && !b.closed {
		b.timer.Reset(b.timeout)
	}
	b.mu.Unlock()
	return n, err
}

func (b *idleTimeoutBody) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	b.timer.Stop()
	b.mu.Unlock()
	return b.rc.Close()
}

func readBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = defaultMaxMetadataSize
	}
	lr := io.LimitReader(r, maxBytes+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: limit %d bytes", ErrDownloadTooLarge, maxBytes)
	}
	return data, nil
}

func copyBounded(dst io.Writer, src io.Reader, maxBytes int64) (int64, error) {
	if maxBytes <= 0 {
		maxBytes = defaultMaxDownloadSize
	}
	n, err := io.Copy(dst, io.LimitReader(src, maxBytes+1))
	if err != nil {
		return n, err
	}
	if n > maxBytes {
		return n, fmt.Errorf("%w: limit %d bytes", ErrDownloadTooLarge, maxBytes)
	}
	return n, nil
}
