// Package egress builds the one HTTP client attestd uses for outbound calls
// (transparency log, OIDC discovery, webhook fan-out).
package egress

import (
	"crypto/tls"
	"net"
	"net/http"
	"time"
)

// Options tunes the client; zero values are fine for most callers.
type Options struct {
	Timeout        time.Duration
	MaxIdlePerHost int
	UserAgent      string
}

// tlsConfig pins outbound TLS to 1.3 with the hybrid post-quantum group only.
// Every endpoint we call sits behind a CDN that negotiates it; if one ever
// stops, the handshake fails loudly instead of quietly downgrading.
func tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
}

// New returns a client with sane timeouts and the TLS policy above.
func New(opts Options) *http.Client {
	if opts.Timeout == 0 {
		opts.Timeout = 20 * time.Second
	}
	if opts.MaxIdlePerHost == 0 {
		opts.MaxIdlePerHost = 8
	}

	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         dialer.DialContext,
		TLSClientConfig:     tlsConfig(),
		TLSHandshakeTimeout: 5 * time.Second,
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: opts.MaxIdlePerHost,
		IdleConnTimeout:     90 * time.Second,
	}

	var rt http.RoundTripper = transport
	if opts.UserAgent != "" {
		rt = userAgent{next: transport, ua: opts.UserAgent}
	}
	return &http.Client{Timeout: opts.Timeout, Transport: rt}
}

type userAgent struct {
	next http.RoundTripper
	ua   string
}

func (u userAgent) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("User-Agent", u.ua)
	return u.next.RoundTrip(r)
}
