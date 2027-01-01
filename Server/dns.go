package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	maxQuery  = 4096
	maxAnswer = 65535
	media     = "application/dns-message"
	upstream  = "https://cloudflare-dns.com/dns-query"
)

func wireMedia(s string) bool {
	mt, _, err := mime.ParseMediaType(s)
	return err == nil && mt == media
}

func u16(b []byte) uint16 { return binary.BigEndian.Uint16(b) }

// Accept a single standard, uncompressed IN question, optionally with one
// EDNS0 OPT. Never forward zone transfers, updates, client subnet data or
// additional resource records. The original wire bytes remain unmodified.
func questionEnd(q []byte) int {
	if len(q) < 17 || len(q) > maxQuery || u16(q[2:])&^uint16(0x0130) != 0 ||
		u16(q[4:]) != 1 || u16(q[6:]) != 0 || u16(q[8:]) != 0 || u16(q[10:]) > 1 {
		return 0
	}
	i := 12
	for {
		if i >= len(q) || i-12 >= 255 || q[i] > 63 {
			return 0
		}
		n := int(q[i])
		i++
		if n == 0 {
			break
		}
		i += n
	}
	if i+4 > len(q) || u16(q[i+2:]) != 1 {
		return 0
	}
	typ := u16(q[i:])
	if typ == 0 || typ == 41 || (typ >= 249 && typ <= 255) {
		return 0
	}
	end := i + 4
	if u16(q[10:]) == 0 {
		if end != len(q) {
			return 0
		}
		return end
	}
	opt := q[end:]
	if len(opt) < 11 || opt[0] != 0 || u16(opt[1:]) != 41 || u16(opt[5:]) != 0 || int(u16(opt[9:])) != len(opt)-11 {
		return 0
	}
	for opts := opt[11:]; len(opts) != 0; {
		if len(opts) < 4 || u16(opts) == 8 {
			return 0
		}
		n := int(u16(opts[2:])) + 4
		if n > len(opts) {
			return 0
		}
		opts = opts[n:]
	}
	return end
}

func lowerHex(s string) bool {
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Only the random nonce from this exact, reserved pattern may be retained.
// DNS names are case-insensitive; a resolver may randomize label letter case.
func probeID(q []byte) string {
	if len(q) < 64 || q[12] != 34 || !bytes.EqualFold(q[13:15], []byte("p-")) ||
		!bytes.EqualFold(q[47:60], []byte("\x07example\x03org\x00")) {
		return ""
	}
	id := strings.ToLower(string(q[15:47]))
	if !lowerHex(id) {
		return ""
	}
	return id
}

func validAnswer(q, a []byte, end int) bool {
	return end >= 17 && end <= len(q) && len(a) >= end && len(a) <= maxAnswer &&
		u16(a) == u16(q) && (u16(a[2:])&0xf800) == 0x8000 && u16(a[4:]) == 1 &&
		bytes.EqualFold(a[12:end-4], q[12:end-4]) && bytes.Equal(a[end-4:end], q[end-4:end])
}

// The transport dials only a fixed numeric address. The request URL carries
// the expected name for both TLS authentication and the HTTP Host header.
// It never uses system DNS, environment proxies or redirects.
func newClient(ip string) *http.Client {
	d := &net.Dialer{Timeout: 1500 * time.Millisecond, KeepAlive: 30 * time.Second}
	return &http.Client{
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return d.DialContext(ctx, "tcp4", net.JoinHostPort(ip, "443"))
			},
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, ServerName: "cloudflare-dns.com"},
			TLSHandshakeTimeout:    2 * time.Second,
			ResponseHeaderTimeout:  3 * time.Second,
			IdleConnTimeout:        75 * time.Second,
			MaxConnsPerHost:        8,
			MaxIdleConnsPerHost:    4,
			MaxResponseHeaderBytes: 16 << 10,
			DisableCompression:     true,
			ForceAttemptHTTP2:      true,
		},
		Timeout:       3500 * time.Millisecond,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}
}

type resolvers []*http.Client

func (clients resolvers) resolve(ctx context.Context, q []byte, end int) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	for _, client := range clients {
		if ctx.Err() != nil {
			break
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, upstream, bytes.NewReader(q))
		if err != nil {
			break
		}
		req.Header.Set("Content-Type", media)
		req.Header.Set("Accept", media)
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		if resp.StatusCode != 200 || !wireMedia(resp.Header.Get("Content-Type")) || resp.ContentLength > maxAnswer {
			resp.Body.Close()
			continue
		}
		a, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
		resp.Body.Close()
		if err == nil && validAnswer(q, a, end) {
			return a, nil
		}
	}
	return nil, errors.New("upstream unavailable")
}
