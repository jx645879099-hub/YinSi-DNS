package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	rate  = 120
	burst = 180
	ttl   = 2 * time.Minute
)

type service struct {
	token          string
	clients        resolvers
	slots          chan struct{}
	mu             sync.Mutex
	queries, bytes uint64
	ids            map[string]time.Time
	credit         float64
	last           time.Time
}

func newService(token string, clients resolvers) *service {
	return &service{token: token, clients: clients, slots: make(chan struct{}, 48), ids: make(map[string]time.Time),
		credit: burst, last: time.Now()}
}

func (s *service) acquire(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.After(s.last) {
		s.credit = min(burst, s.credit+now.Sub(s.last).Seconds()*rate)
		s.last = now
	}
	if s.credit < 1 {
		return false
	}
	s.credit--
	return true
}

func (s *service) record(id string, size int, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.queries++
	s.bytes += uint64(size)
	if id == "" {
		return
	}
	if _, existing := s.ids[id]; !existing && len(s.ids) >= 128 {
		var oldest string
		for key, t := range s.ids {
			if oldest == "" || t.Before(s.ids[oldest]) {
				oldest = key
			}
		}
		delete(s.ids, oldest)
	}
	s.ids[id] = now
}

func (s *service) expire(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, t := range s.ids {
		if now.Sub(t) >= ttl {
			delete(s.ids, key)
		}
	}
}

func (s *service) status(w http.ResponseWriter, id string) {
	s.mu.Lock()
	n, b, t := s.queries, s.bytes, s.ids[id]
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if id != "" {
		_ = json.NewEncoder(w).Encode(map[string]bool{"seen": !t.IsZero() && time.Since(t) < ttl})
	} else {
		_ = json.NewEncoder(w).Encode(map[string]uint64{"queries": n, "bytes": b})
	}
}

func readWire(r *http.Request) ([]byte, int) {
	switch r.Method {
	case http.MethodGet:
		param, ok := strings.CutPrefix(r.URL.RawQuery, "dns=")
		if !ok || r.ContentLength != 0 || len(param) > base64.RawURLEncoding.EncodedLen(maxQuery) {
			return nil, 400
		}
		b, err := base64.RawURLEncoding.Strict().DecodeString(param)
		if err != nil {
			return nil, 400
		}
		return b, 0
	case http.MethodPost:
		if r.URL.RawQuery != "" {
			return nil, 400
		}
		if !wireMedia(r.Header.Get("Content-Type")) || r.Header.Get("Content-Encoding") != "" {
			return nil, 415
		}
		if r.ContentLength > maxQuery {
			return nil, 413
		}
		b, err := io.ReadAll(io.LimitReader(r.Body, maxQuery+1))
		if err != nil {
			return nil, 400
		}
		if len(b) > maxQuery {
			return nil, 413
		}
		return b, 0
	default:
		return nil, 405
	}
}

func (s *service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	token, route, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if r.TLS == nil || !ok || r.URL.RawPath != "" || r.URL.IsAbs() ||
		subtle.ConstantTimeCompare([]byte(token), []byte(s.token)) != 1 {
		w.WriteHeader(404)
		return
	}
	if !s.acquire(time.Now()) {
		w.WriteHeader(429)
		return
	}
	if route != "dns-query" {
		if r.Method == http.MethodGet && r.URL.RawQuery == "" && r.ContentLength == 0 {
			if route == "stats" {
				s.status(w, "")
				return
			}
			if id, ok := strings.CutPrefix(route, "probe/"); ok && len(id) == 32 && lowerHex(id) {
				s.status(w, id)
				return
			}
		}
		w.WriteHeader(404)
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		w.WriteHeader(503)
		return
	}
	q, code := readWire(r)
	if code != 0 {
		w.WriteHeader(code)
		return
	}
	end := questionEnd(q)
	if end == 0 {
		w.WriteHeader(400)
		return
	}
	a, err := s.clients.resolve(r.Context(), q, end)
	if err != nil {
		w.WriteHeader(502)
		return
	}
	s.record(probeID(q), len(q)+len(a), time.Now())
	w.Header().Set("Content-Type", media)
	_, _ = w.Write(a)
}

func loadToken(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", errors.New("cannot read token file")
	}
	token := strings.TrimSpace(string(b))
	if len(token) != 64 || !lowerHex(token) {
		return "", errors.New("expected 32 random bytes encoded as 64 lowercase hexadecimal characters")
	}
	return token, nil
}

func makeServer(addr string, s *service) *http.Server {
	var conns atomic.Int32
	return &http.Server{
		Addr: addr, Handler: s,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
		HTTP2:             &http.HTTP2Config{MaxConcurrentStreams: 64},
		MaxHeaderBytes:    16 << 10,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       8 * time.Second,
		WriteTimeout:      12 * time.Second,
		IdleTimeout:       60 * time.Second,
		// Avoid recording client IPs, private endpoints and query strings
		// even on protocol errors or client disconnects.
		ErrorLog: log.New(io.Discard, "", 0),
		ConnState: func(c net.Conn, state http.ConnState) {
			switch state {
			case http.StateNew:
				if conns.Add(1) > 96 {
					_ = c.Close()
				}
			case http.StateClosed, http.StateHijacked:
				conns.Add(-1)
			}
		},
	}
}

func main() {
	token, err := loadToken(os.Getenv("TOKEN_FILE"))
	if err != nil {
		log.Fatal(err)
	}
	addr := os.Getenv("LISTEN_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8443"
	}
	s := newService(token, resolvers{newClient("1.1.1.1"), newClient("1.0.0.1")})
	srv := makeServer(addr, s)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case now := <-ticker.C:
				s.expire(now)
			case <-ctx.Done():
				shutdown, cancel := context.WithTimeout(context.Background(), 8*time.Second)
				defer cancel()
				_ = srv.Shutdown(shutdown)
				return
			}
		}
	}()
	err = srv.ListenAndServeTLS(os.Getenv("TLS_CERT_FILE"), os.Getenv("TLS_KEY_FILE"))
	if !errors.Is(err, http.ErrServerClosed) {
		log.Fatal("cannot start HTTPS server; check listener, certificate and private key")
	}
	<-done
}
