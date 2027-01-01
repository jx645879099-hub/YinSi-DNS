package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Exercise the production ServeTLS path without a public listener, real
// credentials, a system proxy or a network dependency.
func TestLiveTLSProtocols(t *testing.T) {
	seed := httptest.NewTLSServer(nil)
	cert := seed.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(seed.Certificate())
	seed.Close()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := makeServer(l.Addr().String(), newService(testToken, nil))
	srv.TLSConfig.Certificates = append(srv.TLSConfig.Certificates, cert)
	stopped := make(chan error, 1)
	go func() { stopped <- srv.ServeTLS(l, "", "") }()
	defer func() {
		srv.Close()
		if <-stopped != http.ErrServerClosed {
			t.Error("serve failed")
		}
	}()
	for _, h2 := range []bool{true, false} {
		c := newClient("1.1.1.1")
		tr := c.Transport.(*http.Transport)
		tr.TLSClientConfig.RootCAs = roots
		tr.TLSClientConfig.ServerName = "127.0.0.1"
		tr.DialContext = (&net.Dialer{}).DialContext
		tr.ForceAttemptHTTP2 = h2
		resp, err := c.Get("https://" + l.Addr().String() + "/" + testToken + "/stats")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		c.CloseIdleConnections()
		if resp.StatusCode != 200 || (resp.ProtoMajor == 2) != h2 {
			t.Fatalf("unexpected response %v, %s", resp.StatusCode, resp.Proto)
		}
	}
}

func TestFixedDestinationAndRedirection(t *testing.T) {
	var hits atomic.Int64
	seed := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "cloudflare-dns.com" || r.URL.Path != "/dns-query" || r.TLS == nil {
			t.Error("unexpected endpoint")
		}
		hits.Add(1)
		w.Header().Set("Location", "https://other.example.org/next")
		w.WriteHeader(307)
	}))
	defer seed.Close()
	c := newClient("1.1.1.1")
	tr := c.Transport.(*http.Transport)
	roots := x509.NewCertPool()
	roots.AddCert(seed.Certificate())
	tr.TLSClientConfig.RootCAs = roots
	tr.TLSClientConfig.ServerName = "127.0.0.1"
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "cloudflare-dns.com:443" {
			return nil, fmt.Errorf("unexpected destination")
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp4", seed.Listener.Addr().String())
	}
	q := query(cname, 1)
	_, err := resolvers{c}.resolve(context.Background(), q, questionEnd(q))
	if err == nil || hits.Load() != 1 {
		t.Fatal("redirect was not rejected")
	}
	c.CloseIdleConnections()
}

var testToken = strings.Repeat("f1", 32)
var id = strings.Repeat("c2", 16)
var cname = "p-" + id + ".example.org"

type mockTransport func(*http.Request) (*http.Response, error)

func (f mockTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func query(name string, typ uint16) []byte {
	q := []byte{0x41, 0x32, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	return append(q, 0, byte(typ>>8), byte(typ), 0, 1)
}

func edns(q []byte, code byte) []byte {
	q[11] = 1
	return append(q, 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 8, 0, code, 0, 4, 0, 0, 0, 0)
}

func answer(q []byte) []byte {
	end := questionEnd(q)
	a := bytes.Clone(q[:end])
	a[2] = 0x81
	a[3] = 0x80
	a[11] = 0
	if probeID(q) != "" {
		a[3] |= 3 // Real probes can give NXDOMAIN.
		return a
	}
	a[7] = 1
	ty := u16(q[end-4:])
	rr := []byte{192, 0, 2, 42}
	switch ty {
	case 28:
		rr = []byte{0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	case 65:
		rr = []byte{0, 1, 0, 0, 5, 0, 4, 0x00, 0x02, 0x00, 0x00} // Opaque ech parameter value.
	}
	a = append(a, 0xc0, 12, byte(ty>>8), byte(ty), 0, 1, 0, 0, 0, 60, 0, byte(len(rr)))
	return append(a, rr...)
}

func fixture(t *testing.T, h2 bool, respond func([]byte) []byte) (*httptest.Server, *service, *atomic.Int64) {
	t.Helper()
	calls := new(atomic.Int64)
	client := newClient("1.1.1.1")
	client.Transport = mockTransport(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		if r.URL.String() != upstream || r.Method != "POST" || r.Header.Get("Content-Type") != media || r.Header.Get("Accept") != media || r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("Cookie") != "" {
			t.Error("outbound contract")
		}
		q, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil {
			return nil, err
		}
		a := respond(q)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(a)), ContentLength: int64(len(a)), Header: http.Header{"Content-Type": {media}}}, nil
	})
	s := newService(testToken, resolvers{client})
	front := httptest.NewUnstartedServer(s)
	front.Config = makeServer(front.Listener.Addr().String(), s)
	// httptest wraps the listener and calls Serve instead of ServeTLS,
	// so the test harness must supply the negotiated protocol explicitly.
	if h2 {
		front.Config.TLSConfig.NextProtos = []string{"h2", "http/1.1"}
	}
	front.TLS = front.Config.TLSConfig.Clone()
	front.EnableHTTP2 = h2
	front.StartTLS()
	t.Cleanup(front.Close)
	return front, s, calls
}

func ask(t *testing.T, front *httptest.Server, method, path string, body []byte, mt string, expected int) []byte {
	t.Helper()
	req, err := http.NewRequest(method, front.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if mt != "" {
		req.Header.Set("Content-Type", mt)
	}
	req.Header.Set("X-Forwarded-For", "192.0.2.42")
	req.Header.Set("Cookie", "never=forward")
	resp, err := front.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != expected || resp.Header.Get("Cache-Control") != "private, no-store" || (resp.ProtoMajor == 2) != front.EnableHTTP2 {
		t.Fatalf("%s status %d, expected %d; protocol %s", method, resp.StatusCode, expected, resp.Proto)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func TestGETPOSTRoundTrip(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("HTTP2=%v", h2), func(t *testing.T) {
			front, _, calls := fixture(t, h2, answer)
			path := "/" + testToken + "/dns-query"
			var total int
			for _, typ := range []uint16{1, 28, 65} {
				q := edns(query("www.example.com", typ), 12)
				a := answer(q)
				got := ask(t, front, "POST", path, q, media, 200)
				if !bytes.Equal(a, got) {
					t.Fatal("POST changed answer")
				}
				got = ask(t, front, "GET", path+"?dns="+base64.RawURLEncoding.EncodeToString(q), nil, "", 200)
				if !bytes.Equal(a, got) {
					t.Fatal("GET changed answer")
				}
				total += 2 * (len(q) + len(a))
			}
			data := ask(t, front, "GET", "/"+testToken+"/stats", nil, "", 200)
			if string(data) != fmt.Sprintf("{\"bytes\":%d,\"queries\":6}\n", total) || calls.Load() != 6 {
				t.Fatalf("stats %s", data)
			}
		})
	}
}

func TestAuthAndInput(t *testing.T) {
	f, s, calls := fixture(t, true, answer)
	path := "/" + testToken + "/dns-query"
	q := query("example.org", 1)
	for _, p := range []string{"/", "/bogus/dns-query", "/" + strings.Repeat("a", 64) + "/stats", "/stats", "/" + testToken + "/../stats", "/bad/probe/" + id, "/" + testToken + "/probe/x"} {
		if len(ask(t, f, "GET", p, nil, "", 404)) != 0 {
			t.Error("unauthorized body")
		}
	}
	ask(t, f, "POST", path, q, "text/plain", 415)
	ask(t, f, "POST", path, make([]byte, maxQuery+1), media, 413)
	ask(t, f, "GET", path+"?dns=invalid&x=y", nil, "", 400)
	ask(t, f, "PUT", path, q, media, 405)
	for _, b := range [][]byte{q[:12], q[:len(q)-1], append(bytes.Clone(q), 0), query("example.org", 252), query("example.org", 255), edns(bytes.Clone(q), 8), bytes.Repeat([]byte{1}, 400)} {
		ask(t, f, "POST", path, b, media, 400)
	}
	for _, idx := range []int{2, 4, 8, 10, 12} {
		changed := bytes.Clone(q)
		changed[idx] = 0xff
		ask(t, f, "POST", path, changed, media, 400)
	}
	req := httptest.NewRequest("POST", "http://local"+path, bytes.NewReader(q))
	r := httptest.NewRecorder()
	s.ServeHTTP(r, req)
	if r.Code != 404 || calls.Load() != 0 {
		t.Fatal("unexpected disclosure")
	}
}

func TestProbeAndExpiry(t *testing.T) {
	f, s, _ := fixture(t, true, answer)
	p := "/" + testToken + "/probe/" + id
	testSeen := func(want bool) {
		t.Helper()
		data := ask(t, f, "GET", p, nil, "", 200)
		if string(data) != fmt.Sprintf("{\"seen\":%t}\n", want) {
			t.Fatalf("probe %s", data)
		}
	}
	testSeen(false)
	for _, bad := range []string{"www.example.org", cname + ".test", "p-" + id + ".example.com", "a-" + id + ".example.org"} {
		ask(t, f, "POST", "/"+testToken+"/dns-query", query(bad, 1), media, 200)
	}
	testSeen(false)
	if len(s.ids) != 0 {
		t.Fatal("retained unexpected names")
	}
	q := query(strings.ToUpper(cname), 1)
	ask(t, f, "GET", "/"+testToken+"/dns-query?dns="+base64.RawURLEncoding.EncodeToString(q), nil, "", 200)
	testSeen(true)
	s.expire(time.Now().Add(ttl))
	testSeen(false)
	q = query(cname, 65)
	ask(t, f, "POST", "/"+testToken+"/dns-query", q, media, 200)
	testSeen(true)
	for i := 0; i < 200; i++ {
		s.record(fmt.Sprintf("%032x", i), 1, time.Now())
	}
	if len(s.ids) != 128 {
		t.Fatal("unbounded probe retention")
	}
}

func TestBadUpstream(t *testing.T) {
	for _, a := range [][]byte{nil, query("example.org", 1), answer(query("example.org", 1)), make([]byte, maxAnswer+1)} {
		f, _, _ := fixture(t, false, func([]byte) []byte { return a })
		ask(t, f, "POST", "/"+testToken+"/dns-query", query(cname, 1), media, 502)
		if got := ask(t, f, "GET", "/"+testToken+"/probe/"+id, nil, "", 200); string(got) != "{\"seen\":false}\n" {
			t.Fatal("false positive")
		}
	}
}

func TestRateAndBound(t *testing.T) {
	s := newService(testToken, nil)
	now := s.last
	for i := 0; i < burst; i++ {
		if !s.acquire(now) {
			t.Fatal("burst rejected")
		}
	}
	if s.acquire(now) || !s.acquire(now.Add(time.Second)) {
		t.Fatal("limit or refill failed")
	}
	for i := 0; i < cap(s.slots); i++ {
		s.slots <- struct{}{}
	}
	req := httptest.NewRequest("POST", "https://local/"+testToken+"/dns-query", bytes.NewReader(query("example.org", 1)))
	req.URL.Scheme = ""
	req.URL.Host = ""
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != 503 {
		t.Fatalf("concurrency cap, got %d", rec.Code)
	}
}
func TestPinnedTransportAndRedirects(t *testing.T) {
	c := newClient("1.1.1.1")
	tr := c.Transport.(*http.Transport)
	if tr.TLSClientConfig.InsecureSkipVerify || tr.Proxy != nil || tr.TLSClientConfig.ServerName != "cloudflare-dns.com" || !tr.ForceAttemptHTTP2 || tr.DialContext == nil || c.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("unexpected transport configuration")
	}
}
func TestTokenFormat(t *testing.T) {
	name := filepath.Join(t.TempDir(), "key")
	for _, v := range []string{testToken + "\r\n", "", strings.Repeat("z", 64), "bad", strings.Repeat("a", 48), strings.Repeat("a", 63), strings.Repeat("a", 66), strings.ToUpper(testToken)} {
		if err := os.WriteFile(name, []byte(v), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := loadToken(name)
		if (err == nil) != (strings.TrimSpace(v) == testToken) || err == nil && got != testToken {
			t.Fatal("invalid token accepted or valid rejected")
		}
	}
}

func TestDNSParsing(t *testing.T) {
	q := edns(query("valid.example.org", 65), 12)
	for i := range q {
		if questionEnd(q[:i]) != 0 {
			t.Fatalf("short query accepted: %d", i)
		}
	}
	if questionEnd(q) == 0 {
		t.Fatal("padded HTTPS query rejected")
	}
	a := answer(q)
	if !validAnswer(q, a, questionEnd(q)) {
		t.Fatal("answer rejected")
	}
	binary.BigEndian.PutUint16(a, 0)
	if validAnswer(q, a, questionEnd(q)) {
		t.Fatal("wrong response id")
	}
}
