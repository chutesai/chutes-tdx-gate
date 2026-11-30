package gate

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chutesai/chutes-tdx-gate/pkg/e2ev2"
)

// leaseApp is a stand-in application for the lease route: it records every ticket that reaches
// /v1/lease, then waits for release (when set) and answers as answer says.
type leaseApp struct {
	mu      sync.Mutex
	tickets [][]byte
	entered chan struct{}
	release chan struct{}
	answer  func(w http.ResponseWriter)
}

func newLeaseApp() *leaseApp { return &leaseApp{entered: make(chan struct{}, 64)} }

// Spec section 4.5's numbers: the tests use them, not LeaseForwards and LeaseMaxBytes, so that a
// change of the constants fails them.
const (
	specForwards = 4
	specMaxBytes = 8192
)

func (a *leaseApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/v1/lease" {
		w.WriteHeader(201) // the E2E routes and the health path
		return
	}
	body, _ := io.ReadAll(r.Body)
	a.mu.Lock()
	a.tickets = append(a.tickets, body)
	a.mu.Unlock()
	select {
	case a.entered <- struct{}{}:
	default: // more than the tests wait for: never block the application
	}
	if a.release != nil {
		<-a.release
	}
	if a.answer != nil {
		a.answer(w)
		return
	}
	w.WriteHeader(204)
}

func (a *leaseApp) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.tickets)
}

func (a *leaseApp) last() []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.tickets[len(a.tickets)-1]
}

// waitEntered waits for n more tickets to reach the application.
func (a *leaseApp) waitEntered(t *testing.T, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		select {
		case <-a.entered:
		case <-time.After(5 * time.Second):
			t.Fatalf("%d of %d forwards reached the application", i, n)
		}
	}
}

func leaseOn(c *Config) { c.LeaseAppPath = "/v1/lease" }

// sendLease sends one request to /lease; chunked hides the body's length.
func (f *fixture) sendLease(t *testing.T, method string, body []byte, chunked bool) *http.Response {
	t.Helper()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
		if chunked {
			r = io.MultiReader(r)
		}
	}
	req, _ := http.NewRequest(method, f.srv.URL+"/lease", r)
	if chunked {
		req.ContentLength = -1
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("User-Agent", "chutes-vms-controller/1")
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("%s /lease: %v", method, err)
	}
	return resp
}

// expectLease checks a lease answer: the status, no body, no Content-Type, Allow: POST on a 405
// only, and no header but the server's own.
func expectLease(t *testing.T, resp *http.Response, status int) {
	t.Helper()
	body := readAll(t, resp)
	if resp.StatusCode != status || len(body) != 0 {
		t.Fatalf("got %d with %d body bytes (%q), want %d and no body", resp.StatusCode, len(body), body, status)
	}
	if len(resp.TransferEncoding) != 0 {
		t.Fatalf("Transfer-Encoding %v", resp.TransferEncoding)
	}
	for name, values := range resp.Header {
		switch {
		case name == "Date":
		case name == "Connection" && values[0] == "close":
		case name == "Content-Length" && values[0] == "0" && status != http.StatusNoContent:
		case name == "Allow" && values[0] == "POST" && len(values) == 1 && status == http.StatusMethodNotAllowed:
		default:
			t.Fatalf("answer %d carries %s: %v", status, name, values)
		}
	}
	if _, ok := resp.Header["Allow"]; ok != (status == http.StatusMethodNotAllowed) {
		t.Fatalf("Allow with %d: %v", status, ok)
	}
}

func ticket(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(i*7 + 3)
	}
	return out
}

// The 204 is answered while the application still holds the ticket unanswered.
func TestLeaseAnsweredBeforeTheApplication(t *testing.T) {
	app := newLeaseApp()
	app.release = make(chan struct{})
	f := newFixture(t, app, leaseOn)
	defer close(app.release)
	start := time.Now()
	expectLease(t, f.sendLease(t, "POST", ticket(100), false), 204)
	if d := time.Since(start); d > time.Second {
		t.Fatalf("the 204 took %v", d)
	}
	app.waitEntered(t, 1)
	if !bytes.Equal(app.last(), ticket(100)) {
		t.Fatal("the ticket reached the application changed")
	}
}

// Whatever the application answers, and however long it takes, the caller gets the same 204 at once.
func TestLeaseApplicationNeverReachesTheCaller(t *testing.T) {
	answers := map[string]func(w http.ResponseWriter){
		"200 with a body and headers": func(w http.ResponseWriter) {
			w.Header().Set("X-App-Secret", "must-not-pass")
			w.Header().Set("Set-Cookie", "a=b")
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("the application's answer"))
		},
		"500": func(w http.ResponseWriter) {
			w.WriteHeader(500)
			_, _ = w.Write([]byte(`{"error":"down"}`))
		},
		"a huge body": func(w http.ResponseWriter) {
			w.WriteHeader(200)
			chunk := bytes.Repeat([]byte("x"), 1<<20)
			for i := 0; i < 64; i++ {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		},
		"slow": func(w http.ResponseWriter) {
			time.Sleep(1500 * time.Millisecond)
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(503)
		},
	}
	for name, answer := range answers {
		t.Run(name, func(t *testing.T) {
			app := newLeaseApp()
			app.answer = answer
			f := newFixture(t, app, leaseOn)
			for i := 0; i < 2; i++ {
				start := time.Now()
				resp := f.sendLease(t, "POST", ticket(64), false)
				if d := time.Since(start); d > time.Second {
					t.Fatalf("the 204 took %v", d)
				}
				expectLease(t, resp, 204)
				app.waitEntered(t, 1)
			}
		})
	}
	// An application that is down changes nothing either.
	f := newFixture(t, nil, leaseOn)
	f.app.Close()
	expectLease(t, f.sendLease(t, "POST", ticket(64), false), 204)
}

// The application receives exactly POST <app_path> with Host, Content-Length and Content-Type:
// application/octet-stream, and the ticket's bytes as sent; none of the caller's headers.
func TestLeaseForwardBytes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		var head strings.Builder
		length := 0
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			head.WriteString(line)
			if strings.HasPrefix(strings.ToLower(line), "content-length:") {
				fmt.Sscanf(strings.TrimSpace(line[len("content-length:"):]), "%d", &length)
			}
			if line == "\r\n" {
				break
			}
		}
		body := make([]byte, length)
		_, _ = io.ReadFull(br, body)
		got <- head.String() + string(body)
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nX-App: 1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"))
	}()
	f := newFixture(t, nil, func(c *Config) { leaseOn(c); c.AppBase = "http://" + ln.Addr().String() })
	sent := "\x00tick\r\n\xffet"
	req, _ := http.NewRequest(http.MethodPost, f.srv.URL+"/lease", strings.NewReader(sent))
	req.Header = http.Header{
		"Content-Type": {"application/octet-stream"}, "User-Agent": {"chutes-vms-controller/1"},
		"Accept-Encoding": {"identity"}, "Authorization": {"x"}, "X-Chutes-Caller": {"someone"},
	}
	req.Close = true
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	expectLease(t, resp, 204)
	select {
	case wire := <-got:
		want := "POST /v1/lease HTTP/1.1\r\nHost: " + ln.Addr().String() + "\r\nContent-Length: " + fmt.Sprint(len(sent)) +
			"\r\nContent-Type: application/octet-stream\r\n\r\n" + sent
		if wire != want {
			t.Fatalf("application request:\n%q\nwant\n%q", wire, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nothing forwarded")
	}
}

// At most 4 tickets are on their way to the application; more are dropped, still 204.
func TestLeaseForwardBound(t *testing.T) {
	app := newLeaseApp()
	app.release = make(chan struct{})
	f := newFixture(t, app, leaseOn)
	released := false
	defer func() {
		if !released {
			close(app.release)
		}
	}()
	for i := 0; i < specForwards+2; i++ {
		expectLease(t, f.sendLease(t, "POST", ticket(10+i), false), 204)
	}
	app.waitEntered(t, specForwards)
	time.Sleep(300 * time.Millisecond)
	if n := app.count(); n != specForwards || len(f.g.forwards) != specForwards {
		t.Fatalf("%d forwards in flight, the bound is %d", n, specForwards)
	}
	close(app.release)
	released = true
	waitForwardsDone(t, f.g)
	expectLease(t, f.sendLease(t, "POST", ticket(3), false), 204)
	app.waitEntered(t, 1)
	if n := app.count(); n != specForwards+1 || !bytes.Equal(app.last(), ticket(3)) {
		t.Fatalf("%d tickets reached the application", n)
	}
}

func waitForwardsDone(t *testing.T, g *Gate) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for len(g.forwards) > 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d forward(s) still hold their slot", len(g.forwards))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A forward the application does not answer frees its slot after LeaseForwardTimeout.
func TestLeaseForwardTimeout(t *testing.T) {
	old := LeaseForwardTimeout
	LeaseForwardTimeout = 200 * time.Millisecond
	defer func() { LeaseForwardTimeout = old }()
	app := newLeaseApp()
	app.release = make(chan struct{})
	f := newFixture(t, app, leaseOn)
	defer close(app.release)
	for i := 0; i < specForwards; i++ {
		expectLease(t, f.sendLease(t, "POST", ticket(5), false), 204)
	}
	app.waitEntered(t, specForwards)
	waitForwardsDone(t, f.g)
	expectLease(t, f.sendLease(t, "POST", ticket(6), false), 204)
	app.waitEntered(t, 1)
}

// The other answers, each with no body: 413 over 8192 bytes (declared or not), 405 for another
// method, 404 without the lease key (any method); 204 for 0..8192 bytes, nothing forwarded for 0.
func TestLeaseAnswers(t *testing.T) {
	app := newLeaseApp()
	f := newFixture(t, app, leaseOn)
	for _, chunked := range []bool{false, true} {
		expectLease(t, f.sendLease(t, "POST", ticket(specMaxBytes+1), chunked), 413)
		expectLease(t, f.sendLease(t, "POST", ticket(4*specMaxBytes), chunked), 413)
		expectLease(t, f.sendLease(t, "POST", ticket(specMaxBytes), chunked), 204)
		app.waitEntered(t, 1)
		if !bytes.Equal(app.last(), ticket(specMaxBytes)) {
			t.Fatal("the 8192-byte ticket reached the application changed")
		}
		expectLease(t, f.sendLease(t, "POST", ticket(1), chunked), 204)
		app.waitEntered(t, 1)
		expectLease(t, f.sendLease(t, "POST", []byte{}, chunked), 204)
	}
	expectLease(t, f.sendLease(t, "POST", nil, false), 204)
	for _, m := range []string{"GET", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"} {
		expectLease(t, f.sendLease(t, m, nil, false), 405)
	}
	expectLease(t, f.sendLease(t, "PUT", ticket(10), false), 405)
	expectLease(t, f.sendLease(t, "GET", ticket(specMaxBytes+1), false), 405)
	time.Sleep(200 * time.Millisecond)
	if n := app.count(); n != 4 {
		t.Fatalf("%d tickets reached the application, want 4", n)
	}

	off := newLeaseApp()
	g := newFixture(t, off, nil)
	for _, m := range []string{"POST", "GET", "PUT"} {
		expectLease(t, g.sendLease(t, m, ticket(10), false), 404)
	}
	expectLease(t, g.sendLease(t, "POST", ticket(specMaxBytes+1), false), 404)
	expectLease(t, g.sendLease(t, "GET", nil, false), 404)
	time.Sleep(200 * time.Millisecond)
	if off.count() != 0 {
		t.Fatal("a ticket reached the application without the lease key")
	}
}

// rawLease writes head (and nothing after it) on a connection of its own and reads the answer's
// status line within 2 s: the gate must answer without reading what was not sent.
func rawLease(t *testing.T, f *fixture, head string) string {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(f.srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte(head)); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatalf("no answer before the rest of the body: %v", err)
	}
	return line
}

// A declared length over 8192 is refused before anything is read, and a body of unknown length
// is read to 8193 bytes at most: neither waits for the rest.
func TestLeaseOverCapNotRead(t *testing.T) {
	app := newLeaseApp()
	f := newFixture(t, app, leaseOn)
	head := "POST /lease HTTP/1.1\r\nHost: x\r\nContent-Type: application/octet-stream\r\n"
	if line := rawLease(t, f, head+"Content-Length: 1048576\r\n\r\n"); line != "HTTP/1.1 413 Request Entity Too Large\r\n" {
		t.Fatalf("declared 1 MiB: %q", line)
	}
	if line := rawLease(t, f, head+"Content-Length: 8193\r\n\r\n"+string(ticket(100))); line != "HTTP/1.1 413 Request Entity Too Large\r\n" {
		t.Fatalf("declared 8193: %q", line)
	}
	chunked := head + "Transfer-Encoding: chunked\r\n\r\n" + fmt.Sprintf("%x\r\n", specMaxBytes+1) + string(ticket(specMaxBytes+1)) + "\r\n"
	if line := rawLease(t, f, chunked); line != "HTTP/1.1 413 Request Entity Too Large\r\n" {
		t.Fatalf("chunked, unterminated: %q", line)
	}
	if app.count() != 0 {
		t.Fatal("a ticket over the cap reached the application")
	}
}

// The lease route works before the identity is known (it binds nothing to it).
func TestLeaseIdentityNotNeeded(t *testing.T) {
	app := newLeaseApp()
	f := newFixture(t, app, func(c *Config) { leaseOn(c); c.IdentitySource = "gce-metadata" })
	if f.g.Identity().Known {
		t.Fatal("the identity is known")
	}
	expectLease(t, f.sendLease(t, "POST", ticket(20), false), 204)
	app.waitEntered(t, 1)
}

// /lease is never an E2E route, and the forwards use none of the E2E routes' in-flight cap,
// memory budget or replay cache: with max_inflight 1 and every forward slot held, a request
// to an E2E route is served.
func TestLeaseApartFromE2E(t *testing.T) {
	off := newFixture(t, echoApp(), func(c *Config) { c.Routes = append(c.Routes, e2ev2.Route{Path: "/lease", AppPath: "/v1/compress"}) })
	env, seed := off.envelope("/lease", false, map[string]any{})
	expectLease(t, off.post(t, "/lease", off.seal(t, env, seed).blob, nil), 404)

	app := newLeaseApp()
	app.release = make(chan struct{})
	f := newFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/lease" {
			app.ServeHTTP(w, r)
			return
		}
		echoApp().ServeHTTP(w, r)
	}), func(c *Config) { leaseOn(c); c.Limits.MaxInflight = 1 })
	defer close(app.release)
	for i := 0; i < specForwards; i++ {
		expectLease(t, f.sendLease(t, "POST", ticket(8), false), 204)
	}
	app.waitEntered(t, specForwards)
	if used := f.g.Budget().Used(); used != 0 {
		t.Fatalf("the forwards hold %d bytes of the budget", used)
	}
	env, seed = f.envelope("/v1/compress", false, map[string]any{})
	r := f.seal(t, env, seed)
	if status, _ := openSealed(t, r, f.post(t, "/v1/compress", r.blob, nil)); status != 201 {
		t.Fatalf("an E2E request beside the forwards: %d", status)
	}
	if f.g.cache.Len() != 1 {
		t.Fatalf("the replay cache holds %d nonces", f.g.cache.Len())
	}
}

// The log names the route, the status and whether the ticket was forwarded: no byte of it.
func TestLeaseLog(t *testing.T) {
	var buf safeBuffer
	app := newLeaseApp()
	app.release = make(chan struct{})
	f := newFixture(t, app, leaseOn)
	defer close(app.release)
	f.g.log = slog.New(slog.NewJSONHandler(&buf, nil))
	secret := []byte("lease-ticket-secret-bytes")
	for i := 0; i < specForwards+1; i++ {
		expectLease(t, f.sendLease(t, "POST", secret, false), 204)
	}
	expectLease(t, f.sendLease(t, "GET", nil, false), 405)
	logged := buf.String()
	if strings.Contains(logged, "secret") || strings.Contains(logged, "chutes-vms-controller") || strings.Contains(logged, "octet") {
		t.Fatalf("the log carries the request: %s", logged)
	}
	var lines []string
	for _, line := range strings.Split(strings.TrimSpace(logged), "\n") {
		i := strings.Index(line, `"msg"`)
		lines = append(lines, line[i:])
	}
	sort.Strings(lines)
	want := []string{
		`"msg":"lease","status":204,"forward":"dropped"}`,
		`"msg":"lease","status":204,"forward":"forwarded"}`,
		`"msg":"lease","status":204,"forward":"forwarded"}`,
		`"msg":"lease","status":204,"forward":"forwarded"}`,
		`"msg":"lease","status":204,"forward":"forwarded"}`,
		`"msg":"lease","status":405}`,
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("log:\n%s", strings.Join(lines, "\n"))
	}
}

type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
