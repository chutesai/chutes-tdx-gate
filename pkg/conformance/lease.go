package conformance

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"time"

	"github.com/chutesai/chutes-tdx-gate/pkg/e2ev2"
	"github.com/chutesai/chutes-tdx-gate/pkg/gate"
)

// leaseBody is lease.json's body rule: Len bytes, byte i being (First + i) mod 256.
type leaseBody struct {
	Len   int `json:"len"`
	First int `json:"first"`
}

func (b leaseBody) bytes() []byte {
	out := make([]byte, b.Len)
	for i := range out {
		out[i] = byte(b.First + i)
	}
	return out
}

type leaseCase struct {
	Name     string    `json:"name"`
	Lease    bool      `json:"lease"`
	Method   string    `json:"method"`
	Framing  string    `json:"framing"`
	Body     leaseBody `json:"body"`
	Declared int       `json:"declared_length"`
	Expect   struct {
		Status    int        `json:"status"`
		Body      string     `json:"answer_body_b64"`
		Forwarded *leaseBody `json:"forwarded"`
	} `json:"expect"`
}

// received is what the stand-in application saw of one forward.
type received struct {
	method, path string
	header       http.Header
	length       int64
	chunked      bool
	body         []byte
}

// Lease runs lease.json: the configuration cases through gate.ParseConfig, and the requests
// over loopback against a gate (its identity unknown, then known) in front of a stand-in
// application that records what reaches it and answers 418 with a header and a body, none of
// which may reach the caller.
func Lease(dir string) (*Result, error) {
	var v struct {
		BaseConfig map[string]json.RawMessage `json:"base_config"`
		Configs    []struct {
			Name         string                     `json:"name"`
			Set          map[string]json.RawMessage `json:"set"`
			Expect       string                     `json:"expect"`
			LeaseAppPath *string                    `json:"lease_app_path"`
		} `json:"configs"`
		Requests []leaseCase `json:"requests"`
	}
	if err := load(dir, "lease.json", &v); err != nil {
		return nil, err
	}
	res := &Result{Group: "lease.json"}
	doc := func(set map[string]json.RawMessage) []byte {
		merged := map[string]json.RawMessage{}
		for k, x := range v.BaseConfig {
			merged[k] = x
		}
		for k, x := range set {
			merged[k] = x
		}
		raw, _ := json.Marshal(merged)
		return raw
	}
	for _, c := range v.Configs {
		cfg, err := gate.ParseConfig(doc(c.Set))
		switch c.Expect {
		case "accept":
			want := ""
			if c.LeaseAppPath != nil {
				want = *c.LeaseAppPath
			}
			res.check(err == nil && cfg.LeaseAppPath == want, "config %q: %v", c.Name, err)
		default:
			res.check(err != nil, "config %q accepted", c.Name)
		}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	got := make(chan received, 64)
	app := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- received{r.Method, r.URL.Path, r.Header.Clone(), r.ContentLength, len(r.TransferEncoding) > 0, body}
		w.Header().Set("X-App", "must-not-pass")
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write([]byte("the application's answer"))
	})}
	go func() { _ = app.Serve(ln) }()
	defer app.Close()

	for _, on := range []bool{true, false} {
		set := map[string]json.RawMessage{}
		if on {
			set["lease"] = json.RawMessage(`{"app_path":"/v1/lease"}`)
		}
		cfg, err := gate.ParseConfig(doc(set))
		if err != nil {
			return nil, err
		}
		cfg.AppBase = "http://" + ln.Addr().String()
		key, err := e2ev2.GenerateKey()
		if err != nil {
			return nil, err
		}
		g := gate.New(cfg, key, nil)
		gl, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: g.Handler()}
		go func() { _ = srv.Serve(gl) }()
		for _, known := range []bool{false, true} {
			if known {
				g.SetIdentity("6b1c0e7e-4d0b-4f2a-9a57-1f3d2c8b9e40", "5813945712345678901")
			}
			for _, c := range v.Requests {
				if c.Lease == on {
					leaseRequestCase(res, gl.Addr().String(), c, known, got)
				}
			}
		}
		// Nothing reached the application but the expected forwards.
		time.Sleep(300 * time.Millisecond)
		res.check(len(got) == 0, "lease on=%v: %d unexpected forward(s)", on, len(got))
		for len(got) > 0 {
			<-got
		}
		srv.Close()
	}
	return res, nil
}

func leaseRequestCase(res *Result, addr string, c leaseCase, known bool, got chan received) {
	name := fmt.Sprintf("request %q (identity known: %v)", c.Name, known)
	resp, raw, err := leaseExchange(addr, c)
	if err != nil {
		res.check(false, "%s: %v", name, err)
		return
	}
	res.check(resp.StatusCode == c.Expect.Status, "%s: status %d, want %d", name, resp.StatusCode, c.Expect.Status)
	res.check(len(raw) == 0 && c.Expect.Body == "", "%s: an answer body of %d bytes", name, len(raw))
	res.check(resp.Header.Get("Content-Type") == "" && len(resp.TransferEncoding) == 0 && resp.Header.Get("X-App") == "",
		"%s: answer headers %v", name, resp.Header)
	if cl := resp.Header.Get("Content-Length"); cl != "" {
		res.check(cl == "0" && resp.StatusCode != http.StatusNoContent, "%s: Content-Length %q", name, cl)
	}
	allow, hasAllow := resp.Header["Allow"]
	if c.Expect.Status == http.StatusMethodNotAllowed {
		res.check(len(allow) == 1 && allow[0] == "POST", "%s: Allow %v", name, allow)
	} else {
		res.check(!hasAllow, "%s: Allow on a %d", name, resp.StatusCode)
	}
	if c.Expect.Forwarded == nil {
		return
	}
	select {
	case r := <-got:
		want := c.Expect.Forwarded.bytes()
		keys := make([]string, 0, len(r.header))
		for k := range r.header {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		ok := r.method == http.MethodPost && r.path == "/v1/lease" && bytes.Equal(r.body, want) &&
			r.length == int64(len(want)) && !r.chunked && r.header.Get("Content-Type") == "application/octet-stream" &&
			fmt.Sprint(keys) == "[Content-Length Content-Type]" && r.header.Get("Content-Length") == fmt.Sprint(len(want))
		res.check(ok, "%s: forwarded %s %s %v (%d bytes)", name, r.method, r.path, keys, len(r.body))
	case <-time.After(5 * time.Second):
		res.check(false, "%s: nothing forwarded", name)
	}
}

// leaseExchange sends one request as the validator does (spec section 4.5), the body framed as
// the case says, and reads the answer.
func leaseExchange(addr string, c leaseCase) (*http.Response, []byte, error) {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	body := c.Body.bytes()
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s /lease HTTP/1.1\r\nHost: %s\r\nAccept-Encoding: identity\r\nConnection: close\r\nUser-Agent: chutes-vms-controller/1\r\n", c.Method, addr)
	switch c.Framing {
	case "content-length":
		fmt.Fprintf(&b, "Content-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n", len(body))
		b.Write(body)
	case "chunked":
		b.WriteString("Content-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
		for rest := body; len(rest) > 0; {
			n := min(len(rest), 4096)
			fmt.Fprintf(&b, "%x\r\n", n)
			b.Write(rest[:n])
			b.WriteString("\r\n")
			rest = rest[n:]
		}
		b.WriteString("0\r\n\r\n")
	case "declared-only":
		// The declared body is never sent: the answer must come before it.
		fmt.Fprintf(&b, "Content-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n", c.Declared)
	case "none":
		b.WriteString("\r\n")
	default:
		return nil, nil, fmt.Errorf("unknown framing %q", c.Framing)
	}
	if _, err := conn.Write(b.Bytes()); err != nil {
		return nil, nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: c.Method})
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	return resp, raw, err
}
