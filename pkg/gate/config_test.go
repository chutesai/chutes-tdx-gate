package gate

import (
	"strings"
	"testing"
)

const example = `{"schema": "chutes.tdx-gate-config.v1",
 "listen": "0.0.0.0:8080",
 "app": {"base": "http://127.0.0.1:9000", "health_path": "/health", "timeout_s": 600},
 "health_path": "/health",
 "routes": [{"path": "/v1/compress", "stream": false, "app_path": "/v1/compress"}],
 "identity": {"source": "gce-metadata"},
 "limits": {"max_request_bytes": 8454144, "max_plaintext_bytes": 67108864, "max_answer_bytes": 16777216,
            "max_inflight": 64, "replay_cache_entries": 65536},
 "tsm_report_dir": "/sys/kernel/config/tsm/report"}`

func TestContractExampleConfig(t *testing.T) {
	c, err := ParseConfig([]byte(example))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != "0.0.0.0:8080" || len(c.Routes) != 1 || c.IdentitySource != "gce-metadata" || c.Limits.ReplayCacheEntries != 65536 {
		t.Fatalf("%+v", c)
	}
}

func TestConfigRefusals(t *testing.T) {
	for name, edit := range map[string][2]string{
		"another port":         {`"0.0.0.0:8080"`, `"0.0.0.0:8081"`},
		"a name to listen on":  {`"0.0.0.0:8080"`, `"localhost:8080"`},
		"app not loopback":     {`http://127.0.0.1:9000`, `http://10.0.0.1:9000`},
		"app by name":          {`http://127.0.0.1:9000`, `http://localhost:9000`},
		"app https":            {`http://127.0.0.1:9000`, `https://127.0.0.1:9000`},
		"app with a path":      {`http://127.0.0.1:9000`, `http://127.0.0.1:9000/x`},
		"app with a slash":     {`http://127.0.0.1:9000`, `http://127.0.0.1:9000/`},
		"app with a ?":         {`http://127.0.0.1:9000`, `http://127.0.0.1:9000?`},
		"app on 8080":          {`http://127.0.0.1:9000`, `http://127.0.0.1:8080`},
		"health is /attest":    {`"health_path": "/health",` + "\n" + ` "routes"`, `"health_path": "/attest",` + "\n" + ` "routes"`},
		"route is /attest":     {`{"path": "/v1/compress", "stream"`, `{"path": "/attest", "stream"`},
		"route is health":      {`{"path": "/v1/compress", "stream"`, `{"path": "/health", "stream"`},
		"route is /lease":      {`{"path": "/v1/compress", "stream"`, `{"path": "/lease", "stream"`},
		"health is /lease":     {`"health_path": "/health",` + "\n" + ` "routes"`, `"health_path": "/lease",` + "\n" + ` "routes"`},
		"route grammar":        {`{"path": "/v1/compress", "stream"`, `{"path": "/V1/compress", "stream"`},
		"stream not boolean":   {`"stream": false`, `"stream": 0`},
		"unknown key":          {`"tsm_report_dir"`, `"extra": 1, "tsm_report_dir"`},
		"duplicate key":        {`"listen": "0.0.0.0:8080",`, `"listen": "0.0.0.0:8080", "listen": "0.0.0.0:8080",`},
		"static without ids":   {`{"source": "gce-metadata"}`, `{"source": "static"}`},
		"another identity":     {`{"source": "gce-metadata"}`, `{"source": "header"}`},
		"schema":               {`chutes.tdx-gate-config.v1`, `chutes.tdx-gate-config.v2`},
		"relative tsm dir":     {`"/sys/kernel/config/tsm/report"`, `"sys/kernel/config/tsm/report"`},
		"replay cache 0":       {`"replay_cache_entries": 65536`, `"replay_cache_entries": 0`},
		"timeout as a float":   {`"timeout_s": 600`, `"timeout_s": 600.0`},
		"extra app key":        {`"timeout_s": 600}`, `"timeout_s": 600, "headers": {}}`},
		"extra route key":      {`"app_path": "/v1/compress"}`, `"app_path": "/v1/compress", "x": 1}`},
		"metadata with ids":    {`{"source": "gce-metadata"}`, `{"source": "gce-metadata", "endpoint_id": "x"}`},
		"plaintext over 64MiB": {`"max_plaintext_bytes": 67108864`, `"max_plaintext_bytes": 67108865`},
	} {
		doc := strings.Replace(example, edit[0], edit[1], 1)
		if doc == example {
			t.Fatalf("%s: the edit did not apply", name)
		}
		if _, err := ParseConfig([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestStaticIdentityConfig(t *testing.T) {
	doc := strings.Replace(example, `{"source": "gce-metadata"}`,
		`{"source": "static", "endpoint_id": "6b1c0e7e-4d0b-4f2a-9a57-1f3d2c8b9e40", "instance_id": "5813945712345678901"}`, 1)
	c, err := ParseConfig([]byte(doc))
	if err != nil || c.IdentitySource != "static" {
		t.Fatal(err)
	}
	g := New(c, nil, nil)
	if id := g.Identity(); !id.Known || id.InstanceID != "5813945712345678901" {
		t.Fatal("the static identity was not set")
	}
}

// The optional lease key: {"app_path": <route path>}, a closed object; /lease is reserved with or
// without it (spec section 4.5).
func TestLeaseConfig(t *testing.T) {
	c, err := ParseConfig([]byte(example))
	if err != nil || c.LeaseAppPath != "" {
		t.Fatalf("no lease key: %q %v", c.LeaseAppPath, err)
	}
	withLease := func(lease string) string {
		return strings.Replace(example, `"tsm_report_dir"`, `"lease": `+lease+`, "tsm_report_dir"`, 1)
	}
	for _, p := range []string{"/v1/lease", "/lease", "/health"} {
		c, err := ParseConfig([]byte(withLease(`{"app_path": "` + p + `"}`)))
		if err != nil || c.LeaseAppPath != p {
			t.Fatalf("app_path %s: %q %v", p, c.LeaseAppPath, err)
		}
	}
	for name, doc := range map[string]string{
		"lease null":             withLease(`null`),
		"lease a string":         withLease(`"/v1/lease"`),
		"lease empty":            withLease(`{}`),
		"lease with another key": withLease(`{"app_path": "/v1/lease", "timeout_s": 10}`),
		"app_path null":          withLease(`{"app_path": null}`),
		"app_path grammar":       withLease(`{"app_path": "/V1/lease"}`),
		"app_path a URL":         withLease(`{"app_path": "http://127.0.0.1:9000/v1/lease"}`),
		"app_path /":             withLease(`{"app_path": "/"}`),
		"lease twice":            withLease(`{"app_path": "/a"}, "lease": {"app_path": "/a"}`),
		"route /lease with the lease key": strings.Replace(withLease(`{"app_path": "/v1/lease"}`),
			`{"path": "/v1/compress", "stream"`, `{"path": "/lease", "stream"`, 1),
		"health /lease with the lease key": strings.Replace(withLease(`{"app_path": "/v1/lease"}`),
			`"health_path": "/health",`+"\n", `"health_path": "/lease",`+"\n", 1),
	} {
		if doc == example || !strings.Contains(doc, `"lease"`) {
			t.Fatalf("%s: the edit did not apply", name)
		}
		if _, err := ParseConfig([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
