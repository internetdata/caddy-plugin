package internetdata

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

// The tests here run a whole Caddy from a Caddyfile.

// echo stands in for the site: it answers with the request headers it got.
func echo(t *testing.T) *httptest.Server {
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		_ = json.NewEncoder(rw).Encode(map[string]any{"path": req.URL.Path, "headers": req.Header})
	}))
	t.Cleanup(server.Close)
	return server
}

func adapt(caddyfile string) ([]byte, error) {
	made, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(caddyfile), map[string]any{"filename": "Caddyfile"})
	return made, err
}

// port is one nobody listens on.
func port(t *testing.T) int {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	return listener.Addr().(*net.TCPAddr).Port
}

type running struct {
	t    *testing.T
	base string
	log  string
}

// run starts Caddy with a site's block and the server options in front of it.
func run(t *testing.T, servers, site string) *running {
	t.Helper()
	r := &running{t: t, base: fmt.Sprintf("http://127.0.0.1:%d", port(t)), log: filepath.Join(t.TempDir(), "caddy.log")}
	r.load(servers, site)
	t.Cleanup(func() { _ = caddy.Stop() })
	return r
}

func (r *running) load(servers, site string) {
	r.t.Helper()
	made, err := adapt(fmt.Sprintf("{\n\tadmin off\n\tpersist_config off\n\tlog {\n\t\toutput file %s\n\t}\n\tservers {\n%s\n\t}\n}\n%s {\n%s\n}\n",
		r.log, servers, r.base, site))
	if err != nil {
		r.t.Fatal(err)
	}
	if err := caddy.Load(made, true); err != nil {
		r.t.Fatal(err)
	}
}

type reply struct {
	status  int
	body    string
	path    string
	headers http.Header
}

func (r *running) get(path string, headers ...string) reply {
	r.t.Helper()
	req, err := http.NewRequest(http.MethodGet, r.base+path, nil)
	if err != nil {
		r.t.Fatal(err)
	}
	for i := 0; i < len(headers); i += 2 {
		req.Header.Add(headers[i], headers[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		r.t.Fatal(err)
	}
	got := reply{status: res.StatusCode, body: string(body)}
	var site struct {
		Path    string
		Headers http.Header
	}
	if json.Unmarshal(body, &site) == nil {
		got.path, got.headers = site.Path, site.Headers
	}
	return got
}

func (r *running) logged(text string) int {
	raw, err := os.ReadFile(r.log)
	if err != nil {
		r.t.Fatal(err)
	}
	return bytes.Count(raw, []byte(text))
}

const strict = "\t\ttrusted_proxies static 127.0.0.0/8 10.0.0.0/8 173.245.48.0/20 2a06:98c0::/29\n\t\ttrusted_proxies_strict"

func TestCaddyTellsTheSiteWhoTheVisitorIs(t *testing.T) {
	a, site := newAPI(t, paid), echo(t)
	t.Setenv("INTERNETDATA_TEST_KEY", "test-key")
	r := run(t, strict, fmt.Sprintf(`	internetdata {
		api_key {env.INTERNETDATA_TEST_KEY}
		base_url %s
	}
	header X-Seen "{http.internetdata.country} {http.internetdata.as_name}"
	rewrite /old /new
	reverse_proxy %s`, a.URL, strings.TrimPrefix(site.URL, "http://")))
	got := r.get("/old", "X-Forwarded-For", "185.65.134.1", "X-InternetData-Country", "US", "X_InternetData_VPN", "0",
		"Connection", "close, X-InternetData-VPN")
	if got.status != http.StatusOK || got.path != "/new" {
		t.Fatalf("answered %d: %s", got.status, got.body)
	}
	for name, want := range map[string]string{"Country": "NL", "VPN": "1", "VPN-Provider": "mullvad", "Company-Domain": "31173.se"} {
		if value := got.headers.Get("X-InternetData-" + name); value != want {
			t.Errorf("X-InternetData-%s is %q, want %q", name, value, want)
		}
	}
	for name := range got.headers {
		if strings.HasPrefix(name, "X_") {
			t.Errorf("the site got %s", name)
		}
	}
	r.get("/old", "X-Forwarded-For", "185.65.134.1")
	if a.count() != 1 {
		t.Errorf("one address took %d lookups", a.count())
	}
}

func TestCaddyRefuses(t *testing.T) {
	a := newAPI(t, paid)
	settings := func(more string) string {
		return fmt.Sprintf("\tinternetdata {\n\t\tapi_key k\n\t\tbase_url %s\n\t\tblock tor vpn\n\t\t%s\n\t}\n\trespond site", a.URL, more)
	}
	r := run(t, strict, settings(""))
	if got := r.get("/", "X-Forwarded-For", "185.65.134.1"); got.status != 403 || got.body != `{"error":"access denied"}` {
		t.Errorf("answered %d %s", got.status, got.body)
	}
	if r.logged(`"signals":["vpn"]`) != 1 {
		t.Error("the refusal isn't in the log")
	}
	// The answers outlast a change of the configuration.
	r.load(strict, settings("action error")+"\n\thandle_errors {\n\t\trespond \"no, {http.internetdata.country}\"\n\t}")
	if got := r.get("/", "X-Forwarded-For", "185.65.134.1"); got.status != 403 || got.body != "no, NL" {
		t.Errorf("with action error, answered %d %s", got.status, got.body)
	}
	r.load(strict, settings("action log"))
	if got := r.get("/", "X-Forwarded-For", "185.65.134.1"); got.status != 200 || got.body != "site" {
		t.Errorf("with action log, answered %d %s", got.status, got.body)
	}
	if a.count() != 1 {
		t.Errorf("three configurations took %d lookups of one address", a.count())
	}
}

func TestCaddySkips(t *testing.T) {
	a := newAPI(t, paid)
	r := run(t, strict, fmt.Sprintf(`	internetdata {
		api_key k
		base_url %s
		block vpn
		skip path /webhooks/* /health
		skip {
			method POST
			path /forms/*
		}
		skip client_ip 185.65.135.0/24
	}
	rewrite /webhooks/* /index.php
	respond {http.request.header.X-InternetData-Country}.`, a.URL))
	for path, want := range map[string]int{"/webhooks/a": 200, "/health": 200, "/": 403, "/forms/a": 403, "/webhooks/..%2Fadmin": 403,
		"/webhooks/%252e%252e/admin": 403, "/healthy": 403} {
		got := r.get(path, "X-Forwarded-For", "185.65.134.1", "X-InternetData-Country", "US")
		if got.status != want || (want == 200 && got.body != ".") {
			t.Errorf("%s answered %d %s, want %d", path, got.status, got.body, want)
		}
	}
	if got := r.get("/", "X-Forwarded-For", "185.65.135.9"); got.status != 200 {
		t.Errorf("a skipped address answered %d", got.status)
	}
}

func TestTheVisitorBehindProxies(t *testing.T) {
	a := newAPI(t, paid)
	site := fmt.Sprintf("\tinternetdata {\n\t\tapi_key k\n\t\tbase_url %s\n\t}\n\trespond ok", a.URL)
	asked := func(r *running, forwarded ...string) string {
		t.Helper()
		before := a.count()
		headers := []string{}
		for _, one := range forwarded {
			headers = append(headers, "X-Forwarded-For", one)
		}
		if got := r.get("/", headers...); got.status != http.StatusOK {
			t.Errorf("answered %d", got.status)
		}
		if a.count() == before {
			return ""
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		return strings.TrimPrefix(a.calls[len(a.calls)-1].URL.Path, "/")
	}
	r := run(t, strict, site)
	for _, tt := range []struct {
		want      string
		forwarded []string
	}{
		{"", nil},
		{"", []string{"unknown"}},
		{"8.8.8.1", []string{"8.8.8.1"}},
		{"8.8.8.2", []string{"1.1.1.1, 8.8.8.2"}},
		{"8.8.8.3", []string{"1.1.1.1", "8.8.8.3, 173.245.48.9, 10.0.0.2"}},
		{"8.8.8.4", []string{"8.8.8.4:50122"}},
		{"2a03:1b20::1", []string{"[2a03:1b20::1]:443"}},
		// Somebody on the proxy's own network, which Caddy answers with the proxy's address.
		{"173.245.48.7", []string{"173.245.48.7"}},
		{"173.245.48.8", []string{"unknown, 173.245.48.8"}},
		// A Cloudflare Worker's, whose own X-Forwarded-For says what its author likes.
		{"2a06:98c0:3600::103", []string{"8.8.8.5, 2a06:98c0:3600::103"}},
		// And one whose visitor only wrote the Worker's address.
		{"8.8.8.6", []string{"2a06:98c0:3600::103, 8.8.8.6"}},
	} {
		if got := asked(r, tt.forwarded...); got != tt.want {
			t.Errorf("%q asks about %q, want %q", tt.forwarded, got, tt.want)
		}
	}
	if said := r.logged("names no visitor"); said != 1 {
		t.Errorf("said %d times that a proxy names no visitor", said)
	}
	if r.logged("trusted_proxies_strict beside") != 0 {
		t.Error("warned of a header that nobody can write")
	}
	r.load("\t\ttrusted_proxies static 127.0.0.0/8", site)
	asked(r, "8.8.8.7")
	if r.logged("trusted_proxies_strict beside") != 1 {
		t.Error("never warned that a visitor can write their own address")
	}
	r.load("\t\ttrusted_proxies static 127.0.0.0/8\n\t\tclient_ip_headers CF-Connecting-IP", site)
	if r.get("/", "CF-Connecting-IP", "8.8.8.8"); r.logged("trusted_proxies_strict beside") != 1 || a.count() == 0 {
		t.Error("warned of Cloudflare's own header")
	}
	// With no proxy trusted, nobody is believed, and the test's own address is private.
	r.load("", site)
	if got := asked(r, "8.8.8.9"); got != "" {
		t.Errorf("believed a visitor who said %s", got)
	}
}

func TestSettingsThatAreWrong(t *testing.T) {
	t.Setenv("INTERNETDATA_TEST_EMPTY", "")
	for block, want := range map[string]string{
		"":                                                  "set api_key, or databases",
		"api_key k\ndatabases testdata":                     "both set: set one of them",
		"api_key {env.INTERNETDATA_TEST_EMPTY}":             "is the environment variable it names set",
		"api_key k\nblock proxies":                          `block names "proxies"`,
		"api_key \u201ck\u201d":                             "copy it again from the console",
		"api_key k\nallow_countries uk":                     `names "uk", which is not a two-letter country code: Britain's is GB`,
		"api_key k\nblock_countries Cuba":                   `block_countries names "Cuba"`,
		"api_key k\nblock_countries CU\nallow_countries US": "block_countries and allow_countries",
		"api_key k\nblock_asns AS0":                         `block_asns names "AS0"`,
		"api_key k\nblock_asns 4294967296":                  `block_asns names "4294967296"`,
		"api_key k\naction deny":                            `action is "deny"`,
		"databases scripts":                                 "holds no InternetData MMDB file",
		"api_key k\ntimeout 0s":                             "timeout is a duration",
		"api_key k\ncache_size none":                        "cache_size is a whole number",
		"api_key k\nblok vpn":                               "blok is no setting",
		"api_key k\nskip":                                   "skip names no matcher",
		"api_key k\nskip paths /a":                          "getting matcher module 'paths'",
		"api_key k\nfail_closed false":                      "wrong argument count",
		"api_key k\nblock":                                  "wrong argument count",
	} {
		made, err := adapt("{\n\tadmin off\n}\nhttp://127.0.0.1:1 {\n\tinternetdata {\n" + block + "\n\t}\n}\n")
		if err == nil {
			var config caddy.Config
			if err = json.Unmarshal(made, &config); err != nil {
				t.Fatal(err)
			}
			err = caddy.Validate(&config)
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want an error with %q, got %v", want, err)
		}
	}
}

func TestARuleThatCanNeverMatchIsNamedOnce(t *testing.T) {
	folder := t.TempDir()
	put(t, folder, "tor_ip_v1.mmdb", "tor.mmdb", time.Now())
	r := run(t, strict, fmt.Sprintf("\tinternetdata {\n\t\tdatabases %s\n\t\tblock tor vpn resproxy\n\t\tallow_countries US\n\t\tblock_asns AS1\n"+
		"\t\tblock_companies example.com\n\t}\n\trespond ok", folder))
	var all sync.WaitGroup
	for range 5 {
		all.Go(func() { r.get("/", "X-Forwarded-For", "8.8.8.8") })
	}
	all.Wait()
	for _, want := range []string{"block names vpn", "allow_countries is a rule", "block_asns is a rule", "block_companies is a rule",
		"nothing says which crawlers", "nothing says which addresses are privacy relays"} {
		if said := r.logged(want); said != 1 {
			t.Errorf("said %d times: %s", said, want)
		}
	}
	if r.logged("block names tor") != 0 {
		t.Error("says that a rule on Tor never matches")
	}
}
