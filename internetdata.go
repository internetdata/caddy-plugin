// Package internetdata is a Caddy module that looks up every visitor's IP address with InternetData, tells the site behind
// Caddy who they are, and can refuse them by country, network, company and privacy signals.
package internetdata

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

const userAgent = "internetdata-caddy/1.0.4"

func init() {
	caddy.RegisterModule(Handler{})
	httpcaddyfile.RegisterHandlerDirective("internetdata", parseCaddyfile)
	// Ahead of whatever changes the path, so that skip reads it as the visitor sent it, and of header, which can then use the
	// placeholders.
	httpcaddyfile.RegisterDirectiveOrder("internetdata", httpcaddyfile.Before, "header")
}

// Handler looks up each visitor's IP address with InternetData, by its API or in its MMDB databases on this server. It sets
// a request header and a placeholder for each thing it finds, and can refuse visitors by them.
type Handler struct {
	// Your API key. Set this or databases.
	APIKey string `json:"api_key,omitempty"`
	// The API's address, for tests.
	BaseURL string `json:"base_url,omitempty"`
	// A folder of InternetData's MMDB files, read in place of the API.
	Databases string `json:"databases,omitempty"`
	// Signals to act on: vpn, tor, pubproxy, resproxy, mobproxy, dcproxy, ispproxy, hosting, relay and smtp.
	Block []string `json:"block,omitempty"`
	// Countries to act on, as two-letter codes.
	BlockCountries []string `json:"block_countries,omitempty"`
	// The only countries to let through. Set this or block_countries.
	AllowCountries []string `json:"allow_countries,omitempty"`
	// Networks to act on by AS number, such as AS9009.
	BlockASNs []string `json:"block_asns,omitempty"`
	// Companies to act on by domain or full name.
	BlockCompanies []string `json:"block_companies,omitempty"`
	// What happens to a visitor who matches: block answers with a 403, error hands a 403 to your handle_errors, and log lets
	// them through marked.
	Action string `json:"action,omitempty"`
	// Requests that are never looked up: those that match any one of these sets.
	SkipRaw caddyhttp.RawMatcherSets `json:"skip,omitempty" caddy:"namespace=http.matchers"`
	// The sentence a refused visitor reads, in place of one naming what was found.
	BlockMessage string `json:"block_message,omitempty"`
	// Refuse visitors while a lookup can't be made, unless action is log.
	FailClosed bool `json:"fail_closed,omitempty"`
	// Set no request headers. The placeholders are set all the same.
	NoHeaders bool `json:"no_headers,omitempty"`
	// How long an API lookup may hold a request before the visitor is let through. Default: 2.5s.
	Timeout caddy.Duration `json:"timeout,omitempty"`
	// How long an API answer is kept. Default: 1h.
	CacheTTL caddy.Duration `json:"cache_ttl,omitempty"`
	// How many addresses' answers are kept. Default: 10000.
	CacheSize int `json:"cache_size,omitempty"`

	source    source
	sourceKey string
	rules     *rules
	skip      []skipSet
	logger    *logger
}

// source answers what is known of an address. An error beside a record is a part of it that couldn't be read.
type source interface {
	caddy.Destructor
	lookup(ip string) (*record, error)
}

// sources is what handlers of the same settings share, their answers above all. Caddy makes every handler again when its
// configuration changes, the new ones before the old ones go, so the answers outlast that.
var sources = caddy.NewUsagePool()

// skipSet is one skip line, and how it reads the path.
type skipSet struct {
	match caddyhttp.MatcherSet
	path  int
}

const (
	noPath = iota
	// under is by where the path begins, such as /webhooks/*, or by the whole of it.
	under
	// within is by anything else in it, such as *.css.
	within
)

// pathless are Caddy's matchers that never read the path. Any other, such as not or expression, may.
var pathless = []string{"client_ip", "remote_ip", "host", "method", "header", "header_regexp", "query", "protocol"}

// CaddyModule returns the Caddy module information.
func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.internetdata", New: func() caddy.Module { return new(Handler) }}
}

// Provision reads the settings. One that is wrong stops Caddy from taking the configuration, with the setting's name in the
// error.
func (h *Handler) Provision(ctx caddy.Context) error {
	h.logger = newLogger(ctx.Logger())
	if h.Timeout < 0 || h.CacheTTL < 0 || h.CacheSize < 0 {
		return errors.New("timeout, cache_ttl and cache_size can't be below 0")
	}
	if h.Timeout == 0 {
		h.Timeout = caddy.Duration(2500 * time.Millisecond)
	}
	if h.CacheTTL == 0 {
		h.CacheTTL = caddy.Duration(time.Hour)
	}
	if h.CacheSize == 0 {
		h.CacheSize = 10000
	}
	if h.BaseURL == "" {
		h.BaseURL = "https://api.internetdata.io"
	}
	h.Action = strings.ToLower(h.Action)
	switch h.Action {
	case "":
		h.Action = "block"
	case "block", "error", "log":
	default:
		return errors.New(`action is "` + h.Action + `", not block, error or log`)
	}
	var err error
	if h.rules, err = newRules(h); err != nil {
		return err
	}
	if err := h.provisionSkip(ctx); err != nil {
		return err
	}
	return h.provisionSource()
}

func (h *Handler) provisionSkip(ctx caddy.Context) error {
	// Read before they are loaded, which empties them.
	paths := make([]int, len(h.SkipRaw))
	for i, set := range h.SkipRaw {
		for name, settings := range set {
			paths[i] = max(paths[i], readsPath(name, settings))
		}
	}
	loaded, err := ctx.LoadModule(h, "SkipRaw")
	if err != nil {
		return fmt.Errorf("skip: %w", err)
	}
	var sets caddyhttp.MatcherSets
	if err := sets.FromInterface(loaded); err != nil {
		return fmt.Errorf("skip: %w", err)
	}
	for i, set := range sets {
		h.skip = append(h.skip, skipSet{match: set, path: paths[i]})
	}
	return nil
}

func readsPath(matcher string, settings json.RawMessage) int {
	if slices.Contains(pathless, matcher) {
		return noPath
	}
	var patterns []string
	if matcher != "path" || json.Unmarshal(settings, &patterns) != nil {
		return within
	}
	for _, pattern := range patterns {
		prefix := strings.TrimSuffix(pattern, "*")
		if !strings.HasPrefix(prefix, "/") || strings.HasSuffix(prefix, ".") || strings.ContainsAny(prefix, "*?[{%") {
			return within
		}
	}
	return under
}

func (h *Handler) provisionSource() error {
	replacer := caddy.NewReplacer()
	key := strings.TrimSpace(replacer.ReplaceAll(h.APIKey, ""))
	folder := replacer.ReplaceAll(h.Databases, "")
	// Its log outlives this handler, as what it logs of does.
	shared := newLogger(caddy.Log().Named("http.handlers.internetdata"))
	var settings string
	var build func() (caddy.Destructor, error)
	switch {
	case folder != "" && h.APIKey != "":
		return errors.New("api_key and databases are both set: set one of them")
	case folder != "":
		settings = fmt.Sprintf("%q %d", folder, h.CacheSize)
		build = func() (caddy.Destructor, error) { return openDatabases(folder, h.CacheSize, shared) }
	case key == "" && h.APIKey != "":
		return errors.New("api_key is empty: is the environment variable it names set where Caddy runs?")
	case key == "":
		return errors.New("set api_key, or databases to a folder of InternetData's MMDB files")
	default:
		for _, letter := range key {
			// A key copied out of a document can bring a curly quote or an invisible space along.
			if letter <= ' ' || letter > '~' {
				return errors.New("api_key holds a character no key has: copy it again from the console")
			}
		}
		settings = fmt.Sprintf("%q %q %d %d %d", key, h.BaseURL, h.Timeout, h.CacheTTL, h.CacheSize)
		build = func() (caddy.Destructor, error) {
			return newClient(key, h.BaseURL, time.Duration(h.Timeout), time.Duration(h.CacheTTL), h.CacheSize), nil
		}
	}
	made, _, err := sources.LoadOrNew(settings, build)
	if err != nil {
		return err
	}
	h.source, h.sourceKey = made.(source), settings
	return nil
}

// Cleanup gives the shared answers up, which go with the last handler that uses them.
func (h *Handler) Cleanup() error {
	if h.sourceKey == "" {
		return nil
	}
	_, err := sources.Delete(h.sourceKey)
	return err
}

func (h *Handler) ServeHTTP(rw http.ResponseWriter, req *http.Request, next caddyhttp.Handler) error {
	dropRecord(req.Header)
	dropTrailers(req)
	h.tellNothing(req)
	from := visitor(req)
	if from.writable {
		h.logger.warnOnce("writable", "Caddy takes the first address in X-Forwarded-For, which a visitor can write: add "+
			"trusted_proxies_strict beside trusted_proxies")
	}
	// A trusted proxy's own address is no visitor's: its health checks come from it. Nor is a private one, a health check's
	// or that of a proxy trusted_proxies doesn't name.
	if from.ip == nil || from.own || !isPublic(from.ip) {
		if from.own {
			h.logger.warnOnce("own", "a request from "+from.ip.String()+", one of trusted_proxies, names no visitor, so it isn't "+
				"checked")
		} else if from.ip == nil {
			h.logger.warnOnce("nobody", "a request came with no address to look up, as over a Unix socket that "+
				"trusted_proxies_unix isn't set for")
		}
		return next.ServeHTTP(rw, req)
	}
	skipped, err := h.skipped(req)
	if err != nil {
		return err
	}
	if skipped {
		return next.ServeHTTP(rw, req)
	}
	ip := from.ip.String()
	found, err := h.source.lookup(ip)
	if err != nil {
		h.logger.failure(err)
		h.tell(req, map[string]string{"X-InternetData-Error": errorKind(err)})
		if h.FailClosed && h.Action != "log" {
			return h.refuse(rw, req, ip, []string{"unavailable"})
		}
	} else {
		h.rules.warn(found, h.logger)
	}
	if found == nil {
		return next.ServeHTTP(rw, req)
	}
	matched := h.rules.judge(found)
	h.tell(req, found.values(matched))
	if len(matched) > 0 {
		h.logger.zap.Info("visitor matched", zap.String("action", h.Action), zap.String("ip", ip),
			zap.Strings("signals", matched), zap.String("path", req.URL.Path))
		if h.Action != "log" {
			return h.refuse(rw, req, ip, matched)
		}
	}
	return next.ServeHTTP(rw, req)
}

// tellNothing makes each placeholder empty, since Caddy writes one it doesn't know out as it stands.
func (h *Handler) tellNothing(req *http.Request) {
	if replacer, _ := req.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer); replacer != nil {
		for _, name := range names {
			replacer.Set(placeholder(name), "")
		}
	}
}

// tell sets a header for the site, and a placeholder for the rest of the Caddyfile, for each thing that is known.
func (h *Handler) tell(req *http.Request, known map[string]string) {
	replacer, _ := req.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
	for name, value := range known {
		if !h.NoHeaders {
			req.Header.Set(name, value)
		}
		if replacer != nil {
			replacer.Set(placeholder(name), value)
		}
	}
}

func (h *Handler) skipped(req *http.Request) (bool, error) {
	for _, set := range h.skip {
		matches, err := set.match.MatchWithError(req)
		if err != nil {
			return false, err
		}
		// A path the server behind can read as another isn't the one the matcher read.
		if !matches {
			continue
		}
		if set.path == noPath {
			return true, nil
		}
		if !routesByHeader(req.Header) && !evasive(req.URL) && (set.path != within || written(req.URL.Path)) {
			return true, nil
		}
	}
	return false, nil
}

// A server behind Caddy can use one of these headers to select a different page.
func routesByHeader(headers http.Header) bool {
	for name := range headers {
		switch strings.Map(dashed, strings.ToLower(name)) {
		case "x-original-url", "x-rewrite-url", "script-name", "path-info", "x-script-name":
			return true
		}
	}
	return false
}

func (h *Handler) refuse(rw http.ResponseWriter, req *http.Request, ip string, signals []string) error {
	if h.Action == "error" {
		return caddyhttp.Error(http.StatusForbidden, errors.New("refused: "+strings.Join(signals, ", ")))
	}
	rw.Header().Set("Cache-Control", "no-store")
	if !strings.Contains(req.Header.Get("Accept"), "text/html") {
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(http.StatusForbidden)
		_, _ = rw.Write([]byte(`{"error":"access denied"}`))
		return nil
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.WriteHeader(http.StatusForbidden)
	message := h.BlockMessage
	// Your sentence is for people your rules refuse. One nobody could look up may be on no VPN at all.
	if message == "" || contains(signals, "unavailable") {
		message = reason(signals)
	}
	_, _ = rw.Write([]byte(refusalPage(message, ip)))
	return nil
}

func parseCaddyfile(helper httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	h := new(Handler)
	return h, h.UnmarshalCaddyfile(helper.Dispenser)
}

// UnmarshalCaddyfile reads the directive, whose block holds the settings by their JSON names. A list takes its entries on one
// line or on several, and each skip line is a request matcher.
func (h *Handler) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	if d.NextArg() {
		return d.ArgErr()
	}
	texts := map[string]*string{
		"api_key": &h.APIKey, "base_url": &h.BaseURL, "databases": &h.Databases, "action": &h.Action,
		"block_message": &h.BlockMessage,
	}
	lists := map[string]*[]string{
		"block": &h.Block, "block_countries": &h.BlockCountries, "allow_countries": &h.AllowCountries,
		"block_asns": &h.BlockASNs, "block_companies": &h.BlockCompanies,
	}
	durations := map[string]*caddy.Duration{"timeout": &h.Timeout, "cache_ttl": &h.CacheTTL}
	switches := map[string]*bool{"fail_closed": &h.FailClosed, "no_headers": &h.NoHeaders}
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		name := d.Val()
		if name == "skip" {
			set, err := caddyhttp.ParseCaddyfileNestedMatcherSet(d)
			if err != nil {
				return err
			}
			if len(set) == 0 {
				return d.Err("skip names no matcher, such as: skip path /webhooks/*")
			}
			h.SkipRaw = append(h.SkipRaw, set)
			continue
		}
		args := d.RemainingArgs()
		if list := lists[name]; list != nil {
			if len(args) == 0 {
				return d.ArgErr()
			}
			*list = append(*list, args...)
			continue
		}
		if on := switches[name]; on != nil {
			if len(args) > 0 {
				return d.ArgErr()
			}
			*on = true
			continue
		}
		text, duration := texts[name], durations[name]
		if text == nil && duration == nil && name != "cache_size" {
			return d.Errf("%s is no setting of internetdata", name)
		}
		if len(args) != 1 {
			return d.ArgErr()
		}
		switch {
		case text != nil:
			*text = args[0]
		case duration != nil:
			value, err := caddy.ParseDuration(args[0])
			if err != nil || value <= 0 {
				return d.Errf("%s is a duration, such as 5s, not %s", name, args[0])
			}
			*duration = caddy.Duration(value)
		default:
			size, err := strconv.Atoi(args[0])
			if err != nil || size < 1 {
				return d.Errf("cache_size is a whole number from 1, not %s", args[0])
			}
			h.CacheSize = size
		}
	}
	return nil
}

// logger holds a line back that is the same on every request.
type logger struct {
	zap    *zap.Logger
	warned *onceEach
	failed *onceEach
}

func newLogger(to *zap.Logger) *logger {
	return &logger{zap: to, warned: newOnceEach(time.Hour), failed: newOnceEach(time.Minute)}
}

// warn says each message once an hour.
func (l *logger) warn(message string) {
	l.warnOnce(message, message)
}

// warnOnce says one of the messages about the same thing an hour, where each names something else.
func (l *logger) warnOnce(about, message string) {
	if l.warned.first(about) {
		l.zap.Warn(message)
	}
}

// failure says why lookups fail, at most once a minute for each reason.
func (l *logger) failure(err error) {
	if l.failed.first(errorKind(err)) {
		l.zap.Error("a lookup failed", zap.String("reason", errorKind(err)), zap.Error(err))
	}
}

var (
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddy.CleanerUpper          = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
	_ caddyfile.Unmarshaler       = (*Handler)(nil)
)
