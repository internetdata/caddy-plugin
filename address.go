package internetdata

import (
	"net"
	"net/http"
	"slices"
	"strings"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// who is the visitor a request comes from.
type who struct {
	ip net.IP
	// own is whether the request is a trusted proxy's own, such as a CDN's health check: it names no visitor.
	own bool
	// writable is whether the visitor could have written the address themselves.
	writable bool
}

// visitor is the address Caddy itself takes the request to come from: the connection's own, or what a proxy in
// trusted_proxies says. Where Caddy finds none of a visitor's behind such a proxy it answers the proxy's own, which is told
// apart here from a visitor on the proxy's network.
func visitor(req *http.Request) who {
	client, _ := caddyhttp.GetVar(req.Context(), caddyhttp.ClientIPVarKey).(string)
	found := who{ip: parseIP(client)}
	if trusted, _ := caddyhttp.GetVar(req.Context(), caddyhttp.TrustedProxyVarKey).(bool); !trusted {
		return found
	}
	remote := parseHop(req.RemoteAddr)
	if remote != nil && remote.Equal(worker) {
		return who{ip: remote}
	}
	server, _ := req.Context().Value(caddyhttp.ServerCtxKey).(*caddyhttp.Server)
	if server == nil {
		return found
	}
	var hops []string
	for _, name := range server.ClientIPHeaders {
		if values := req.Header.Values(name); len(values) > 0 {
			hops = strings.Split(strings.Join(values, ","), ",")
			found.writable = server.TrustedProxiesStrict == 0 && http.CanonicalHeaderKey(name) == "X-Forwarded-For"
			break
		}
	}
	if found.ip == nil || found.ip.Equal(remote) {
		// Either nobody is named, or everybody named is on the proxy's own network.
		found.own = true
		for _, hop := range slices.Backward(hops) {
			ip := parseHop(strings.TrimSpace(hop))
			if ip == nil {
				break
			}
			found.ip, found.own = ip, false
		}
		return found
	}
	for _, hop := range slices.Backward(hops) {
		ip := parseHop(strings.TrimSpace(hop))
		if ip == nil || ip.Equal(found.ip) {
			break
		}
		if ip.Equal(worker) {
			return who{ip: worker}
		}
	}
	return found
}

// worker is the one address every Cloudflare Worker calls from. It's in the ranges Cloudflare publishes for its proxies, and
// whoever runs a Worker writes its X-Forwarded-For.
// https://developers.cloudflare.com/fundamentals/reference/http-headers/#cf-connecting-ip
var worker = net.ParseIP("2a06:98c0:3600::103")

// parseIP reads an address without its zone, an IPv4-mapped one as the IPv4 address it carries.
func parseIP(text string) net.IP {
	if i := strings.IndexByte(text, '%'); i >= 0 {
		text = text[:i]
	}
	ip := net.ParseIP(text)
	if four := ip.To4(); four != nil {
		return four
	}
	return ip
}

// parseHop reads an address of X-Forwarded-For, which some proxies write with its port: Azure's Application Gateway
// does.
func parseHop(text string) net.IP {
	if ip := parseIP(strings.Trim(text, "[]")); ip != nil {
		return ip
	}
	host, _, err := net.SplitHostPort(text)
	if err != nil {
		return nil
	}
	return parseIP(host)
}

// sharedAddresses is a carrier's own side of its NAT, 100.64.0.0/10 (RFC 6598), which net.IP.IsPrivate leaves out.
var sharedAddresses = &net.IPNet{IP: net.IPv4(100, 64, 0, 0).To4(), Mask: net.CIDRMask(10, 32)}

func isPublic(ip net.IP) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !sharedAddresses.Contains(ip)
}

// trimmed drops the empty entries of a list.
func trimmed(entries []string) []string {
	kept := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry = strings.TrimSpace(entry); entry != "" {
			kept = append(kept, entry)
		}
	}
	return kept
}
