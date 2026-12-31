# [<img src="https://s3.internetdata.io/internetdata-public/brand/mark.svg" alt="InternetData" height="28"/>](https://internetdata.io/?utm_source=readme&utm_medium=referral&utm_campaign=caddy-plugin) InternetData Caddy Module

[![release](https://img.shields.io/github/v/release/internetdata/caddy-plugin)](CHANGELOG.md)
[![license](https://img.shields.io/github/license/internetdata/caddy-plugin)](LICENSE)

The official [InternetData](https://internetdata.io/?utm_source=readme&utm_medium=referral&utm_campaign=caddy-plugin) module for [Caddy](https://caddyserver.com). It adds an `internetdata` directive that looks up every visitor's IP address before your site answers. Your app gets their country, network and company in request headers, and your Caddyfile gets the same as placeholders. It can also refuse visitors by any of those, or because they come through Tor, a VPN or a proxy.

Lookups go to the InternetData API. If you'd rather no visitor's address left the server, it can read our MMDB databases from disk instead.

## Getting Started

1. Create a free API key, with no card, in the [InternetData console](https://app.internetdata.io/?utm_source=readme&utm_medium=referral&utm_campaign=caddy-plugin).
2. Get a Caddy with the module in it. The quickest way is to pick it on [Caddy's download page](https://caddyserver.com/download?package=github.com%2Finternetdata%2Fcaddy-plugin). Set the module version to `v1.0.3` there. Leaving it at the default can give you an older build. On a server that already has Caddy, `caddy add-package github.com/internetdata/caddy-plugin` swaps your binary for the latest Caddy with this module and the ones you had, and then you restart it. To pin the versions, build it with [xcaddy](https://github.com/caddyserver/xcaddy):

```bash
xcaddy build --with github.com/internetdata/caddy-plugin@v1.0.3
```

3. Add the directive to a site:

```caddyfile
shop.example.com {
	internetdata {
		api_key {env.INTERNETDATA_API_KEY}
		block tor
		block_countries CU IR KP
	}
	reverse_proxy localhost:8080
}
```

4. Run it with `INTERNETDATA_API_KEY` set. A setting that's wrong stops Caddy from taking the configuration, and `caddy validate` names it.

With no rules, it refuses no one and only tells your app who each visitor is.

### Docker

```dockerfile
FROM caddy:2.11.9-builder AS builder
RUN xcaddy build v2.11.9 --with github.com/internetdata/caddy-plugin@v1.0.3

FROM caddy:2.11.9
COPY --from=builder /usr/bin/caddy /usr/bin/caddy
```

### Behind another proxy

The module looks up the address Caddy itself takes for the visitor's. If a load balancer or a CDN stands in front, tell Caddy with `trusted_proxies`, and set `trusted_proxies_strict` with it:

```caddyfile
{
	servers {
		trusted_proxies static 10.0.0.0/8
		trusted_proxies_strict
	}
}
```

Without the strict option, Caddy believes the first address in `X-Forwarded-For`, and a visitor can write that one. The log warns you when it's missing. If you don't set `trusted_proxies` at all, the module sees the proxy's address: a private one is never looked up, and a public one is looked up in place of your visitor's. A trusted proxy's own requests, such as a health check, aren't checked.

## Read the visitor

Your app gets a header for each thing that is known, and none for what isn't. The module removes every copy a visitor sends, so your app can trust them on every request that goes through the directive. If you put a matcher on the directive itself, the requests it leaves out keep whatever headers the visitor sent. Use `skip` instead.

| Header | Placeholder | Example | What it holds |
| --- | --- | --- | --- |
| `X-InternetData-Country` | `{http.internetdata.country}` | `NL` | Where the address is, as a two-letter code |
| `X-InternetData-City` | `{http.internetdata.city}` | `Amsterdam` | The city, in UTF-8 |
| `X-InternetData-ASN` | `{http.internetdata.asn}` | `39351` | The AS number of the network |
| `X-InternetData-AS-Name` | `{http.internetdata.as_name}` | `31173 Services AB` | Who runs that network |
| `X-InternetData-Network-Type` | `{http.internetdata.network_type}` | `hosting` | `isp`, `hosting`, `business`, `education` or `government` |
| `X-InternetData-Company` | `{http.internetdata.company}` | `31173 Services Netherlands` | The company behind the address |
| `X-InternetData-Company-Domain` | `{http.internetdata.company_domain}` | `31173.se` | Its domain |
| `X-InternetData-Company-Type` | `{http.internetdata.company_type}` | `business` | What kind of organization it is |
| `X-InternetData-VPN` | `{http.internetdata.vpn}` | `1` | `1` for a VPN server, else `0` |
| `X-InternetData-VPN-Provider` | `{http.internetdata.vpn_provider}` | `mullvad` | Whose VPN it is, where that's known |
| `X-InternetData-Proxy` | `{http.internetdata.proxy}` | `0` | `1` for a public, residential, mobile, datacenter or ISP proxy |
| `X-InternetData-Tor` | `{http.internetdata.tor}` | `0` | `1` for a Tor node |
| `X-InternetData-Relay` | `{http.internetdata.relay}` | `0` | `1` for a privacy relay, such as iCloud Private Relay |
| `X-InternetData-Hosting` | `{http.internetdata.hosting}` | `1` | `1` for a server at a hosting or cloud provider |
| `X-InternetData-Matched` | `{http.internetdata.matched}` | `vpn,country` | The rules this visitor matched, when `action` is `log` |
| `X-InternetData-Error` | `{http.internetdata.error}` | `quota_exceeded` | Why a lookup failed |

The placeholders work in the directives that run after this one, `header`, `redir`, `respond` and `reverse_proxy` among them, in their matchers, and in `log_append`:

```caddyfile
@dutch vars {http.internetdata.country} NL
redir @dutch https://nl.example.com{uri}
log_append country {http.internetdata.country}
```

One that isn't known is empty.

## Settings

| Setting | Default | What it does |
| --- | --- | --- |
| `api_key` | | Your API key; set this or `databases` |
| `databases` | | A folder of InternetData's MMDB files, read in place of the API |
| `block` | | Signals to act on, from the table below |
| `block_countries` | | Countries to act on, as two-letter codes |
| `allow_countries` | | The only countries to let through; set this or `block_countries` |
| `block_asns` | | Networks to act on by AS number, such as `AS9009` |
| `block_companies` | | Companies to act on by domain or full name, such as `example.com` |
| `action` | `block` | `block` answers a visitor who matches with a `403`; `error` hands the `403` to your `handle_errors`; `log` lets them through marked |
| `skip` | | Requests never looked up, as a [request matcher](https://caddyserver.com/docs/caddyfile/matchers) |
| `block_message` | | The sentence a refused visitor reads, in place of one naming what was found |
| `fail_closed` | off | Refuses visitors while a lookup can't be made, or a database it was reading is gone, unless `action` is `log` |
| `no_headers` | off | Sets no request headers; the placeholders are still there |
| `timeout` | `2.5s` | How long an API lookup may hold a request before the visitor is let through |
| `cache_ttl` | `1h` | How long an API answer is kept |
| `cache_size` | `10000` | How many addresses' answers are kept |

In Caddy's JSON the handler is `internetdata`, with the same names. There, `skip` is a list of matcher sets, `timeout` and `cache_ttl` are durations, and the two that are off take `true`.

The directive also runs before `header`, so a refusal goes out without the headers you set there. With `action error`, set them in `handle_errors`.

### Leave requests out

Each `skip` line takes matchers, and a request that fits any one line isn't looked up:

```caddyfile
internetdata {
	api_key {env.INTERNETDATA_API_KEY}
	block tor vpn
	skip path /webhooks/* /health
	skip client_ip 203.0.113.0/24
}
```

The directive runs before `redir`, `rewrite` and `try_files`, so a path here is the one the visitor asked for. A path that a server behind Caddy could read as another one, such as `/webhooks/..%252fadmin`, is looked up all the same. By an ending such as `*.css`, a `path_regexp`, a `not` or an `expression`, only a path written plainly is left out, so `/admin;x.css` and `/50%25.css` are looked up. Name paths from their start where you can: `*.css` also fits `/index.php/x.css`, which many servers answer as `/index.php`.

A request with `X-Original-URL`, `X-Rewrite-URL`, `X-Script-Name`, `SCRIPT_NAME` or `PATH_INFO` can reach a different page on your server. Caddy still checks the visitor when a `skip` rule uses the path. A separate `skip client_ip` rule still applies.

## Signals

| Signal | Matches | By the API | In the databases |
| --- | --- | --- | --- |
| `tor` | Any Tor node | a free key | Tor IP |
| `relay` | iCloud Private Relay and company web gateways, mostly ordinary people | a free key | Relay IP |
| `vpn` | Commercial and self-hosted VPN servers | a paid plan | VPN IP |
| `pubproxy` | Open proxies anyone can connect through | a paid plan that includes it | Public Proxy IP |
| `resproxy` | Home connections rented out as proxies | a paid plan that includes it | Residential Proxy IP |
| `mobproxy` | Phone connections rented out as proxies | a paid plan that includes it | Mobile Proxy IP |
| `dcproxy` | Proxies running in datacenters | a paid plan that includes it | Datacenter Proxy IP |
| `ispproxy` | Datacenter proxies on an internet provider's address space | a paid plan that includes it | ISP Proxy IP |
| `hosting` | Servers at hosting and cloud providers | a paid plan | Hosting IP |
| `smtp` | Addresses that run a mail server | a paid plan that includes it | - |

Country and network rules work on a free key, and company rules on a paid plan that includes the company, at the volume you need. The [pricing page](https://internetdata.io/pricing?utm_source=readme&utm_medium=referral&utm_campaign=caddy-plugin) says which plan answers what. A rule on something your plan or your databases don't answer never matches, and the module logs that once.

A crawler whose operator vouches for its address, such as Googlebot, is never refused, where your plan answers `bot` or the folder holds Bot IP. Without that, skip the ranges your search engines publish with `skip client_ip` before you act on `hosting` or let in only some countries. The log reminds you once. A privacy relay never matches `hosting` or a proxy signal, though many of its addresses are both, since most people on one have an iPhone or a company laptop. `relay` alone decides about them. With databases, that takes the Relay IP file in the folder, and the log says so when it isn't there.

## From the databases

Set `databases` to a folder, and leave `api_key` out:

```caddyfile
internetdata {
	databases /var/lib/internetdata
	block tor
}
```

The module reads every InternetData MMDB file in the folder, whatever it's called, and each adds what it knows: IP Country or IP Geolocation the country, IP ASN the network, IP Company the company, Bot IP the crawlers to let through, and the rest one signal each. A free key downloads the open ones, IP Country, IP ASN, Tor IP and Relay IP among them. The others take a [database license](https://internetdata.io/databases?utm_source=readme&utm_medium=referral&utm_campaign=caddy-plugin). Turn on **Download databases** under the key's **Permissions** in the console, then download them on the server:

```bash
cd /var/lib/internetdata
for id in ip_country_v1 ip_asn_v1 tor_ip_v1 relay_ip_v1; do
  curl -fsSL -o "$id.mmdb.tmp" \
    "https://internetdata.io/api/v2/database/download?id=$id&format=mmdb&apikey=$INTERNETDATA_API_KEY" &&
    mv "$id.mmdb.tmp" "$id.mmdb"
done
```

Run it again on a schedule. A new file is in use within a minute of its `mv`, with no reload. If one is taken away or written over where it lies, the others still answer, and `X-InternetData-Error` says `database` until it's back. While Relay IP or Bot IP is the one missing, nobody is refused for `hosting` or a proxy, since nothing says who's on a relay or which crawler is genuine.

## Costs and failures

An address is looked up once and its answer kept: an hour from the API, a minute from the databases. Every site with the same key and lookup settings shares those answers, and they outlast a reload. Private addresses are never looked up.

If the API doesn't answer within `timeout`, or your quota is used up, the visitor goes through with the reason in `X-InternetData-Error`, unless `fail_closed` is set. The log says why at most once a minute. After three failures in a row, lookups rest for half a minute, so an outage holds up a few visitors and not all of them.

## What it sends

With `api_key`, the visitor's IP address and your key, to `https://api.internetdata.io`. With `databases`, nothing.

## Development

`make test` runs the tests, which start Caddy from a Caddyfile, and `make e2e` builds the module into Caddy's own Docker image and runs it there. `testdata/` holds a small copy of each database, which `scripts/testdata.sh` writes with the [`mmdb`](https://github.com/internetdata/mmdb) command.

## Other Libraries

There are official InternetData client libraries available for many languages including PHP, Python, Go, Java, and Ruby. See our GitHub at https://github.com/internetdata for more.

## About InternetData

Geolocation, anonymity, ownership, network, service and domain data for any IP address, AS or domain, by API or as databases you download.

[<picture><source media="(prefers-color-scheme: dark)" srcset="https://s3.internetdata.io/internetdata-public/brand/logo-dark.svg"><img src="https://s3.internetdata.io/internetdata-public/brand/logo.svg" alt="InternetData" height="40"/></picture>](https://internetdata.io/?utm_source=readme&utm_medium=referral&utm_campaign=caddy-plugin)

## License

This project is licensed under the [MIT License](LICENSE).
