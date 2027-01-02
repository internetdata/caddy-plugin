# Changelog

What each release changed for you, newest first. Each line is a commit's summary, linked to its full description and diff.

## 1.0.6 - 2027-01-02

### Fixes

- Check the visitor at more spellings of a path out of `/assets`, such as `/assets/img..%E9/admin` and `/assets/img..%00x` ([`3527afb`](https://github.com/internetdata/caddy-plugin/commit/3527afb3d20d5cc173ebf661b9e1139e930071e9))

## 1.0.5 - 2027-01-02

### Fixes

- Check the visitor at a path such as `/assets../admin` under `skip path /assets*`. A server that puts a folder in the prefix's place could open a folder beside it with no check ([`7a89984`](https://github.com/internetdata/caddy-plugin/commit/7a899840ab0ff933398ad67c01314cf494cc7050))

## 1.0.4 - 2026-12-31

### Fixes

- Check visitors when the server can strip an allowed prefix using `X-Script-Name` ([`737f2d5`](https://github.com/internetdata/caddy-plugin/commit/737f2d554b172fc9ef6a0bce61c68b10a7afcfcd))

## 1.0.3 - 2026-12-31

### Fixes

- Check the visitor when a header can send a request for an allowed path to a different page. An address you allowed still gets through ([`deba699`](https://github.com/internetdata/caddy-plugin/commit/deba699a0d25e76e771e59b2e00091146476d602))
- Check more paths that can leave an allowed directory and leave file names with a dot beside an emoji alone ([`deba699`](https://github.com/internetdata/caddy-plugin/commit/deba699a0d25e76e771e59b2e00091146476d602))

## 1.0.2 - 2026-12-31

### Fixes

- Look up more paths that a server can read as others than `skip` meant, such as `/health/%c0%ae%c0%ae%c0%c0admin` ([`791edc1`](https://github.com/internetdata/caddy-plugin/commit/791edc10da7420ea1c26586888fd84d8d222592b))

## 1.0.1 - 2026-12-30

### Fixes

- Look up more paths that a server can read as others than `skip` meant, such as `/webhooks/.%C2.%E9admin`, or `/admin%253Bx.css` under `*.css` ([`13ee29c`](https://github.com/internetdata/caddy-plugin/commit/13ee29cf78c5efcf771be4edc1e660efb206dd89), [`c5b7bfe`](https://github.com/internetdata/caddy-plugin/commit/c5b7bfe7a02a646f60eb73888ef4a59faf55a294))
- Skip files whose initials are accents in an old encoding, such as `%8A.%8A.%8Akoda.pdf` ([`13ee29c`](https://github.com/internetdata/caddy-plugin/commit/13ee29cf78c5efcf771be4edc1e660efb206dd89))
- Rest lookups when a gateway in front of the API times out with a `408` ([`c5b7bfe`](https://github.com/internetdata/caddy-plugin/commit/c5b7bfe7a02a646f60eb73888ef4a59faf55a294))

## 1.0.0 - 2026-12-30

### Features

- Look every visitor up in Caddy with the `internetdata` directive, by the API or from MMDB databases on the server, and hand your app their country, network and company in request headers and placeholders ([`4f55a60`](https://github.com/internetdata/caddy-plugin/commit/4f55a60f8462f127d34d4e75cc7630ebe55f4cc8))
- Refuse visitors by country, network, company, or because they come through Tor, a VPN or a proxy, with a page of ours, your `handle_errors`, or a line in the log alone ([`4f55a60`](https://github.com/internetdata/caddy-plugin/commit/4f55a60f8462f127d34d4e75cc7630ebe55f4cc8))
- Leave requests out with `skip` and any of Caddy's request matchers ([`4f55a60`](https://github.com/internetdata/caddy-plugin/commit/4f55a60f8462f127d34d4e75cc7630ebe55f4cc8), [`e0d8ed3`](https://github.com/internetdata/caddy-plugin/commit/e0d8ed3e8fc30f0d642c87bfd07d7f03cdda107c))
