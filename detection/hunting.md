# Hunting queries

Ways to find new domains and servers of this campaign. Domains rotate every few days; the server fingerprints change less often.

## Certificate Transparency

Each domain gets a Let's Encrypt wildcard, and the proxy subdomains show up in CT:

- crt.sh, all `vote-*.click` certificates: `https://crt.sh/?q=vote-%25.click`
- Look for a new domain that carries the proxy set `pluto`, `venus`, `aurora`, `vesta`, `flora`, `kws1` – `kws5` at once.

## urlscan.io

```text
page.domain:/vote-[a-z]{2,6}\.click/
page.ip:"193.148.56.112" OR page.ip:"45.86.153.140"
page.title:"Telegram Web" AND NOT page.domain:telegram.org
```

The root of each domain redirects to Google, so scan a slug URL (`/pedagogsaratov` and similar), not the bare domain.

## Censys / Shodan

The relay servers are Go programs pretending to be a 2006 nginx:

```text
# Censys
services.http.response.headers.server: "nginx/0.3.33"

# Shodan
"Server: nginx/0.3.33"
```

Confirm a hit by checking that `GET /health` returns `200` with the body `OK`, and that other paths return the old-style nginx 404 page.

## DNS / passive DNS

- Resolutions to `193.148.56.112` or `45.86.153.140`.
- New `.click` domains on `*.ns.cloudflare.com` registered through Dynadot with the `vote-<word>` pattern.

## Proxy and web gateway logs

| What | Pattern |
|---|---|
| Client assets | `^/[0-9a-f]{64}/[A-Za-z0-9]{7}/` |
| Exfiltration (POST) | `^/[A-Za-z0-9]{5}/settings/[A-Za-z0-9]{6}$` |
| Relay | `^/apiw(s\|1)` on a host that is **not** `*.telegram.org` |

Sigma rules: [`sigma/`](sigma/). YARA rules for the served HTML / JS: [`yara/`](yara/).

## Telegram-side signals (for Telegram and platform defenders)

- New sessions with `api_id 2040` (Telegram Desktop) whose IP or MTProto path comes through the relay servers.
- Shortly after login: Wallet / CryptoBot / Notcoin mini-apps opened, the Wallet bot blocked, recent apps cleared, then a burst of identical messages with a `vote-*` link to all contacts.
