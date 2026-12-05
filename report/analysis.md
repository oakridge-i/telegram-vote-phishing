# Technical analysis

Campaign: fake "award vote" pages leading to a patched Telegram Web K client.
Date of analysis: 2026-12-05.

- [1. Infrastructure](#1-infrastructure)
- [2. Delivery and lure](#2-delivery-and-lure)
- [3. Cloaking](#3-cloaking)
- [4. The fake client](#4-the-fake-client)
- [5. Patched worker](#5-patched-worker)
- [6. Fallback proxies](#6-fallback-proxies)
- [7. Data theft and persistence](#7-data-theft-and-persistence)
- [8. Operator backend](#8-operator-backend)
- [9. Limitations](#9-limitations)

---

## 1. Infrastructure

| Item | Value |
|---|---|
| Main domain | `vote-yours[.]click`, registered 2026-12-02 |
| Registrar | Dynadot, LLC (IANA 472) |
| DNS | Cloudflare (`isla.ns.cloudflare.com`, `tom.ns.cloudflare.com`), no DNSSEC |
| Front server | `193.148.56[.]112`, Neterra Ltd, AS218688, Bulgaria |
| Application server | `45.86.153[.]140`, Calibour Ltd |
| Web stack (app server) | Caddy → nginx → PHP |
| TLS | Let's Encrypt (YE2), wildcard `*.vote-yours[.]click`, issued 2026-12-02 |
| Subdomains (from CT logs) | `pluto`, `venus`, `aurora`, `vesta`, `flora`, `kws1` – `kws5`, all resolving to the front IP |

The same operators run at least eleven more domains with the same layout:

```
vote-info[.]click   vote-into[.]click   vote-tour[.]click   vote-bing[.]click
vote-know[.]click   vote-can[.]click    vote-cz[.]click     vote-candy[.]click
vote-starr[.]click  netgo[.]us          aidetvous[.]com
```

All were registered between 2026-11-25 and 2026-12-02. The `vote-<short word>.click` pattern and the cheap `.click` TLD suggest bulk registration, with domains rotated as they get blocked.

```mermaid
flowchart TB
    subgraph CF["Cloudflare DNS"]
        D["vote-yours[.]click<br/>+ 10 subdomains"]
    end
    subgraph NET["Neterra AS218688 — 193.148.56[.]112"]
        L["Landing + fake client<br/>(PHP behind proxy)"]
        P["Go WebSocket proxies<br/>pluto / venus / aurora / vesta / flora / kws1-5"]
    end
    subgraph CAL["Calibour — 45.86.153[.]140"]
        A["Caddy → nginx → PHP<br/>/auth/ panel, /logs/, /api.php"]
    end
    D --> L
    D --> P
    L -->|"redirects for /auth, /logs"| A
    P -->|"MTProto relay"| T["Telegram DCs"]
```

## 2. Delivery and lure

- The link arrives in a private message from a contact whose account is already compromised. The message asks to vote for a teacher or colleague.
- Each domain serves one campaign **slug**, themed per audience. Observed slugs:
  - `/pedagogsaratov`: "best teacher", Saratov region
  - `/teachermatematiki`: "best maths teacher"
  - `/labdiagnost`: "best lab diagnostician"
- Any sub-path under the slug returns the same landing page, so links can carry per-victim tails without breaking.
- The landing page is a static "Voting. Best Teacher 2026" mock-up. The vote button opens a modal with **"Войти через Telegram"** ("Log in via Telegram"), which runs `location.href = '/<slug>/<token>'`, where `<token>` is a short random string (7 characters in the observed sample, `dzBPF65`).

## 3. Cloaking

The site tries hard to look empty to anyone who is not a victim:

| Request | Response |
|---|---|
| `/` or any unknown path | `302 Location: https://www.google.com` |
| `/<slug>` | Landing page |
| `/<slug>/<token>` **without** a `Referer` from the landing page or without its cookie | Not the client |
| `/<slug>/<token>` with both | Fake Telegram Web |
| `/auth/` without an operator session | `302` to Google, no login form |

So a scanner or a moderator who opens only the domain root sees Google. The fake client appears only for a browser that went through the landing page first. The static chunks of the client are served **without** the cookie check, which is what made the client available for static analysis.

## 4. The fake client

The second page has `<title>Telegram Web</title>` and is a trimmed build of **Telegram Web K 2.3 (build 691)**.

### 4.1 Asset layout

```html
<base href="//vote-yours[.]click/<sha256, 64 hex>/<7 chars>/">
```

All JS chunks are loaded relative to this per-deployment directory. The 64-hex segment looks like a SHA-256, probably of a build or campaign identifier.

### 4.2 Inline bootstrap

Before the Web K bundle starts, an inline script that is **not** part of the upstream build:

1. writes to `localStorage`:
   - `app_id = 2040`
   - `app_hash = b18441a1ff607e10a989891a5462e627`
   - `hostname`, `mtproxy`, `redirect` (operator-controlled values)
2. calls `location.reload()` so the client starts with these settings;
3. if `sent=1` is already set, sends the browser to `redirect` instead. A victim who has already been processed sees only the decoy.

`api_id 2040` / `app_hash b18441a1…` are the **public** credentials of the official Telegram Desktop client (they are in its open-source code). Using them makes the attacker's session show up in the victim's device list as *Telegram Desktop* on Windows rather than as a web session. In the reported cases it was shown as *Telegram Desktop 7.5.1, Windows 11*.

## 5. Patched worker

The main worker chunk `ea3c6c57e3b6dcdd.js` (≈ 5.7 MB) is obfuscated with a string-array obfuscator. The array is only rotated (offset 165) without an additional cipher, so it decodes trivially. The decoded worker shows:

- **Hard-coded fallback hosts**: `pluto`, `venus`, `aurora`, `vesta`, `flora`, placed on the campaign domain. These are the names Telegram itself uses for its five data centres (`pluto.web.telegram.org` … `flora.web.telegram.org`), and `/apiws` is Telegram's own WebSocket path. The operators copied the naming, so the relay URLs look legitimate at a glance and the patch to upstream code stays small. The hostnames and paths are **not** indicators on their own, only together with a campaign domain.
- **Hard-coded Telegram DC addresses** in `149.154.160.0/20` (`149.154.16x`, `149.154.17x`), port 80.
- **Rewritten `constructTelegramWebSocketUrl`**: upstream Web K builds a URL to Telegram's own servers. In the patched build, if the direct connection does not succeed within **5 seconds**, the client switches to `wss://<host>.vote-yours[.]click/apiws`.

The fallback keeps the kit working for victims on networks where Telegram is blocked or throttled, and it also routes their MTProto traffic through operator infrastructure.

## 6. Fallback proxies

Every proxy subdomain (`pluto` … `flora`, `kws1` … `kws5`) runs the same server:

- Written in Go, but sends a fake `Server: nginx/0.3.33` header and a 404 page imitating a very old nginx.
- Real routes:
  - `GET /health` → `200 OK`, body `OK`
  - `/apiws`: WebSocket relay to Telegram (same path as Telegram's own endpoint)
  - `/apiw1`: second relay endpoint (mirrors Telegram's HTTP transport path)
  - everything else → 404
- When the upstream is unreachable, a WebSocket upgrade returns `502 Failed to connect to upstream`.

`nginx/0.3.33` (a 2006 version) together with `/health` → `OK` makes a good fingerprint for finding new proxy hosts; see [hunting.md](../detection/hunting.md).

## 7. Data theft and persistence

After the victim completes the login, and while a loading screen is shown, the client:

| Action | Purpose |
|---|---|
| Opens the **Wallet**, **CryptoBot** and **Notcoin** mini-apps and sends their signed login links to the operators | Lets operators log in to the victim's custodial crypto wallets |
| Reads the **Telegram Stars** balance and **profile gifts** | Monetisation (Stars and gifts can be transferred) |
| Dumps the whole browser storage (auth keys, DC settings, phone number) | Full session takeover without needing the code again |
| Blocks the Wallet bot and clears "recent apps" | Hides what happened from the victim |
| POSTs everything with a body disguised as an image, using a weak XOR | Evades simple content inspection |

The upload endpoint has the form `/<5 chars>/settings/<6 chars>` and is randomised, so it cannot be enumerated.

Afterwards the victim is told to confirm the login notification with *"Yes, it's me"*. Telegram's *"New login"* prompt is exactly the moment the victim could kill the session, and the kit talks them out of it. The compromised account is then used to send the lure to the victim's contacts, which closes the loop.

## 8. Operator backend

Behaviour of the application server, observed from outside:

| Path | Response |
|---|---|
| `/auth` | `301` → `http://45.86.153[.]140/auth/`; without a session → `302` to Google |
| `/logs` | `301` → `http://45.86.153[.]140/logs/` |
| `/api.php` | `200`, empty body |

The redirects leak the real backend IP behind the front server. The names suggest an operator panel (`/auth/`) and a victim log viewer (`/logs/`).

## 9. Limitations

- The exfiltration request was not captured live: it fires only after a real login, and its path is random per victim.
- The operator panel and its data were not observed.
- Which domain or slug is used at a given moment rotates. Some of the listed domains may already be parked or down.
