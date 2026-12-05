# Telegram "vote for a teacher" phishing campaign

Analysis of an active phishing campaign that steals Telegram accounts through a fake "award vote" page and a modified copy of Telegram Web K.

| | |
|---|---|
| **Status** | Active at time of writing; abuse reports filed 2026-12-05 |
| **Target** | Telegram users (Russian-speaking), spread from already compromised accounts |
| **Impersonates** | Telegram Web (`web.telegram.org/k/`) |
| **Steals** | Phone number, login code, 2FA password, full browser session, Telegram Stars, gifts, Wallet / CryptoBot login links |
| **Infrastructure** | 12 domains (`vote-*[.]click` and others), 2 IPs, 10 proxy subdomains |
| **First seen** | Domains registered 2026-11-25 – 2026-12-02 |

> All domains in Markdown files are defanged (`[.]`, `hxxps`). Machine-readable files in [`iocs/`](iocs/) keep the raw values. Do not open the campaign URLs in a normal browser.

## TL;DR

1. A victim gets a message from a contact: *"please vote for my teacher / colleague"* with a link such as `hxxps://vote-yours[.]click/pedagogsaratov`.
2. The page looks like a regional "Best Teacher 2026" contest. Voting requires **"Log in with Telegram"**.
3. The button loads a **stripped-down, patched Telegram Web K** (v2.3, build 691) from the same domain. To Telegram the session looks like Telegram Desktop on Windows (`api_id 2040`).
4. The victim enters their phone number, login code and 2FA password into a real Telegram login flow running in the attacker's client. The attacker gets a fully authorised session.
5. While a loading screen is shown, the client opens the Wallet, CryptoBot and Notcoin mini-apps and sends their signed login links to the operators, collects the Telegram Stars balance, profile gifts and the whole browser storage (auth keys + phone), then hides traces by blocking the Wallet bot and clearing "recent apps".
6. The victim is told to answer *"Yes, it's me"* to the login notification, so the attacker's session survives. The compromised account then sends the same link to all of its contacts.

```mermaid
flowchart LR
    A["Message from a<br/>compromised contact"] --> B["Landing page<br/>/&lt;slug&gt;<br/>fake vote"]
    B -->|"Log in with Telegram"| C["/&lt;slug&gt;/&lt;token&gt;<br/>patched Web K"]
    C -->|"MTProto"| D["Telegram DC<br/>(real login)"]
    C -.->|"DC unreachable<br/>after 5 s"| E["Fallback WS proxies<br/>pluto / venus / ... /apiws"]
    E --> D
    C -->|"POST disguised as image<br/>(XOR)"| F["Operator backend<br/>45.86.153.140"]
    F --> G["Account takeover<br/>+ spread to contacts"]
```

## Repository contents

| Path | What it is |
|---|---|
| [`report/analysis.md`](report/analysis.md) | Full technical write-up: infrastructure, landing page, patched client, proxies, cloaking |
| [`report/attack-mapping.md`](report/attack-mapping.md) | MITRE ATT&CK mapping |
| [`iocs/iocs.csv`](iocs/iocs.csv) | Indicators of compromise (domains, IPs, URL patterns, strings) |
| [`iocs/iocs.stix2.json`](iocs/iocs.stix2.json) | The same indicators as a STIX 2.1 bundle |
| [`detection/yara/`](detection/yara/) | YARA rules for the landing page, the bootstrap and the patched worker |
| [`tests/`](tests/) | `test_yara.py` compiles the YARA rules, `test_sigma.py` runs the Sigma rules over sample proxy events; both include Telegram look-alikes that must not be missed or excluded |
| [`detection/sigma/`](detection/sigma/) | Sigma rule for proxy / web gateway logs |
| [`detection/hunting.md`](detection/hunting.md) | Queries for urlscan, crt.sh, Censys / Shodan and log search |
| [`victim-guide/`](victim-guide/) | What to do if you entered your code on such a page ([English](victim-guide/README.md), [Русский](victim-guide/README.ru.md)) |
| [`tools/build_stix.py`](tools/build_stix.py) | Regenerates the STIX bundle from the CSV |

## Key indicators

| Type | Value |
|---|---|
| Domains | `vote-yours[.]click`, `vote-info[.]click`, `vote-into[.]click`, `vote-tour[.]click`, `vote-bing[.]click`, `vote-know[.]click`, `vote-can[.]click`, `vote-cz[.]click`, `vote-candy[.]click`, `vote-starr[.]click`, `netgo[.]us`, `aidetvous[.]com` |
| Proxy subdomains | `pluto.`, `venus.`, `aurora.`, `vesta.`, `flora.`, `kws1.` – `kws5.` `vote-yours[.]click` |
| Front IP | `193.148.56[.]112` (Neterra Ltd, AS218688, BG) |
| Backend IP | `45.86.153[.]140` (Calibour Ltd) |
| Asset path | `/<64 hex>/<7 chars>/` (set via `<base href>`) |
| Exfil path | `/<5 chars>/settings/<6 chars>` (randomised per victim) |
| Proxy fingerprint | `Server: nginx/0.3.33` from a Go server, `GET /health` → `OK`, WebSocket on `/apiws` |

The proxy names (`pluto` … `flora`) and the `/apiws` path copy Telegram's own data-centre hosts (`venus.web.telegram.org/apiws`). Match them only together with a campaign domain.

Full list: [`iocs/iocs.csv`](iocs/iocs.csv).

## Takedown reports

| Where | Date | Status |
|---|---|---|
| Dynadot (registrar) | 2026-12-05 | Reported |
| Neterra (hosting, 193.148.56[.]112) | 2026-12-05 | Reported |
| Calibour (hosting, 45.86.153[.]140) | 2026-12-05 | Reported |
| Cloudflare (DNS) | 2026-12-05 | Closed by Cloudflare: site is not proxied through Cloudflare (DNS only), so no action on their side |
| Google Safe Browsing | 2026-12-05 | Reported |
| Netcraft | 2026-12-05 | Reported |
| urlscan.io (public scan) | 2026-12-05 | Submitted |
| Telegram | 2026-12-05 | Reported |
| APWG | 2026-12-05 | Reported |

This table will be updated as the domains go down.

## Methodology

The analysis uses only data the campaign serves to any visitor, plus public sources: Certificate Transparency logs, WHOIS / RDAP, DNS, HTTP responses of the public endpoints, and static reading of the JavaScript the site serves. The phishing kit itself is **not** published here: only indicators, short identifying strings and behaviour descriptions.

## Disclaimer

This repository is for defenders, researchers and victims. It contains no working phishing code. Indicators are accurate as of 2026-12-05. Infrastructure changes quickly, so verify before blocking in production.

## License

Write-up, indicators and rules: [CC BY 4.0](LICENSE), free to use with attribution. Code in `tools/`: MIT.
