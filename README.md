# Domain Search

[![Tests](https://github.com/bmartey/domain-search/actions/workflows/tests.yml/badge.svg)](https://github.com/bmartey/domain-search/actions/workflows/tests.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/bmartey/domain-search/badge)](https://scorecard.dev/viewer/?uri=github.com/bmartey/domain-search)

A self-hosted tool that finds the hostnames under your domain (for example `example.com`), checks each site's SSL certificate and grades its TLS set-up. It can also watch domains on a schedule and send email or Teams alerts before certificates expire, and keep a heartbeat on chosen sites so you're alerted when one goes down or comes back.

It also runs read-only security and standards checks on each host (headers, TLS ciphers, post-quantum key exchange, e-mail DNS, DNSSEC, subdomain takeover, known exploited vulnerabilities) and shows everything on a status board.

It runs on your own computer or server and answers only on `127.0.0.1`. **Treat everything it shows or stores as confidential**: the results, the CSV and calendar exports, and the watchlist history describe real systems.

> **Only check domains and servers you own or are authorised to assess.** Every check only reads: nothing signs in, submits forms or tests lockouts.

![Domain Search results for example.com: hosts found, days until each certificate expires, TLS grade and issuer](docs/screenshot-search.jpg)

## Start it
Requires Docker with Compose 2.24 or later (Docker Desktop on Windows or macOS, or Docker Engine on Linux).

```bash
git clone https://github.com/bmartey/domain-search.git
cd domain-search
cp .env.example .env      # optional: only needed for alerts, an internal root CA or a proxy
docker compose up -d --build
```

Then open **http://localhost:8098**. To stop it: `docker compose down` (the watchlist is kept). To delete the watchlist and all history as well: `docker compose down -v`.

### Or run the ready-made image (no clone, no build)
From version 1.0.1, each release is also published as a container image, built, tested and scanned by GitHub Actions:

```bash
docker volume create ds-data
docker run -d --name domain-search --restart unless-stopped \
  -p 127.0.0.1:8098:8000 -v ds-data:/data --read-only --tmpfs /tmp --security-opt no-new-privileges:true \
  ghcr.io/bmartey/domain-search:1.0
```

Add `--env-file .env` for alerts, an internal root CA or a proxy (see `.env.example`). Then open **http://localhost:8098**. To stop it: `docker rm -f domain-search` (the watchlist stays in the `ds-data` volume). The tag `1.0` follows the newest 1.0.x release; use an exact version such as `1.0.1` to stay on one.

To check that an image was built from this repository by its release workflow (needs the [GitHub CLI](https://cli.github.com/)):

```bash
gh attestation verify oci://ghcr.io/bmartey/domain-search:1.0 --owner bmartey
```

Each image also carries a signed list of everything inside it (an SBOM, CycloneDX format).

## Search
| Source | What it gives |
|---|---|
| **crt.sh** | Every name on currently valid certificates in the public Certificate Transparency logs, the most complete source. |
| **Old certificates** | Names at crt.sh whose own certificates have all expired. Finds hosts that later moved to a wildcard certificate (their names are no longer logged). Names that no longer exist show as not resolving. |
| **CertSpotter** | A second CT source; its free tier is rate-limited. |
| **Common names (DNS)** | Tries about 80 common names (`mail`, `vpn`, `portal`...) to find hosts covered only by a wildcard certificate. |
| **Names to try** (Options) | Your own list of names (e.g. `intranet`, `billing`), looked up in DNS as *name.domain*. For hosts that only ever used a wildcard certificate. Remembered in the browser and saved with a watch. |

**Options** (next to Search):
- **Check live certificates**: connect to each host on port 443. Turn off for a quick list of names only.
- **TLS health checks**: also test for TLS 1.0/1.1, HSTS, weak keys, SHA-1 signatures and broken chains, and give each host a grade. Slightly slower.
- **Extra hosts**: internal servers that never appear in public CT logs, one per line as `host`, `host:port` or an IP (up to 200), e.g. `app.internal.example.org:8443`. These are checked from where the app runs, so connect to the office network or VPN first.

For each host (up to 300 from CT/DNS, plus all your extra hosts) it reports the IP (*internal* for private addresses), issuer, valid-from and expiry, duration, days left and, with health checks, a grade.

### Grades
| Grade | Meaning |
|---|---|
| **A** | No issues found. |
| **B** | Minor issues only, e.g. no HSTS header, TLS 1.3 not offered, cipher suites without forward secrecy, or a certificate issued since 15 Mar 2026 that lasts more than 200 days. |
| **C** | Medium issues, e.g. TLS 1.0/1.1 still enabled, RC4 or 3DES accepted, or expiring within 14 days. |
| **F** | Serious: expired, untrusted, wrong name, weak key, SHA-1, NULL/export/anonymous ciphers, or only old TLS versions. |

Health checks also test the **cipher suites** each host accepts (NULL/export/anonymous, RC4, 3DES, static-RSA key exchange without forward secrecy, and CBC mode as a note), following NIST SP 800-52r2 and Mozilla's intermediate profile. Each family is tested with one TLS 1.2 hello offering only that family; the handshake is never completed. They also test **post-quantum readiness**: whether the host agrees to the hybrid X25519MLKEM768 key exchange (FIPS 203 ML-KEM). A host without it gets a note, as NIST IR 8547 deprecates RSA and elliptic-curve key exchange after 2030.

Certificates from your own internal CA show as *untrusted* unless you trust its root: put it (for example `internal-root-ca.pem`) in a `certs` folder here, uncomment the `./certs:/certs:ro` line in `docker-compose.yml` and set `EXTRA_CA_FILE=/certs/internal-root-ca.pem` in `.env`.

## Reading the results
- **Title line and sentence:** the domain and the main finding.
- **Summary row:** next to expire, hosts found, hosts serving HTTPS (with the grade spread), expiring within 30 days, expired or untrusted.
- **Tabs:** *All*, *Needs attention* (expired, expiring, untrusted, or grade C/F), *Serving HTTPS*, *Not serving*.
- **Table / Calendar:** the calendar groups certificates by the month they expire over the next 12 months.
- **Click any host** to open its detail panel: health findings, the full certificate (subject, names, key, signature, serial, SHA-256 fingerprint with a copy button), the chain the server sends, TLS version and cipher, and HSTS.
- **Export:** *CSV* for a spreadsheet (formula-like values are neutralised), or *Calendar (.ics)* to put every renewal date into Outlook with reminders 30 and 7 days before.
- **Theme:** the sun/moon button switches light and dark; the choice is remembered in this browser.

## Watchlist and alerts
After a search, click **Watch** and choose how often to re-check (every 6 or 12 hours, daily or weekly) and at which days-left to alert (90, 60, 30, 14, 7, 3, 1). The same sources, options and extra hosts are re-used.

The **Watchlist** tab shows each domain's last check, next expiry, how many certificates need attention and what changed since the previous check (new or gone hosts, renewed certificates, grade changes). From there you can open any stored check, see its history, run a check now, or use the `⋯` menu to pause or remove it.

Each watch run also checks the **domain registration**: it alerts at the same days-left points before the domain itself expires, and when the registrar or registrant organisation changes.

Alerts are sent once for each certificate and threshold; a renewed certificate starts afresh. To turn them on, fill in `.env` (see `.env.example`):
- **Email**: `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `ALERT_FROM`, `ALERT_TO` (comma-separated).
- **Teams**: in the channel, create a Workflows flow "Post to a channel when a webhook request is received" and put its URL in `TEAMS_WEBHOOK_URL`.

Then `docker compose up -d` and press **Send test alert** on the Watchlist tab. Passwords and the webhook URL stay in `.env` and are never sent to the browser. Do not share or commit `.env`.

History keeps the last 60 checks per domain (up to 50 domains) in the Docker volume `ds-data`.

## Heartbeat (uptime monitor)
The **Heartbeat** tab loads chosen web addresses every few minutes, the way a visitor's browser would, and tells you when one stops answering correctly and when it recovers.

**Add site** asks for:
- **Web address**: any `http://` or `https://` page, e.g. `https://www.example.com/`.
- **Check**: every 1, 2, 5, 10, 15, 30 or 60 minutes.
- **Alert after**: 1, 2, 3 or 5 failed checks in a row. One slow or dropped reply doesn't page anyone.
- **Expected status**: codes or ranges, e.g. `200-399` (the default), `200` or `200,301`.
- **Slow after**: response time in ms that counts as slow. Slow is a warning, not an outage.
- **Page must contain** (optional): text that has to be on the page, such as the site's title. This catches error, maintenance and placeholder pages that still answer 200.
- **Security settings to watch** (optional): HSTS, Content-Security-Policy, nosniff, clickjacking protection, and no version numbers in `X-Powered-By` or `Server`. If one disappears, you get one warning per change.

- **Page cache** (optional): warn if the page isn't served from a cache at all, and/or if the cached copy is older than 1 h, 6 h, 12 h, 1 day or 3 days.

**Test now** checks the address once with those settings and shows the result, without saving anything.

**Page cache status.** Every successful check also records whether the page came from a cache and how old the cached copy is. It recognises:
- WP Super Cache, from its `Cached page generated by WP-Super-Cache on …` comment. A copy built by the check itself counts as *built fresh*. A page with only the `Dynamic page generated` comment means the cache is on but isn't storing that page.
- W3 Total Cache and WP Rocket, from their comments.
- Proxies and CDNs that say HIT or MISS in a header (`X-Cache`, `CF-Cache-Status`, `X-FastCGI-Cache`, `X-LiteSpeed-Cache` and similar), with the copy's age from the `Age` header.

The table's **Page cache** column shows *From cache* with the copy's age, *Built fresh*, *Not cached* or *No cache*, plus the 24-hour hit rate. History adds the daily hit rate. A single miss is normal: copies expire and are rebuilt. Only "no cache at all" and an over-age copy raise a warning, and each warning alerts once.

**Page scripts (optional).** With *Warn when the page's scripts change* on, the first check records every script file the page loads (first and third party, without query strings, so a routine `?ver=` bump isn't a change). Any file added, removed or swapped after that raises a warning, alerted once per change. When the change is confirmed as intended, choose **Accept current scripts** in the site's `⋯` menu. This catches injected card skimmers and defacement (PCI DSS 4.0 req. 11.6.1).

The security-header watch runs on every check, cached or not. So it also catches headers that are only missing from cached copies: a page cache that runs before WordPress loads won't send headers added by WordPress code (for example a CSP set in a snippet).

**A check fails when:**
- there's no answer (timeout, refused, DNS or TLS failure);
- the status isn't the expected one;
- the page is blank (empty, whitespace or **only zero bytes**, a server-side fault seen in December 2026);
- the expected text is missing.

Compressed responses are decoded first, so a zero-filled gzip page is caught too.

**Alerts:**
- After the chosen number of failures in a row, the site is marked **Down**, an outage is recorded, and an alert goes to email or Teams (the same `.env` settings as the watchlist).
- When it answers correctly again, a **back up** alert says how long it was down.

**The table shows:**
- the status;
- the last 30 checks as a bar (red = failed, amber = slow);
- the latest and 24-hour average response time;
- uptime over 24 hours and 7 days.

**History** adds uptime by day, every outage (with whether the alert went out) and the most recent failed checks. **Pause** stops a site's checks and alerts (for maintenance, say) and shows when it was paused; **Resume** checks it straight away. Use the `⋯` menu to check now, edit or remove a site. A check that gets no complete answer within 30 seconds counts as failed, so one very slow site can't hold up the others.

Each check is one ordinary GET; redirects are followed only within the same host. Nothing is submitted and no login is tried. **Don't point a monitor at a login page:** repeated loads can trip its lockout.

Checks run only while the container is running, so not while the computer is asleep or off. On a small always-on server it watches around the clock. History is kept for 14 days (outages: the last 100 per site), up to 50 sites, in the `ds-data` volume.

## External security check (ESC)
Each HTTPS host in the results has an **ESC** button. Pressing it runs a read-only check of that host from the outside, the same ground as [External Security Check](https://github.com/bmartey/external-security-check), and opens a window with the **confirmed findings** (numbered table: severity, finding with evidence, where it is fixed), then **workarounds** grouped by where they are done (WordPress admin snippets, web server, Azure hosting, certificate, DNS), then notes. The button changes colour to show the worst problem (`✓` means none were found; `–` means the host didn't answer).

The **Security** tab collects the findings for every host checked from the current search, grouped by host or by issue, with a filter and a CSV export. **Scan all** checks every HTTPS host, 4 at a time, and can be stopped. The searched domain's email DNS (SPF, DMARC, DKIM, CAA, name-server sync) is checked once per search. When the domain is delegated to more than one DNS provider, each provider's copy of the zone is checked separately and any differences are reported.

The domain check also covers, following international guidance:

| Check | What it looks at | Based on |
|---|---|---|
| **Email transport** | MTA-STS record and policy file (mode, max_age, every MX covered), TLS-RPT record, DANE (TLSA) on the MX hosts | RFC 8461, 8460, 7672; NIST SP 800-177r1 |
| **DNSSEC** | DS at the parent, DNSKEY, and whether validating resolvers (8.8.8.8, 1.1.1.1) accept the answers. Broken signing is serious; if the parent zone (e.g. co.uk) isn't signed it's only a note | NIST SP 800-81; Internet.nl |
| **Subdomain takeover** | Every host from the search: follows its CNAME chain and flags names pointing at a cloud service (Azure, AWS, GitHub Pages, Heroku, Netlify and others) that no longer exists or shows an "unclaimed" page; also dangling CNAMEs to other domains | OWASP WSTG-CONF-10 |

| **Domain registration** | Expiry date, registrar, transfer lock and recent changes, from RDAP or (for registries without RDAP, such as some country-code domains) the registry's WHOIS. Only dates, registrar, status and registrant organisation are kept; no names, emails or phone numbers | ICANN; CIS Controls 12 |
| **Network** | IPv6 (AAAA) for the site and its name servers; RPKI validity of the routes that carry the site's addresses (RIPEstat) | Internet.nl; MANRS |

Up to 500 hosts from the search are checked for takeover; only their home page is fetched, and only when the CNAME points at a cloud service.

**Known vulnerabilities.** When a host reveals software versions (Server and X-Powered-By headers, generator tags, WordPress plugin readme files), each version is looked up in the NIST NVD and every CVE found is checked against CISA's Known Exploited Vulnerabilities catalog. A version with an exploited CVE is serious; one with a CVSS 7+ CVE is *fix soon*. Only product names and version numbers are sent. Answers are cached in the data volume for a day. Without a key the NVD allows 5 lookups per 30 seconds, so a first check of a site with many plugins may say some versions weren't looked up yet; they carry on in the background and appear on the next run. A free key from nvd.nist.gov in `NVD_API_KEY` (in `.env`) makes this about 10 times faster.

**Third-party scripts.** Each host check lists the scripts and stylesheets the home page loads from other sites (an inventory for PCI DSS 4.0 req. 6.4.3) and flags third-party scripts without Subresource Integrity. The Heartbeat can alert when a page's scripts change (req. 11.6.1).

**Standards.** Every finding is tagged with the standards it relates to (OWASP ASVS 5.0 chapter, ISO/IEC 27001:2022 Annex A control, NIST publication, CIS Controls v8, PCI DSS, and the GDPR's security of processing (Article 32) where personal data could be exposed, which most data protection laws mirror). The tags appear under each finding and in a *standards* column of the Security CSV export, for use as audit evidence. They are at chapter or control level: an auditor should confirm the exact clause.

What a host check looks at: security headers (HSTS and preload readiness, CSP and how strict it is: broad script sources, object-src, base-uri; framing, nosniff, Referrer-Policy, Cross-Origin-Opener-Policy; obsolete headers such as an active X-XSS-Protection, Expect-CT, Public-Key-Pins and Feature-Policy, per the OWASP Secure Headers Project), certificate lifetime against the CA/Browser Forum limits (200 days from Mar 2026, 100 from Mar 2027, 47 from Mar 2029) and TLS 1.3 support (NIST SP 800-52r2), version disclosure, cookie flags, CORS, the HTTP→HTTPS redirect, mixed content, security.txt, common exposed files (.git, .env, phpinfo, server-status and similar), and on WordPress sites: user enumeration, the REST user list, the users sitemap, the login page (only when **Check the WordPress login page** is ticked under Options; off by default, and then the findings carry a "Login page not checked" note), XML-RPC, debug.log, readme files, the uploads folder listing and public plugin versions.

ESC doesn't assume WordPress. It works out what each host runs from its headers, cookie names and page markers: WordPress (only when the host's own pages show it), Drupal, Joomla, ASP.NET/IIS, Exchange OWA, Java/Tomcat, Node (Express, Next.js), PHP/Laravel, firewall and VPN portals (FortiGate, Cisco, Citrix, GlobalProtect, Ivanti, SonicWall, Sophos, MikroTik), the web server (nginx, Apache, IIS, LiteSpeed and others) and Azure App Service. The window shows it under the host name, and *Fix in* names the place that fits: WordPress admin, IIS / web.config, the application or its reverse proxy, the device's admin console, the web server, Azure, the certificate or DNS. WordPress-only checks run only on WordPress; Drupal, Joomla and Laravel get their own version-file and log checks, and every host is checked for .svn and a public Tomcat Manager. A home page that answers with an empty body, or with a body of only zero bytes (a server writing empty files), is flagged too.

ESC only reads. It doesn't open wp-login.php unless you turn that on, never signs in, never submits forms other than one harmless XML-RPC method list request, never tests lockouts, and follows redirects only within the same host. User names it finds are masked. Results stay in the browser until the next search and are not stored. Only check hosts you own or are authorised to assess.

## Behind a proxy
If outbound HTTPS needs a web proxy, set `HTTPS_PROXY` in `.env` and restart. If crt.sh or CertSpotter fail, the page says so and still shows the other sources.

## Interface
It uses the Inter font (SIL Open Font License), which the Docker build downloads and checks against a pinned SHA-256 checksum. It works down to phone width.

## Security
- Reachable only from the computer it runs on (`127.0.0.1:8098`). To use it from other machines, put it behind a reverse proxy with sign-in; don't just publish the port. Requests from other websites, HTML forms and DNS-rebinding names are refused on every endpoint.
- CT names are only contacted if they are under the domain you entered. Extra hosts are contacted exactly as you typed them.
- Runs as a non-root user in a read-only container; only `/data` (the watchlist database, owner-only permissions) is writable.
- Strict Content-Security-Policy; all certificate text is shown as plain text, and text in alerts is stripped of links and formatting.
- Limits: 300 discovered hosts plus up to 200 extra hosts, 16 parallel checks, 6-second connection timeout (8 seconds overall per cipher probe), 45-second and 25 MB cap per CT source (crt.sh is tried a second time if it fails), up to 500 names to try, 64 KB per request.

Only scan domains you own or are authorised to assess.

## Servers, import and the Status board
- **Servers:** enter `host:port` (for example `10.0.0.5:22`) in **Add site or server**. The check connects, reads the greeting where the service sends one, says goodbye (SSH identification, QUIT, LOGOUT) and never signs in. TLS ports (443, 465, 636, 993, 995, 2376, 5986, 8443 …) also report certificate expiry. At most every 5 minutes. MySQL/MariaDB ports are never checked (they block a host after 100 unfinished connections).
- **Import list:** paste rows copied from Excel or load a CSV (Name, Address/Host/IP/URL, Port, Group, Type). Preview first; nothing is saved until **Add**. Rows of type `domain` go to the Watchlist.
- **Status board:** the **Status** tab (first tab, and the page the app opens on) shows everything grouped, refreshes every 15 s, has a filter, Problems only, Compact (small tiles for 50+ items, remembered per browser) and Full screen. An "Updated … s ago" line turns red when the board stops updating for 45 s; tiles say how long an item has been down and when it was last checked; a check more than two intervals late shows "Not checked recently", and if every check is late the board says checks have stopped. Group headers show down / needs-a-look / OK counts and a health bar.
- Limits: 300 Heartbeat items, 16 parallel checks.

## Tests
`tests/test_slow_peers.py` and `tests/test_servers_import.py`: offline regression tests (dripping and protocol dummy servers, pause/resume, import). Not part of the image. They run offline, against loopback dummy servers only:

```bash
docker build -t domain-search:test .
docker run --rm --network none --read-only --tmpfs /tmp -e DATA_DIR=/tmp -e DISABLE_SCHEDULER=1 -v "$PWD/tests:/t:ro" --entrypoint python domain-search:test -u /t/test_slow_peers.py
docker run --rm --network none --read-only --tmpfs /tmp -e DATA_DIR=/tmp -e DISABLE_SCHEDULER=1 -v "$PWD/tests:/t:ro" --entrypoint python domain-search:test -u /t/test_servers_import.py
```

## Related tools

More small open tools by the same author:

- [AI Memory Starter Kit](https://github.com/bmartey/ai-memory-starter-kit): a memory for your AI coding assistant that lasts between chats
- [External Security Check](https://github.com/bmartey/external-security-check): a read-only outside check of a live website
- [Local Release Pipeline](https://github.com/bmartey/local-release-pipeline): CI, staging and release for small web apps, from your own computer
- [Clean GitHub Copy](https://github.com/bmartey/clean-github-copy): publish a clean, general copy of a private project
- [Secure App Starter](https://github.com/bmartey/secure-app-starter): security standards, an app checklist and passkey sign-in
- [Agent Skills](https://github.com/bmartey/agent-skills): skills that let an AI coding agent run these tools for you
- [SSL Converter](https://github.com/bmartey/ssl-converter): convert certificates and keys between formats

## Contributing and security
See [CONTRIBUTING](.github/CONTRIBUTING.md). Report a security problem privately, as in [SECURITY](.github/SECURITY.md). Never put real host names or scan results in an issue.

## Licence
MIT. See [LICENSE](LICENSE). The Inter font is under the SIL Open Font License.
