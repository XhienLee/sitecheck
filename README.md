# Sitecheck

**Free website security check. Type your address, get a grade and a plain-English list of what to fix.**

Sitecheck looks at your website from the outside, the way a visitor would. It tells you if the padlock is set up properly, if your site is missing the security settings browsers expect, and if private files like `.env` or `.git` are sitting open for anyone to download. Each problem comes with a short "how to fix" you can copy to your developer or hosting support.

No installation on your site. Nothing on your site is changed. No logins, no password guessing, no attacks.

<p align="center">
  <img src="docs/desktop.png" alt="A Sitecheck report with a grade and fixes" width="560">
  <img src="docs/phone.png" alt="A Sitecheck report with a grade and fixes on a phone" width="200">
</p>

> **No ready-made website yet.** This is the code for the tool. To use it from a browser, someone runs it on a web host that supports PHP. If you are not technical, ask a friend or a hosting company, or use the command line version below on your own computer.

## What is it good for?

- Checking your own site (or a client's) before and after launch
- A quick health check that costs nothing
- Showing a client in plain words what needs fixing
- Running in a CI job or a cron job to catch regressions (command line, exit code 1 if anything fails)

## How to use it

**In a browser**
1. Open the site and type your address, like `example.com`.
2. Tick the box that says you own the site or have permission to check it.
3. Press **Check my site**. After a few seconds you get a grade from A to F.
4. Read the list. **Fix this** items matter most. Each one says how to fix it.

**On your own computer**

```bash
php cli.php example.com
php cli.php example.com --json
php cli.php example.com --fail-under=B     # exit 1 if the grade is below B (or a score, like --fail-under=80)
```

Without `--fail-under` the exit code is 1 only when a check outright fails. With it, a drop in grade fails too, which is what you want in a scheduled job. A bad value exits with 2.

## What does it check?

| Check | Why it matters |
|---|---|
| HTTPS, certificate and expiry | Encrypts visits. An expired certificate scares visitors away |
| http redirects to https | People who type the address without https stay safe |
| HSTS | Browsers refuse to fall back to http |
| Content-Security-Policy | Limits which scripts can run. Flags `unsafe-inline`, `unsafe-eval` and wildcards |
| X-Content-Type-Options | Stops browsers guessing file types |
| Clickjacking protection | Stops other sites framing yours |
| Referrer-Policy, Permissions-Policy | Less data leaks to other sites and embedded content |
| Cookies | `Secure`, `HttpOnly` and `SameSite` on every cookie |
| Version leaks | `Server` and `X-Powered-By` that announce exact software versions |
| Private files | `.env`, `.git`, `phpinfo.php`, database dumps, backups, SSH keys and more. A file only counts when its **content** matches, so a site that answers 200 everywhere is not reported falsely |
| Oldest TLS version | A server that still accepts TLS 1.0 or 1.1 weakens everyone's connection. Counts in the grade |
| security.txt | A place for researchers to report problems |

**Email and DNS records** (shown separately, **not** part of the grade): SPF and DMARC say who may send email as your domain, and CAA says which companies may issue certificates for it.

## Is it safe? What can it not do?

- It sends about 20 ordinary page requests, one at a time, and stops. It only reads public pages.
- Reports are not stored. The server keeps only a scrambled version of the visitor's network address for one hour, to limit use.
- If it finds a leaked secret it names the file but never shows or keeps what is inside.
- It checks the **front page** from outside. It cannot see your code, your database or what is behind a login.
- **A good grade is not a guarantee.** It is a quick health check, not a full security audit or a penetration test.
- Only check sites you own or have permission to check.

## Behind a proxy or CDN

By default the app trusts nobody about the visitor's address: it uses the connection's own address. If you sit behind Cloudflare, a load balancer or a reverse proxy, every visitor would otherwise look like the proxy and share one rate limit. Tell the app which proxies to believe:

```bash
KIT_TRUSTED_PROXY=203.0.113.10,198.51.100.0/24      # only proxies you control or use
KIT_FORWARDED_HEADER=X-Forwarded-For                 # or CF-Connecting-IP, if your CDN sets it
```

Only list real proxies: anyone else could fake the header. IPv6 visitors are grouped by their /64, since one person controls a whole /64. `kit.php` is a shared copy kept in the [phpkit](https://github.com/XhienLee/phpkit) repository; do not edit it here.

## Questions

**Why did I lose points for something I can't change?** Some hosts don't let you set headers. Ask them, or put the site behind Cloudflare or Netlify, which can add them.
**Can it check sites behind a login?** No.
**Does it fix the problems?** No. It tells you what to ask your developer or host to do.

---

## For developers

### How it works

- `lib.php` has all the checks as small functions that take a response and return findings (`pass`, `warn` or `fail`, a weight, a plain explanation and a fix). The score is the weighted share, mapped to A (90+), B (80+), C (65+), D (50+), F.
- `index.php` is the page (no JavaScript at all, strict CSP). `cli.php` is the command line version.
- Pure PHP with `curl` and SQLite (for rate limiting only).

### Letting people point a server at any address is risky

Sitecheck is built so it can't be turned against your own network (SSRF):

- Only `http` and `https` on ports 80 and 443. No credentials in addresses.
- The name is resolved first. If **any** address is private, loopback, link-local or otherwise reserved (IPv4, IPv6, IPv4-mapped), the check is refused.
- Every request is pinned to the checked address (`CURLOPT_RESOLVE`), so the name can't change between check and use (DNS rebinding).
- Redirects are never followed by curl. Sitecheck follows up to 3 itself and runs every check again on each hop.
- Response bodies are cut at 64 KB, and the whole scan has a time limit.
- Rate limits per network (10 an hour) and for the whole site (300 an hour).

### Run it

Needs PHP 8.1+ with `curl`, `intl` and `pdo_sqlite`. On your own computer:

```bash
SITECHECK_DATA_DIR=/tmp/sitecheck-data php -S 127.0.0.1:8800
```

Open <http://127.0.0.1:8800>. For real hosting use Apache or nginx with PHP-FPM and **HTTPS**. Keep `SITECHECK_DATA_DIR` outside the web root (the app refuses to run otherwise). The `.php` files other than `index.php` don't need to be reachable; `cli.php` exits when called over the web.

| Setting (environment variable) | Default | Meaning |
|---|---|---|
| `SITECHECK_DATA_DIR` | `sitecheck_data` next to the repo folder | Rate-limit database |
| `KIT_TRUSTED_PROXY` | none | Proxies whose visitor-address header to believe, if the site sits behind Cloudflare or a proxy (see Behind a proxy or CDN) |
| `KIT_FORWARDED_HEADER` | `X-Forwarded-For` | Header that holds the visitor address |
| `SITECHECK_PER_IP_HOUR` | 10 | Checks one network can run per hour |
| `SITECHECK_GLOBAL_HOUR` | 300 | Checks the whole site can run per hour |
| `SITECHECK_ALLOW_PRIVATE` | off | `1` allows private addresses and any port. **Only for tests and local use, never on a public site** |

### Tests

```bash
php tests/run.php
```

41 checks: address parsing, SSRF refusals, every analyser, scans of two local sites (one well set up, one badly), the web form (CSRF, escaping, rate limit, nothing sensitive stored) and the command line.

### Adding a check

Write a function that returns `sc_f($id, $level, $title, $detail, $fix, $weight)` findings, add it in `sc_scan()`, and add a test in `tests/run.php`.

## More tools

**Everyday tools** (small PHP programs you run on your own hosting)

| Tool | What it does |
|---|---|
| [Sitecheck](https://github.com/XhienLee/sitecheck) | Check a website's security and get a plain-English report |
| [Upcheck](https://github.com/XhienLee/upcheck) | Uptime monitor with a public status page and email alerts |
| [Formbox](https://github.com/XhienLee/formbox) | Contact forms for static websites, with spam filtering |
| [Clientbox](https://github.com/XhienLee/clientbox) | A private place to swap files with each client |

**The key family** (private tools with one key each, no accounts)

| Tool | What it does | Needs a server? |
|---|---|---|
| [Sealkey](https://github.com/XhienLee/sealkey) | Lock a file with a few words, open it later | No |
| [Stowkey](https://github.com/XhienLee/stowkey) | Private online file storage, one key | Yes (PHP) |
| [Sendkey](https://github.com/XhienLee/sendkey) | Send a file through a link that works once | Yes (PHP + SQLite) |
| [Dropkey](https://github.com/XhienLee/dropkey) | A link anyone can use to send *you* a file privately | Yes (PHP + SQLite) |
| [Stashkey](https://github.com/XhienLee/stashkey) | Private notes you open with 6 words | Yes (PHP + SQLite) |
| [Stampkey](https://github.com/XhienLee/stampkey) | Prove a file is yours and unchanged | No |

## Credits

Fonts: Bricolage Grotesque, DM Sans and DM Mono (SIL Open Font License 1.1, in `fonts/`). MIT licensed, free to use and change.
