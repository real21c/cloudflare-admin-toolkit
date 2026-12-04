# cloudflare-admin-toolkit

English | [한국어](README.ko.md)

![License: MIT + Commons Clause](https://img.shields.io/badge/License-MIT%20%2B%20Commons%20Clause-green.svg)
![Cloudflare Workers](https://img.shields.io/badge/Cloudflare-Workers-F38020?logo=cloudflare&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-0-blue)

**A self-hosted toolkit for Cloudflare admins who manage many zones — change dozens or hundreds of domains from one screen.**

- No more clicking through the dashboard zone by zone
- Runs on your own Cloudflare Workers (free plan works)
- No external server, zero dependencies
- Developer: **Dongmin Kim** ([@real21c](https://github.com/real21c))
- A personal project, developed and published since 2026-09-25
- License: MIT + Commons Clause (free to use · not for sale)

> **Note:** the UI and the in-app help are in Korean. Timestamps are shown in KST.

**[Try the live demo →](https://cf-admin-demo.now100k.com)** — no login.
Everything is simulated data, so feel free to click anything. It resets every 30 minutes.

![DNS · SSL/TLS — bulk proxy/SSL switching per group, with cache rules and Tiered Cache](docs/domains.png)

![Security — apply and update the Scan check rule on every zone at once](docs/security.png)

![IP Rules — browse, classify and bulk-manage thousands of IP Access Rules](docs/ip-rules.png)

![Custom Hostnames — connect domains to a paid-plan zone with one server button](docs/hostnames.png)

![Bulk Redirects — the redirect list as a tree grouped by target; add · copy · edit · delete](docs/redirects.png)

![Challenge check — manage one Managed Challenge rule as a list of addresses](docs/challenge.png)

---

## Why

Once you manage tens or hundreds of zones, a server migration or an incident becomes a big job.
You have to open each zone in the dashboard and flip proxy / SSL / cache settings one by one.

This toolkit does that:
- **per group, in one action**
- with a **preview** of what will change
- with a **change log** of who changed what

## Features

| Menu | What it does |
|---|---|
| **DNS · SSL/TLS** | Bulk-switch proxy / SSL per group · cache rule · Tiered Cache |
| **Security › IP Rules** | Browse · classify · delete thousands of IP Access Rules |
| **Security › Scan check · Crawler check** | Apply WAF rules to every zone at once |
| **Security › Challenge check** | One Managed Challenge rule, edited as a list of addresses |
| **Custom Hostnames** | Connect domains to a paid-plan zone (Cloudflare for SaaS) per server |
| **Bulk Redirects** | Redirect list as a tree grouped by target — add · copy · edit · delete |
| **R2 Clean up** | Builds `rclone move` commands for a trash bucket |
| **Change log** | Who / when / what, most recent 1,000 entries |
| **Settings** | Change defaults from the UI (owner only) |
| **Help** | Step-by-step install guide (in Korean) |

### DNS · SSL/TLS
- Bulk-switch A/AAAA records pointing at your target server IP, per group
- Two headline actions: **Proxied + Flexible** · **DNS only + Full**
- Preview → apply → revert if needed
- Bulk enable/disable a static-asset cache rule, Tiered Cache and Smart Tiered Cache
- Zone groups

### Security › IP Rules
- Browse · search · delete · change action on account IP Access Rules, in bulk
- Classify into risky / unclear / safe (the rules are editable)
- Optionally manages paired Allow exception rules on an asset zone
- **위험차단** — deletes only the asset-zone Allow rules left on risky IPs (account rules are kept)

### Security › Scan check · Crawler check
- Two WAF custom rules applied · updated · removed on every zone at once
- **Scan check** — blocks paths scanners probe (`.env`, `.git`, …) at the edge
- **Crawler check** — blocks listed User-Agents at the edge
- Edit the expression at the top (owner only)
- Each zone shows applied / needs update / none
- Other rules in the zone are kept, order included

### Security › Challenge check
- One WAF custom rule (action Managed Challenge) on a target zone, edited as a list of addresses
- One per line
  - `example.com` — the whole site
  - `example.com/admin` — paths starting with it
  - `/wp-login.php` — that path on every site
- Shows which lines change before applying
- Other rules in the zone are kept

### Custom Hostnames
- Sends a domain through a paid-plan zone (SaaS zone) to your web server — faster than a Free zone alone
- Check domains → press a **server button** → confirm
- Done automatically while the page is open
  - registers the Custom Hostname
  - adds the validation TXT
  - switches the record to CNAME once Active
  - removes the TXT
- Servers are set in Settings — add · delete · one default (= the SaaS zone's Fallback origin) · block
- Change server or revert to the original records the same way
- An empty domain (no record yet) gets `@` · `www` as CNAME
- Domains can be pinned to the top of the list
- Optional — leave it unset if you don't use it

### Bulk Redirects
- The account's redirect list as a **tree grouped by target**
- Add a source by typing just the domain under a target
- **Copy**
  - Row copy — same settings, new source
  - Group copy — several sources at once, one per line
- Click a row to edit or delete it in place
- Modes (UI labels in Korean): `경로 그대로` keep path · `한 페이지로` one page · `직접 설정` custom
- Each source domain is checked and flagged
  - `프록시 꺼짐` proxy off · `레코드 없음` no record · `Cloudflare 에 없음` not on Cloudflare · `네임서버 대기` waiting for nameservers
- What happens when adding
  - A domain missing from Cloudflare is added as a zone (its two nameservers are shown)
  - A missing record gets `A 192.0.2.1` (proxied)

### R2 Clean up
- Builds `rclone move` commands
  - one folder
  - several folders at once (`--include`)
  - one by one (`for`, cmd)
- Set bucket · folders · trash · options once at the top and copy the line you need
- Never touches R2 itself, so no extra token permission

### Change log
- Who / when / what — most recent 1,000 entries
- Covers domains, IP rules, OTP and settings
- Proxy · SSL changes can be reverted
- Only changes made through the tool are recorded
- Dashboard changes show up in status values on refresh

### Settings
- Target IP, default group, cache TTL, asset zone, Challenge check target zone, API-call budget, OTP issuer
- Custom Hostnames — SaaS zone, CNAME target, server list, pinned domains
- Owner only
- The chip next to the title (e.g. v1.6.0) shows the tool version

### UI
- **Domain search**
  - The search box filters the list by name
  - The filtered set becomes the work target — search → apply in one flow
  - The change log has its own text search (domain / content / person) and a type filter
- **Per-domain toggles**
  - Proxy cloud (☁) · SSL badge · cache rule · Tiered · Smart, one domain at a time
  - Click the cell on desktop, or the buttons in the expanded row on mobile
  - Confirm dialog, logged like bulk actions
- **Works on phones**
  - Drawer menu (☰), two-line domain rows
  - On desktop the sidebar collapses to an icon rail with the bottom-left toggle
- **Menu**
  - Grouped into sections (manage · history · system) like the Cloudflare dashboard
  - Security is a two-level menu (IP Rules · Scan check · Crawler check · Challenge check)
  - Each screen shows, under its title, where the same setting lives in the Cloudflare dashboard
- **Theme**
  - System / light / dark
  - Switched with the bottom-left toggle, remembered per browser

### Safeguards
- Records that do not point at the target IP (mail, other servers, …) are **protected**
  - The server refuses to change them even if selected in the UI
- The current state is **re-read from Cloudflare right before applying**
  - Safe even if someone changed things in the dashboard meanwhile
- Calls are chunked — **5 zones per request**
  - Cloudflare API limit: 1,200 requests / 5 min / user
  - Workers free plan: 50 subrequests / request

### Login
- Password + **per-user TOTP** (Google Authenticator or any RFC 6238 app)
- The first person to register becomes the owner
  - Only the owner can add, disable or delete others
  - Disabling kills that person's sessions immediately
- **Recovery codes**
  - When you register TOTP, ten one-time codes are shown once
  - If your phone is unavailable, type one into the OTP field at login (each works once)
  - Only hashes are stored
  - Check how many are left or reissue them in the two-factor screen
- 12-hour sessions
- Brute force is limited
  - **10 failed logins per IP within 10 minutes** blocks that IP for a while
  - A used OTP code **cannot be reused** until it rotates
  - The owner-verification code (add / rekey / disable-all) locks after **5 wrong tries in 10 minutes**

## Quick start — one command

**Prerequisites**: a Cloudflare account (free plan is fine), [Node.js](https://nodejs.org) 18+

### 1. Create API tokens

Cloudflare dashboard → profile (top right) → **My Profile → API Tokens → Create Token → Custom token**

**Domain token → `CF_API_TOKEN`**
- `Zone · Zone · Read`
- `Zone · DNS · Edit`
- `Zone · Zone Settings · Edit`
- `Zone · Cache Rules · Edit`
- `Zone · Zone WAF · Edit` (Security)
- Zone Resources: `Include · All zones from an account`

**Bulk Redirects (optional — add to the domain token)**
- `Account · Account Filter Lists · Edit`
- `Account · Account Rulesets · Read` (shows the rule link)
- To add new source domains, `Zone · Zone · Edit` instead of `Zone · Zone · Read`
- Account Resources: `Include · (that account)`

**Custom Hostnames (optional — add to the domain token)**
- `Zone · SSL and Certificates · Edit`
- The SaaS zone needs Cloudflare for SaaS turned on (SSL/TLS › Custom Hostnames)

**IP Rules token → `CF_IP_TOKEN` (optional)**
- `Account · Account Firewall Access Rules · Edit`
- `Zone · Firewall Services · Edit`
- `Zone · Zone · Read`

Good to know
- Leave Client IP Filtering empty (Workers egress IPs change)
- The token value is shown only once — copy it right away
- Instead of a separate `CF_IP_TOKEN`, you can add the IP Rules permissions to the domain token

### 2. Clone and create the config file

```bash
git clone https://github.com/real21c/cloudflare-admin-toolkit.git
cd cloudflare-admin-toolkit
node setup.mjs --init
```

Fill in the blanks in the generated `setup.env`. Four keys are required:

| Key | Value |
|---|---|
| `WORKER_NAME` | Worker name (lowercase letters · digits · `-`). The URL is `<name>.<subdomain>.workers.dev` |
| `CF_API_TOKEN` | The domain token from step 1 |
| `PASSWORD_PREFIX` | The first part of the login password (see below) |
| `SERVER_IP` | The target server IP for bulk changes |

- If wrangler is connected to more than one Cloudflare account, also set `ACCOUNT_ID`
- Everything else can stay blank (defaults apply)

### 3. Install

```bash
node setup.mjs --dry-run     # check only — validates values, tokens, login and build; creates nothing
node setup.mjs               # install
```

What the script does
1. wrangler login (browser)
2. D1 database creation — same name as the Worker; reused if it already exists, tables are created on first use
3. Deploy — secrets included, `SESSION_SECRET` auto-generated
4. Prints the URL and how to log in for the first time

Good to know
- It writes its own `wrangler.setup.jsonc` and never touches an existing `wrangler.jsonc`
- Uploaded secrets are wiped from `setup.env` afterwards (`setup.env` is git-ignored)
- If a Worker with the same name already exists in the account, the script stops instead of overwriting it
- The manual step-by-step install and every variable / secret are documented in the in-app **Help** menu (`public/help.html`, Korean)

### 4. First login · register TOTP (do this right away)

- Password = `PASSWORD_PREFIX` + `!` + today's day of month, two digits (**KST**)
  - E.g. prefix `abc` on the 5th → `abc!05`
- Log in and register TOTP under **2단계 인증** (two-factor auth) immediately
  - Google Authenticator or any RFC 6238 app works
  - Until someone registers, anyone who knows the password can log in
  - The date part is guessable, so pick a long prefix

## Update · uninstall

> **Since v1.3.0 the storage is D1 instead of KV.**
> Updating a Worker installed with v1.1.0 (KV) does not carry over its data (TOTP · change log · groups · settings).
> Two-factor auth also ends up switched off.
> Keep old installs on v1.1.0, or install fresh under a new `WORKER_NAME`.

```bash
git pull
node setup.mjs               # re-run with the same setup.env to update (blank secrets are kept as-is)
```

- If you installed manually, update with `git pull` + `npx wrangler deploy` instead
- Release notes are on the [Releases](https://github.com/real21c/cloudflare-admin-toolkit/releases) page
- The chip next to the Settings screen title shows the version you are running
- To change settings later, edit `setup.env` and re-run
- Values like the target IP can also be changed in the in-app **Settings** menu

To uninstall:

```bash
npx wrangler delete --config wrangler.setup.jsonc
npx wrangler d1 delete <WORKER_NAME> --config wrangler.setup.jsonc   # the D1 name equals WORKER_NAME
```

- If you installed manually (without `setup.mjs`), run the same commands without `--config wrangler.setup.jsonc`
- Or delete the Worker and the D1 database in the dashboard
- Afterwards, revoking the API tokens you created for this tool (dashboard **My Profile → API Tokens**) is recommended

## Recovery

**Forgot the password prefix** — set the secret again, then log in with the new one.

```bash
npx wrangler secret put PASSWORD_PREFIX --config wrangler.setup.jsonc   # drop --config … if you installed manually
```

**The owner's phone is lost**
- Log in with one of the **recovery codes** first
- If there are none left, clear the OTP list — the tool falls back to password-only login
- Register TOTP again right away

```bash
npx wrangler d1 execute DB --remote --command "DELETE FROM app_data WHERE key = 'otp:devices'" --config wrangler.setup.jsonc
```

## Cost and limits

Everything fits in the free plan.

| Item | Free limit | This toolkit |
|---|---|---|
| Workers requests | 100k / day | 1 per page view / API call |
| D1 rows written | 100k / day | changes, log entries, status cache (a few thousand rows even with repeated bulk changes across hundreds of zones) |
| Cloudflare API | 1,200 / 5 min / user (no fee) | one status refresh ≈ zone count × 2; the IP Rules screen throttles itself to 900 / 5 min |

## Good to know

- **The UI is Korean-only** and timestamps use KST
- Do **not** attach a Worker route to a zone you manage with this tool
  - The moment you switch that zone to DNS only, the tool cuts itself off
  - Use the `workers.dev` URL or a Custom Domain (Worker → **Settings → Domains & Routes → Add → Custom domain**)
  - With a same-account domain, DNS and the certificate are created automatically
- **IP Rules** notes column
  - Notes in the `time | URL | User-Agent` format are split into columns; otherwise the whole note is shown in one column
  - The asset-zone pairing only activates when `IP_PAIR_ZONE_NAME` is set (only Allow rules whose notes contain `404 guard` are treated as pairs)
- **The default IP classification rules assume an ASP/IIS origin**
  - E.g. requests for PHP extensions are classified as risky
  - On other stacks, adjust them under `⚙ 규칙` in the IP Rules screen
- The cache rule finds itself by its description string `static-assets (cloudflare-admin-toolkit)`
  - If your zones already carry the rule under another name, put that name in `CACHE_RULE_NAME` in `setup.env`
  - Changing the name after rules were deployed means old rules will no longer be found
- **Security** uses up to two WAF custom rules per zone (Scan check · Crawler check)
  - The free plan allows 5 per zone
  - Only applies to proxied (orange-cloud) traffic
- Switching a record to `DNS only` bypasses cache, WAF and Workers routes and exposes the origin IP
- `Flexible` causes a redirect loop if the origin forces HTTPS
- `···` in the cache rule / Tiered / Smart columns means "not read yet"
  - Press **설정 다시 읽기** (re-read settings) in the top bar
  - If it stays, the token lacks the `Zone Settings` / `Cache Rules` permissions
- If the Cloudflare API rate limit is hit mid-batch, the tool stops and tells you — just continue a moment later

## Local run (optional)

As a fallback when Workers is unavailable, the same UI can run on your PC.
It binds to `127.0.0.1` only, no login.

```bash
cp config.example.json config.json   # fill in the token etc.
node server.mjs                       # → http://127.0.0.1:8790
```

Local data is stored separately in `data/` and is not shared with the Workers deployment.

## Layout

```
setup.mjs            install / update script
server.mjs           local server (Node built-ins only)
wrangler.jsonc       config template for manual deploys
src/worker.js        Workers entry — login · sessions · TOTP · static files
src/api.js           API (shared by local and Workers)
src/core.js          Cloudflare API calls · scope calculation · cache rule
src/ip-api.js        IP Rules API
src/hostnames-api.js Custom Hostnames API
src/redirects-api.js Bulk Redirects API
src/challenge-api.js Challenge check API
src/settings.js      settings schema · validation
src/store-d1.js      D1 storage (app_data · zone_state · change_log)
src/otp.js           per-user TOTP · recovery codes
public/              UI (index · security · challenge · ip · hostnames · redirects · r2 · settings · help)
```

Zero dependencies (the bundled QR generator `src/vendor/qrcode.mjs` is MIT-licensed).

## Feedback

Bugs and suggestions → [Issues](https://github.com/real21c/cloudflare-admin-toolkit/issues).
Other questions → real21c@gmail.com

## License

MIT + Commons Clause — [LICENSE](LICENSE)

- Free to use, modify and share — for yourself or at work
- Selling it, or selling a service built mainly on it, is not allowed
- Keep the copyright notice
