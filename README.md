# Telegram OSINT Bot

A self-hosted Telegram bot (official Bot API, [aiogram 3](https://aiogram.dev)) that
**passively collects intelligence from the chats it lives in** and lets you query it:

- 🔍 **User lookup** — full dossier on any user you've seen: current & historical
  names/usernames, premium status, shared phone, every chat they were seen in with
  activity counts, and a live membership check.
- 📊 **Group / channel analysis** — member counts with growth history, admin list,
  top posters, deleted accounts, recorded message volume.
- 🔗 **Cross-reference engine** — groups two users share, members two chats share,
  **similarity ranking** (shared chats **+ writing style + posting hours**) and
  **connector detection** (accounts bridging the most communities).
- 🧬 **Alt-account detection** — perceptual fingerprints of profile photos,
  compared by Hamming distance, plus a username-variant sweep that checks
  near-handles against Telegram.
- 🕒 **Dossiers & pivoting** — `/timeline` merges name history, sightings, posts
  and cases; `/pivot` walks an identifier graph that investigations build as
  they link Telegram accounts, handles, emails, IPs and wallets.
- 🖼 **Media intelligence** — EXIF (camera, timestamps, software, **GPS**) and a
  photo fingerprint for any photo or file you forward, matched against known
  profile photos.
- 📥 **Public channel reading** — `/posts @channel` imports a public channel's
  latest posts from its web preview: no account, no membership, fully searchable.
- 🔎 **Message search** — substring search over stored message text, per chat or global.
- 🔥 **Activity leaderboard** — who posts the most across all monitored chats.
- 📋 **Digest reports** — `/digest` on demand, plus an optional daily roll-up
  (new users, renames, joins, member-count drift, top posters) delivered to your PM.
- 📤 **CSV export** — users / chats / membership / messages as a file, ready for
  Excel, Python, or graph tools like Gephi.
- 🎯 **OSINT anyone** — live lookup of arbitrary targets outside your chats:
  `/lookup @anyone` resolves any public username (or checks any phone number),
  `/scan @channel` imports an entire public channel's membership into your
  cross-reference graph without anyone joining it. Two tiers: a zero-risk
  public web-preview mode, and full MTProto resolution via your own account.
- 📞 **Phone intelligence** — `/phone <number>`: offline validity, country,
  region, carrier, line type and timezones (libphonenumber), plus a Telegram
  registration check that pulls the linked account's full dossier.
- 📧 **Email intelligence** — `/email <address>`: public Gravatar profile,
  GitHub accounts registered with that address, and breach history via
  Have I Been Pwned (optional API key), with a Telegram-handle cross-check tip.
- 🌐 **Web & network intelligence** — `/ip`, `/domain`, `/btc`, `/eth`,
  `/bin`, `/ddg`: GeoIP/ASN, Shodan exposure (open ports, CVEs), RDAP domain
  registration (registrar, creation date, nameservers), mail hosting via MX,
  Wayback Machine history, urlscan.io public scans, crypto wallet lookups,
  card-BIN issuer data and DuckDuckGo instant answers — all via keyless free
  APIs, with optional AbuseIPDB / VirusTotal / Etherscan enrichment.
- 👁 **Monitoring & alerts** — watch any user or chat; get alerted on profile changes,
  first sightings, joins/leaves/bans, admin changes, member-count drift, and the bot
  losing access.
- ↪️ **Forward trick** — forward the bot any message and it identifies the original
  sender (even if they've never talked to you).

All data lives in a local **SQLite** file. No external services, no logs leaving your machine.

---

## ⚠️ Read this first — ethics & legality

This bot only records **what it can legitimately observe as a normal chat participant**
(messages in chats it's in, public profile changes, membership events it's allowed to see).
That's the same information any human member of those chats sees — but storing and
cross-referencing it at scale is a higher-responsibility activity:

- You are responsible for complying with Telegram's Terms of Service and the laws of
  your jurisdiction (data protection rules such as GDPR can apply to storing personal data).
- Don't use it for harassment, doxxing, or mass profiling of private individuals.
- Be transparent: in communities you don't own, disclose that a bot is logging activity.
- Don't try to bypass Telegram's privacy controls. If a user hides their forwarding
  info, the bot reports "hidden by privacy settings" and that's the end of it.

---

## Setup

Requirements: **Python 3.10+**.

### 1. Create the bot with @BotFather

1. Open [@BotFather](https://t.me/BotFather) on Telegram → `/newbot` → follow prompts →
   you get a **token** like `1234567:AA...`.
2. **Disable privacy mode** (crucial — otherwise the bot only sees commands, not group
   messages): @BotFather → `/setprivacy` → select your bot → **Disable**.

### 2. Configure

```bash
cp .env.example .env
```

Edit `.env`:

| Variable | Meaning |
|---|---|
| `BOT_TOKEN` | The token from @BotFather |
| `ADMIN_IDS` | Comma-separated numeric Telegram user IDs allowed to use commands |
| `ACCESS_MODE` | `private` (only ADMIN_IDS) or `public` (anyone) — default `private` |
| `DB_PATH` | SQLite file — default `osint.db` |
| `STORE_MESSAGE_TEXT` | Keep a truncated copy of message text (powers edit-diffing) |
| `SNAPSHOT_INTERVAL_MIN` | Member-count refresh cadence — default 30 |
| `DIGEST_DAILY_HOUR` | Optional: hour (UTC, 0-23) for a daily 24h digest to each admin's PM — empty = disabled |
| `WIKI_USER_AGENT` | User-Agent for the Wikipedia/Wikidata fallback; Wikimedia rejects requesters with no contactable URL — put your own |

> **Chicken-and-egg on your own ID:** start with `ACCESS_MODE=public`, message the bot
> `/id`, then put your ID into `ADMIN_IDS` and switch to `ACCESS_MODE=private`.
> (Or just ask [@userinfobot](https://t.me/userinfobot).)

### 3. Install & run

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python main.py
```

### 4. Start collecting

- **Groups:** add the bot as **admin**. Admin status is required for Telegram to
  deliver join/leave/ban/admin updates (`chat_member`). With privacy mode disabled
  it also sees all messages.
- **Channels:** bots receive channel posts only as **admin** — add it as admin.
- **PMs:** anyone can message the bot; their profile gets tracked (useful for the
  forward-lookup flow).
- Forward the bot a message from anyone to ingest their profile instantly.

The more chats it lives in, the more powerful the cross-referencing becomes.

---

## Commands

| Command | What it does |
|---|---|
| `/whois <@user \| id \| reply>` | Full dossier: names history, usernames history, chats seen in with activity, live membership check |
| *(forward any message)* | Identifies the original sender (works in PM) |
| `/chatinfo <@chat \| id>` | Live member count, admins, invite link, description + stored stats, member-count history, top posters, deleted accounts. No args = current chat |
| `/groups <user>` | All chats the user was seen in |
| `/common <userA> <userB>` | Monitored chats both users appear in |
| `/overlap <chatA> <chatB>` | Members seen in both chats |
| `/similar <user>` | Users ranked by shared chats, writing style (TF cosine) and posting hours, plus identical-photo matches — associates / possible alts |
| `/connectors` | Accounts seen in the most distinct chats — community bridges |
| `/search [chat] <query>` | Full-text search over stored message text (needs `STORE_MESSAGE_TEXT=true`) **and** imported public channel posts |
| `/active [days]` | Global posting leaderboard, default 7 days |
| `/digest [hours]` | Roll-up: new users, renames, joins, member-count drift, top posters |
| `/export users\|chats\|members\|messages` | CSV file delivered in chat — Excel-ready (UTF-8 BOM) |
| `/timeline <user>` | Chronological dossier: name history, first sightings, stored posts, saved cases |
| `/pivot <target>` | Walk the identifier graph from any known identifier |
| `/media` *(reply to a photo/file)* | EXIF (camera, times, GPS) + perceptual photo fingerprint, matched against known profile photos |
| `/posts <@channel> [pages]` | Import a public channel's latest posts (t.me web preview, no account) |
| `/aliases <username>` | Near-variants of a handle, checked against Telegram previews |
| `/sources` | Provider health: failing / rate-limited vs. genuinely no data |
| `/forget <target>` | Irreversibly erase everything stored for a target |
| `/lookup <@user \| phone \| t.me link>` | **Live lookup of anyone** — resolves arbitrary usernames & phone numbers, shows bio/IDs/photo, saves to DB. Web-preview fallback without an account |
| `/scan <@channel> [limit]` | Imports a public channel/supergroup's participants into the cross-reference graph (MTProto required); a rescan also reports members no longer present |
| `/phone <number>` | Offline carrier/country/line-type intel + optional Numverify live cross-check (`NUMVERIFY_API_KEY`) + Telegram registration check (dossier if registered) |
| `/email <address>` | Gravatar profile, GitHub accounts, MX/mail host, SPF/DMARC, disposable/free-provider detection, optional HIBP breach timeline (`HIBP_API_KEY`) and Hunter.io deliverability verification (`HUNTER_IO_KEY`). Results are saved as a case |
| `/github <username>` | Public GitHub profile, top repos, recent public activity (keyless) |
| `/dns <domain>` | A, AAAA, MX, NS, TXT and CNAME records via dns.google (keyless) |
| `/ip <ip \| domain>` | GeoIP (country/region/city/ASN/ISP), Shodan InternetDB (open ports, hostnames, software, CVEs) + optional AbuseIPDB reputation (`ABUSEIPDB_API_KEY`) and full Shodan host records (`SHODAN_API_KEY`: OS, banners, last scan) |
| `/domain <domain \| URL>` | DNS + GeoIP, RDAP registration (registrar, created/updated/expiry, nameservers, status), mail hosting (MX + provider), Wayback first/latest captures, urlscan.io scan count, optional VirusTotal (`VIRUSTOTAL_API_KEY`) |
| `/btc <address>` | Balance, total received/sent, tx count (blockchain.info, keyless) + one-hop counterparties and activity window (mempool.space) |
| `/eth <0x-address>` | Balance + outgoing tx count via public RPC; first/last activity via Etherscan (`ETHERSCAN_API_KEY`). BTC/ETH also show USD value via CoinGecko |
| `/bin <6-8 digits>` | Card issuer bank, scheme, country (binlist.net, keyless) |
| `/ddg <query>` | DuckDuckGo instant answers, with a Wikipedia/Wikidata fallback (summary + verified official profile links) |
| `/watch <target>` | Watch a user or chat; alerts go to the chat where you ran the command (run it in PM for DM alerts) |
| `/unwatch <target>` | Stop watching |
| `/watches` | List your watches |
| `/id` | Chat / replied-user / your IDs |
| `/stats` | Everything collected so far |

**Watch triggers:**

- *User:* name/@username change, first sighting in a monitored chat,
  join/leave/ban/admin transitions in monitored chats.
- *Chat:* member-count changes (per snapshot interval), title/@username change,
  admins added/removed, bot losing access.

---

## OSINT anyone: live lookups & external scanning

The Bot API only lets a bot see people it has *met* — that's Telegram's design.
"OSINT anyone" needs a second, optional layer, and this bot has both tiers:

1. **Public web previews (default, zero risk).** `/lookup @anyone` and live
   `/whois @anyone` scrape the public `t.me/<username>` preview page:
   display name, kind (user/channel/group), bio/description, member counts,
   photo. No account required, nothing to log in to.
2. **MTProto resolution (full power).** Connect your own Telegram account and
   the same commands resolve targets through Telegram's native API:
   real user IDs, bios, premium status, last-seen hints, profile photos,
   **phone-number registration checks** (`/lookup +1555…`), and
   `/scan <@channel> [limit]` pulls up to 10,000 participants of any public
   channel/supergroup into the database — instantly cross-referenceable via
   `/common`, `/overlap`, `/similar` and watchable via `/watch`.

**Enabling the MTProto tier (2 minutes):**

1. Open https://my.telegram.org → *API development tools* → create any app.
2. Put the resulting `TG_API_ID` and `TG_API_HASH` into `.env`.
3. Run once, in a real terminal (it prompts for your phone, the login code
   Telegram sends you, and your 2FA password if set):
   ```bash
   python scripts/mtproto_login.py
   ```
4. Restart the bot. Done — the session file is reused silently from then on.

> ⚠️ **Honest warning:** automating a personal Telegram account is against
> Telegram's Terms of Service. Light, read-only usage is the norm across the
> OSINT/security-research community and is rarely sanctioned, but the account
> risk is yours. Keep limits modest (`/scan` defaults to 500), and the
> `mtproto.session` file grants full access to your account — it is
> gitignored, and you should never copy it anywhere untrusted.

Everything resolved is upserted into the same SQLite database: a user found via
`/lookup` today accumulates a dossier from `/scan`s and monitored chats
tomorrow.

## Correlation: timelines, alt accounts and the identifier graph

These commands turn stored rows into leads. All of them are explicit about
confidence — they produce leads, not verdicts.

- **`/similar <user>`** blends three independent signals: Jaccard over shared
  chats (40%), TF cosine over stored message text (40%) and overlap of posting
  hours (20%); weights renormalise when a signal has no data. Profile photos
  fingerprinted by `/lookup` (MTProto) or `/media` are listed separately with
  their Hamming distance — a reused avatar is one of the strongest alt-account
  signals there is.
- **`/timeline <user>`** merges name/username history, first sightings per
  chat, stored posts and saved cases into one chronology. Bare handles work,
  and if the user is not in the database the command falls back to saved cases.
- **`/pivot <target>`** walks the identifier graph. Every `/investigate` writes
  its findings into `entities` + `entity_edges` (Telegram account, GitHub
  handles, Gravatar profile, resolved IP, plus a deliberately weak local-part
  guess for emails), so you can start from an email and reach the Telegram
  account it links to.
- **`/graph stats`** analyses the membership graph in-chat: connected
  components, degree hubs, betweenness brokers (graphs ≤ 400 nodes) and Louvain
  communities (≤ 3,000). `/graph` still exports GEXF for Gephi.

## Reading public channels without an account

`/posts @channel [pages]` reads `https://t.me/s/<handle>` — the HTML preview a
browser sees — and stores up to 200 posts (20 per page). No account, no
membership, no ToS exposure: the zero-risk half of channel coverage,
complementing `/scan` (MTProto) and admin-side channel posts. Imported posts
are searchable with `/search`, which reports them separately from
monitored-chat messages.

## Media intelligence (`/media`)

Reply to a photo or file with `/media`. Locally, using Pillow:

- **EXIF** — camera make/model, software, timestamps and **GPS coordinates**
  with an OpenStreetMap link. Messaging apps often strip it; when it survives,
  it is usually the most valuable fact in the file.
- **Fingerprint** — a 64-bit dHash stored for the sender and compared with every
  known profile photo; distance ≤ 10 is surfaced as a match.

Photos resolved through MTProto are fingerprinted automatically, so `/similar`
and `/media` can connect accounts that reused an avatar.

## Contact intelligence: phone & email

- **`/phone +15551234567`** — no API keys needed. libphonenumber (offline)
  reports validity, country, geographic region, carrier, line type and
  timezones; the MTProto layer then checks whether the number is registered on
  Telegram — if it is, you get the linked account's full dossier, saved to DB.
- **`/email someone@example.com`** — free public sources only:
  - **Gravatar** — public profile (name, bio, location, avatar) if one exists
  - **GitHub** — accounts with that address set as their public email
  - **Mail hosting** — the domain's MX records (Google Workspace, Microsoft
    365, Proton, …), or a clear "no MX — this address cannot receive mail"
  - **Have I Been Pwned** — breach history as a date-sorted timeline with
    leaked data classes, if you add your own API key (`HIBP_API_KEY` in `.env`,
    from haveibeenpwned.com/API/Key). Password exposure is flagged. Without a
    key the check is skipped with a note; a failed call is reported as a
    failure, not as a missing key.
  - a tip to cross-check the email's local part as a Telegram handle.

What this deliberately does *not* do: WhatsApp/Signal "registration ping"
checks and similar tricks that abuse other platforms' signup flows. They're
unreliable, against those platforms' terms, and can flag the probed number.

## Web & network intelligence

Based on the classic "ALL APIs for OSINT" catalog, filtered to services that
are actually alive and work without paid keys (each was probe-verified before
integration):

| Command | Providers (keyless unless noted) |
|---|---|
| `/ip 8.8.8.8` | ipwho.is (GeoIP + ASN) · internetdb.shodan.io (ports/CVEs) · AbuseIPDB* · Shodan full host* |
| `/domain example.com` | DNS · rdap.org (registration) · dns.google DoH (MX) · archive.org CDX (Wayback) · urlscan.io · VirusTotal* |
| `/btc 1A1zP...` | blockchain.info · mempool.space (fallback) |
| `/eth 0xd8dA...` | publicnode.com RPC · Etherscan* |
| `/bin 457173` | binlist.net |
| `/ddg <query>` | DuckDuckGo Instant Answers |
| `/email a@b.com` | Gravatar · GitHub · dns.google (MX/provider, SPF, DMARC) · disposable/free-provider blocklist · HIBP* · Hunter.io verifier* |
| `/phone +1...` | libphonenumber (offline) · Numverify* · Telegram registration check |

\* optional keys: `ABUSEIPDB_API_KEY`, `VIRUSTOTAL_API_KEY`,
`ETHERSCAN_API_KEY`, `SHODAN_API_KEY`, `HUNTER_IO_KEY`, `NUMVERIFY_API_KEY`
in `.env` — without them those lines simply say "not enabled" (or are omitted).

## Running as a service

The bot runs under systemd (user service) so it restarts after crashes and
survives logouts and reboots (linger is enabled):

```bash
cp deploy/osint-bot.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now osint-bot.service

systemctl --user status osint-bot.service     # state
tail -f logs/bot.log                          # live log (rotated, 5 MB x 5)
systemctl --user restart osint-bot.service    # after editing .env or code
```

Dependencies are pinned for reproducibility in `requirements.lock.txt`.

### Docker (alternative to systemd)

A `Dockerfile` + `docker-compose.yml` build the same pinned environment
(Python 3.14-slim, non-root user, Sherlock in `/app/.venv` exactly where
`services/tooling.py` expects it):

```bash
cp .env.example .env        # fill BOT_TOKEN + ADMIN_IDS first
docker compose up -d --build
docker compose logs -f      # live log
```

State stays on host mounts, never in the image: `./data` holds the SQLite DB
and the MTProto session (`DB_PATH=data/osint.db`, `TG_SESSION=data/mtproto`),
`./logs` holds the rotated log. `.env` is read at runtime via `env_file` and
is excluded from the image by `.dockerignore` — secrets are never baked in.

Optional extras:

```bash
# theHarvester in its own venv inside the image (for /harvest)
docker build --build-arg WITH_HARVESTER=true -t osint-bot .

# one-time MTProto login (enables /lookup & /scan on arbitrary targets)
docker compose run --rm osint-bot /app/.venv/bin/python scripts/mtproto_login.py
```

## Governance and safety

Sensitive commands (`lookup`, `scan`, `phone`, `email`, `whois` on live targets,
`sherlock`, `aliases`, `harvest`, `investigate`, `recheck`, `graph`, `export`)
are gated:

1. **Purpose.** Run `/purpose <reason>` first. It is valid for `PURPOSE_TTL_HOURS`
   and is attached to every audit entry while active.
2. **Do-not-target list.** `/dnt add <target> [note]` makes sensitive commands
   refuse that identifier. Identifiers are normalized, so `@Durov` and `durov` match.
3. **Rate limits.** `GUARD_SENSITIVE_PER_HOUR` for all sensitive commands and
   `GUARD_PHONE_PER_HOUR` for contact imports (`/phone`, and `/lookup` with a `+number`).

Every command you send is written to the `audit_log` table before it runs,
including refused ones. `/audit` shows your own history. Rows are kept for
`AUDIT_RETENTION_DAYS`.

Stored message text is purged after `RETENTION_DAYS` (default 90). Set it to `0`
to keep text indefinitely.

**Erasure.** `/forget <@user | id | +phone | email | domain>` deletes the
profile, name history, sightings, messages, photo fingerprint, watches,
re-checks, cases and graph links for that identifier and reports how many rows
went. Irreversible — and it cannot reach copies you exported or backed up;
delete those yourself.

**Not done:** the database is not encrypted at rest. Use full-disk encryption
(LUKS, or FileVault/BitLocker) instead.

## Long-running work and investigations

- **Background jobs.** `/scan`, `/sherlock`, `/harvest`, `/investigate` and the
  first `/recheck` sweep queue as jobs. `/jobs` lists yours, `/cancel <id>` stops one.
  At most two run at once. The queue lives in memory, so a restart drops queued
  jobs, though results already delivered stay in chat.
- **`/investigate <target>`** detects the target type (username, phone, email,
  domain, IP, BTC, ETH), runs the matching checks, and saves the report as a
  case together with structured findings and a SHA-256 of the report. Username
  targets also get GitHub, Sherlock, Maigret and alias checks; email targets
  reuse `/email` plus Holehe and HIBP, then one capped pivot round on newly
  found emails and handles. Reports open with key findings (with confidence)
  and a source-status line. `/case <id>` reopens a case and diffs the findings
  against the previous case for the same target, so repeat investigations show
  what actually changed. `/case share <id>` publishes a case to `/cases` for
  the other operators; `/case unshare <id>` makes it private again. Read-only
  by design: only the author can share or unshare, and shared cases are marked 🤝.
- **`/recheck add <target>`** works for usernames (Sherlock diff) and for
  infrastructure — domains, IPs, emails and phones. Infrastructure snapshots
  (RDAP registrar/nameservers, MX provider, Shodan ports/CVEs, Wayback capture,
  SPF/DMARC, Gravatar/GitHub) are diffed every `RECHECK_HOURS` and changes are
  posted to the chat where the watch was added.
- **`/graph`** exports users, chats and memberships as GEXF for Gephi;
  `/graph stats` analyses the same graph in-chat.

Read-only lookups are cached in memory (1 hour for most, 15 minutes for urlscan,
1 day for BIN). All outbound HTTP shares one connection pool with per-host
throttling, one retry on 429/5xx (honouring `Retry-After`) and health
accounting — `/sources` shows which providers are failing right now, so a red
line is never mistaken for a negative finding.

## Optional API keys

Run `/keys` in the bot for a **live status board** with clickable signup links.
Everything works without any of these; each key just adds an enrichment line:

| Key | Unlocks | Signup link | Cost |
|---|---|---|---|
| `HIBP_API_KEY` | breach checks in `/email` | <https://haveibeenpwned.com/API/Key> | low-cost subscription (~US$3.50/mo) |
| `ABUSEIPDB_API_KEY` | IP reputation in `/ip` | <https://www.abuseipdb.com/account/api> | free (1,000 checks/day) |
| `VIRUSTOTAL_API_KEY` | domain reputation in `/domain` | <https://www.virustotal.com/gui/my-apikey> | free (500 lookups/day) |
| `ETHERSCAN_API_KEY` | wallet activity dates in `/eth` | <https://etherscan.io/myapikey> | free tier |
| `SHODAN_API_KEY` | full host records in `/ip` (OS, banners, last scan) | <https://account.shodan.io/> | paid membership (~US$69 one-time); InternetDB stays keyless |
| `HUNTER_IO_KEY` | deliverability verification in `/email` | <https://hunter.io/api-keys> | free tier (50 verifications/mo) |
| `NUMVERIFY_API_KEY` | live carrier/line-type cross-check in `/phone` | <https://numverify.com/product> | free tier (100 requests/mo, HTTP only) |

Paste the key(s) into `.env` and restart the bot. Every "not enabled" message
the bot prints also carries the direct signup link for that key.

**Catalog entries deliberately skipped:**
- *Dead or unreachable:* BGPView, VATComply, DarkSearch.io
- *Keyless access removed since the list was written:* DomainsDB (now requires
  a key), Blockchair (blacklists anonymous IPs — the public Ethereum RPC
  covers `/eth` instead)
- *Paid & privacy-invasive:* GetContact (crowd-sourced reverse phone book),
  search4faces (facial recognition of strangers), leak-scrapers beyond HIBP
  (Have I Been Pwned is the reputable breach source and already integrated)
- *Out of scope for a people-focused bot:* flight trackers, packet analysis,
  social-media APIs that require per-platform OAuth apps

## External OSINT tools: Sherlock, theHarvester, Holehe & Maigret (and SpiderFoot)

Four industry-standard recon tools are wired in as bot commands, running as
subprocesses with hard timeouts:

- **`/sherlock <username> [sites…]`** — sweeps ~400 social networks in about a
  minute (full sweep timed at 60s). Results arrive as a text file; site filters
  narrow it (`/sherlock durov github telegram`). These are existence checks —
  some false positives are normal.
- **`/harvest <domain> [sources]`** — theHarvester 5.0 domain recon: emails,
  subdomains, IPs and people from public sources. Default sources are the
  keyless set (`crtsh, dnsdumpster, duckduckgo, hackertarget, otx, rapiddns,
  urlscan`); pass your own list to override.
- **`/holehe <email>`** — public registration checks across 117 sites, usually
  a couple of seconds. Runs with `-NP`, so it never attempts password recovery.
  No hit is not proof of absence: some sites rate-limit these checks.
- **`/maigret <username> [top_sites]`** — Maigret username dossier across the
  top 100 sites by default (up to 500). Profile extraction is enabled so names,
  locations and linked handles can be surfaced as unverified leads. Claimed
  profiles are leads, not proof of a common owner.

Installation layout (already done on this machine; reproduced by):

```bash
# Sherlock lives in the bot's venv (pinned in requirements.txt)
.venv/bin/pip install sherlock-project

# theHarvester gets its own venv — its hard-pinned dependencies
# (aiohttp==3.14.4 etc.) would conflict with the bot's.
git clone https://github.com/laramies/theHarvester tools/theHarvester
python3 -m venv tools/.venv-h
tools/.venv-h/bin/pip install ./tools/theHarvester

# Holehe and Maigret also get isolated venvs to protect the bot's dependencies.
python3 -m venv tools/.venv-holehe
tools/.venv-holehe/bin/pip install holehe
python3 -m venv tools/.venv-maigret
tools/.venv-maigret/bin/pip install maigret
```

`tools/` is gitignored — treat it as an external dependency, reinstall with
the commands above.

**SpiderFoot — status: not integrated, and here's the honest reason.** Its
pinned dependencies are stuck in 2021 (`cryptography<4`, `networkx<2.7`,
`pyOpenSSL<22`) and cannot build on Python 3.14 (verified — the install fails
in `Getting requirements to build wheel`), and it isn't on PyPI. The practical
path if you want it:

```bash
# SpiderFoot ships an official docker-compose (already cloned at tools/spiderfoot)
cd tools/spiderfoot && docker compose up -d   # web UI + REST API on :5001
```

Its REST API can then be wired to a future `/sf` command the same way
`/lookup` drives Telethon — say the word once you have Docker running it.

## Tests

A stdlib `unittest` suite covers the DB layer, resolver, intel
queries, digest builder, module wiring, media/exif parsing, public-post
parsing, similarity scoring, entity graph, erasure, timelines, infrastructure
diffs and graph analytics:

```bash
.venv/bin/python -m unittest discover
```

## How it works

```
Telegram updates ──> CollectorMiddleware (runs for EVERY update)
                      │  upserts users/chats, records sightings, message metadata,
                      │  forward origins, profile-name history, fires watch alerts
                      ▼
                 SQLite (users, user_names, chats, chat_members, messages,
                         chat_counts, watches)
                      ▲                                   │
   Snapshot loop ─────┘ (member counts, chat info drift)  ▼
                                              aiogram command handlers
                                              /whois /chatinfo /common /overlap /watch
```

- **Sightings, not member lists:** the Bot API cannot enumerate a chat's members.
  The bot knows everyone it has *observed* (posters, joiners, repliers, forwarded
  senders). In an active chat this converges to the active core of the group —
  which is usually exactly the population OSINT cares about.
- **Profile history:** every message carries the sender's current name/username.
  When they change, the old value is preserved with a timestamp → the classic
  "same person, new alias" trail.
- **Flood guard:** alerts to one destination chat are capped at 10/minute.

## Limitations (Bot API — by design)

- Can't see chats the bot hasn't been added to. No scraping of arbitrary groups.
- No full member-list dumps (see sightings above).
- Message **deletions** are not delivered to bots — edits are tracked, deletions aren't.
- Username resolution works against the bot's own database — **except** that
  `/lookup`, `/scan` and `/whois @anyone` resolve live via the MTProto layer
  (or the shallow web-preview fallback). Bots cannot resolve arbitrary
  usernames through the Bot API alone; that's what the MTProto tier is for.
- `chat_member` updates require the bot to be **admin** in that chat.

If you later need deeper access (full member lists, arbitrary username resolution,
deletion tracking), that's MTProto territory — a separate Telethon/Pyrogram collector
could feed the same SQLite schema. Be aware automated user accounts violate Telegram's
ToS and risk account bans, which is why this project sticks to the official Bot API.

## Project layout

```
main.py                  entry point: wiring, polling, snapshot + digest loops
config.py                .env-driven configuration
db.py                    SQLite schema + all queries
collectors/middleware.py passive ingest of every update
collectors/snapshot.py   periodic member-count/chat refresh
services/alerts.py       watch alert delivery + flood guard
services/digest.py       /digest roll-ups + daily digest scheduling
services/mtproto.py      user-account layer: resolve anyone, scan channels
services/lookup.py       live-lookup orchestration + HTML cards
services/web_preview.py  zero-risk t.me public preview scraping
services/contact_intel.py phone metadata + Gravatar/GitHub/HIBP checks
services/web_intel.py    GeoIP / Shodan / RDAP / DNS / Wayback / urlscan / crypto / BIN / DDG
services/httpc.py        shared session + per-host throttling, retries, health
services/sources.py      provider health registry behind /sources
services/media_intel.py  dHash photo fingerprints + EXIF/GPS extraction
services/public_posts.py t.me/s public channel reader (no account)
services/similarity.py   TF cosine + posting-hour overlap scoring
services/aliases.py      handle-permutation sweep
services/knowledge.py    Wikipedia/Wikidata fallback with verified profile links
services/entities.py     identifier graph: nodes, evidence-backed edges, BFS
services/infra.py        infrastructure snapshot/diff + scheduled watch loop
services/graph.py        membership graph: GEXF export + network analytics
handlers/                basic, whois, chatinfo, xref, intel, lookup, contacts,
                         webintel, tools, governance, investigate, recheck, watch,
                         fallback
scripts/                 mtproto_login.py — one-time account login
utils/fmt.py             HTML/time formatting helpers
utils/parse.py           lookup argument classification
utils/resolve.py         @username / id / reply → known target
tests/                   unittest suite (run: python -m unittest discover)
```

## Ideas for further extension

- **OCR for media.** `/media` extracts EXIF and a fingerprint; text recognition
  (tesseract or a local model) would make screenshots and scanned documents
  searchable like messages.
- **Per-target retention.** `/forget` is explicit erasure; a policy that ages
  out non-watched users after N days (and keeps the ones you watch) would fit
  larger deployments.
- **Read-only web dashboard.** FastAPI + HTMX over the same SQLite file, with
  the entity graph and timelines pre-rendered for reading rather than typing.
- **Case workflow.** Cases can be shared between operators, but not assigned or
  annotated; assignment, comments and an open/closed status would finish the
  multi-operator story.

## Built with AI

This project was built with help from AI coding tools:

- **Kilo Code** (free tier). On the free tier, Kilo Code automatically picked the underlying models, so specific model names were not chosen by the author or recorded.
- **Freebuff** (Freebuff Desktop)
