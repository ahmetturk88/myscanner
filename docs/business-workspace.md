# MyScanner İşletme (Business): stage 1, foundations

Website only. Nothing in the mobile app links to it or sells it (Google Play requires Play Billing for
in-app digital subscriptions, so the business plan is sold on the website only).

## What this stage adds
- **Public page** `/isletme` (Turkish by default, `?lang=en`; `/business` redirects to it): the plan, the
  planned price (≈ $25/month, free during the pilot, no payment), honest limits, FAQ, and a
  **pre-registration form** (work email, optional website, business type, explicit consent). A hidden
  honeypot field drops bots; each email is kept once. The visit source (`utm_source`/`ref`/referrer)
  is stored with the lead.
- **Admin view** `/admin/business-leads`: pre-registrations by business type and the latest 50.
- **Workspace** `/isletme/panel` (login required, `Cache-Control: private, no-store`, `noindex`): open to
  every account with a verified email (free early access, self-serve since 2026-11-26) and to
  administrators. A workspace is created on first visit (one per account). When a domain is verified
  for the first time, administrators who linked Telegram get a short notice (`business_admin_notice`).
- **Domain ownership proof**: add up to 3 domains (pilot limit); each gets a random 128-bit token.
  The owner adds `TXT _myscanner.<domain> = myscanner-business=<token>`. Verification reads that exact
  name (2 s timeout, 4 s lifetime, at most 32 values of 256 bytes) and compares in constant time.
  NXDOMAIN or a missing value is "not found yet"; any other DNS error never verifies. Limits:
  20 additions/hour, 20 checks/hour and 5/minute per account (database-backed).
- Domains are always looked up through the owner's workspace: another account, including an
  administrator, gets 404 for someone else's domain. All changes are CSRF-protected POSTs.

## Configuration
No allow-list: `BUSINESS_PILOT_EMAILS` is no longer read. Safety comes from the DNS ownership proof,
the limits (3 domains, 5 people per workspace) and the rate limits below.

## Data and privacy
New tables (migration `b7e2c4a9d1f6`): `business_workspace`, `business_domain`, `business_lead`.
A lead holds the email, optional website, business type, language and visit source. The privacy
policy gets a website-only section for this before the pilot invites anyone (deliberately not changed
while the Play production review is open).

## Brand fingerprint

`/isletme/panel/marka` holds four kinds of facts about the company (up to 10 of each), entered by the workspace
owner; teammates can read them but not change them.

- **Brand names** and their spellings. Each becomes a look-alike label (`Mağazam Home` → `magazamhome`). The daily
  look-alike watch of the workspace's first verified domain also checks every approved name (the name under
  other endings, its typos, name + scam word) and searches certificates for it; the public domain tool's early
  warning matches them too. A new name stays `pending` until an administrator approves it at
  `/admin/business-brands`, because an approved name shows the owner the look-alike names of that brand.
- **Other official domains.** A look-alike name that matches one is recorded as the owner's (`mine`) and raises
  no alert; listing one also claims an open record of that name.
- **Customer-service numbers** (phone or WhatsApp), normalized to `+90…` (Turkish `444` numbers kept as written).
- **Official social accounts** (Instagram, Facebook, TikTok, X, YouTube, LinkedIn, Telegram), stored as handles.

Numbers and accounts are kept for the customer check page (`services.business_brand.official`). Deleting the
account deletes the fingerprint.

## Incident center

`/isletme/panel/olaylar` follows one imitation at a time until it is gone: a fake website (opened from the
look-alike list with "Olay aç", or any address the owner pastes) or a fake social account. Six steps:

1. **Found.** Needs a verified domain; the company's own and official domains and accounts are refused; up to 30
   open incidents.
2. **Evidence.** A worker task (`business_incident_evidence`) reads DNS, registration, the registrar's and the
   host's abuse contacts (RDAP), the threat lists and the page title, and keeps a picture of the page taken by the
   isolated preview browser (url.vet; an adult page's picture is dropped). Pictures live in
   `SCREENSHOT_DIR/incidents/`, outside the 30-day preview clean-up, and are served only to the workspace.
   Social accounts are never fetched: the owner's link is the evidence.
3. **Confirmed.** The owner confirms it is fake before the reports are shown (or closes it as a false alarm).
4. **Reported.** The look-alike takedown texts (registrar, host, Cloudflare, USOM, Google), or for an account the
   platform's in-app report steps and a description. The owner sends them; we never send in their name.
5. **Followed.** `business_incident_due` (hourly, each incident about daily): resolves and answers? which lists?
6. **Closed** after 7 days offline, then watched for 30 days; if it answers again the incident reopens with an
   instant alert (`incident_returned`). Accounts are closed by the owner.

Each incident has an evidence file (PDF, TR/EN). Deleting the account deletes incidents and pictures.

## Next stages
2. Monitoring engine (scheduled SSL/domain expiry, blocklists, DNS/SPF/DMARC changes, weekly site posture).
3. Alerts (email, severity, dedupe, digest). 4. Look-alike / impersonation watch. 5. Monthly PDF, team members (all done, see below).

# Stage 2: monitoring engine

Every verified domain is checked about once a day. The `business-monitor-due` beat entry runs every 15 minutes
on the `bulk` queue (its own worker, so customer scans are never delayed) and picks up to 25 verified domains whose
last run is older than 23.5 hours, never-run ones first. The owner can also press "Check now" (5 per account per day,
queued as `business_check_now`).

| Check | Source | ok / warn / bad |
|---|---|---|
| Ownership | our TXT record | present / missing (3 runs in a row → monitoring pauses, proof needed again) |
| SSL | one verified TLS handshake (`ssl_analyzer`) | valid / < 14 days / invalid or < 7 days |
| Domain expiry | registry RDAP (`domain_analyzer`) | / < 30 days / < 7 days |
| DNS | A, AAAA, MX, NS | has an address / — / no address |
| Email protection | SPF and DMARC (`site_posture.mail_security`) | DMARC quarantine/reject / weak / neither |
| Blocklists | the email check's DNSBLs on the site's first IPv4 | not listed (also when only some lists answered: Spamhaus refuses public resolvers; the row says how many answered) / — / listed |
| Threat lists | Google Web Risk, URLhaus (keys mounted in bulk-worker by `compose.urlvet.yml`) | not listed / — / listed |

A check that cannot run is `na`, never `ok`. The score is 100 minus fixed deductions for warn/bad states and is
withheld when fewer than three checks answered. Each run is stored as a `business_snapshot`; comparing it with the
previous one creates `business_event` rows: new problems, fixes, a renewed certificate, changed A/AAAA/MX/NS records,
changed SPF/DMARC, a registrar change, missing ownership proof. Events keep a code and parameters; the workspace
renders them in Turkish or English. `notified_at` is for stage 3 (alerts).

Licensing note: URLhaus and the Spamhaus DNSBL are used as on the rest of the site. abuse.ch confirmed in writing that
the free use is fine while the service is free; before charging for this plan both need commercial terms (Spamhaus),
or these sources are switched off for paying workspaces (`MYSCANNER_DISABLED_SOURCES`).

Migration `c3f9a2e6b8d4` adds the two tables and three columns on `business_domain`.

# Stage 3: alerts and the weekly site inspection

**Alerts** (`services/business_alerts.py`) go only to the workspace owner's verified email, in the workspace's
language (`alert_lang`), and each event is emailed once (`notified_at`; a failed send leaves it pending).
- **Instant** (`instant_alerts`, on by default): right after the run that found them, every `bad` event and the
  quiet changes attackers cause: changed DNS records, registrar or SPF/DMARC, a missing ownership record.
- **Daily digest** (`daily_digest`, on by default): everything not sent yet from the last 7 days, at most once per
  23 hours and only between 09:00 and 21:00 Türkiye time; no email when nothing happened. Beat:
  `business-send-digests` every 30 minutes.
- Every value in the HTML email is escaped; the email links to the workspace.

**Weekly site inspection**: `business-weekly-due` (hourly, at most 3 domains per run, bulk queue) runs the public,
passive website check (the same as /site-scanner, without the provider or discovery options) for verified domains
whose last inspection is older than 7 days. New warning reasons become `site_issue` events, resolved ones
`site_issue_fixed`. Titles are stored in English and translated with the site's report catalog when shown.

Migration `d5a1c7e3f9b2` adds `alert_lang`, `instant_alerts`, `daily_digest`, `last_digest_at` to `business_workspace`.
The workspace has an alert settings card (CSRF-protected POST `/isletme/panel/settings`).

# Stage 4: look-alike (impersonation) watch

`services/business_lookalike.py`, beat `business-lookalike-due` (hourly, at most 5 domains per run, each domain about
once a day, bulk queue).
- **Generated candidates** (about 400 for a typical name): the same name under other endings (.com, .net, .com.tr,
  .shop, .xyz…), typos of the name (missing, doubled, swapped or neighbouring-key letters, inserted hyphen, look-alike
  digits such as 0/o, 1/l, rn/m), and the name joined with words scams use (giris, odeme, destek, kampanya, login…).
  Each run resolves the next 120 in DNS (8 in parallel, 3 s budget each), so the whole list is covered every few days.
- **Certificate Transparency** (crt.sh, `%name%`, bounded to 4 MB and 3000 rows): registrable names whose name carries
  the brand, also written with look-alike letters. Switched off with the existing `crtsh` source switch.
- A name that resolves is recorded once (`business_lookalike`). Its home page is read once through the public-network
  session (1 MB, nothing submitted): **high** risk when it shows the brand or asks for a password or card, **medium**
  when it is a live site, **low** when it only exists in DNS. A recorded name that later goes live is read again.
- DNS errors and an unavailable certificate index conclude nothing. New names (`lookalike_found`) and names that go
  live (`lookalike_live`) are events and **instant alerts**. The workspace lists open names as plain text (never as
  links), with the page title, a "dismiss" button (workspace-scoped, 404 otherwise) and response steps (warn
  customers, report to USOM, abuse report to the registrar, trademark advice).

Migration `e8b4d2f6a1c9`: `business_lookalike`, and `lookalike_at` / `lookalike_cursor` on `business_domain`.

# Stage 5: team members and the monthly report

**Team** (`business_member`): the owner invites up to 4 colleagues by email (five people in all). The invitation email
links to `/isletme/davet/<token>` (random 256-bit token, `no-store`, `no-referrer`). It is accepted only while signed in
with the **same, verified** email address; any other account gets 403, an unknown token 404. Members do not need to be
pilot accounts.
- Roles: the owner changes everything; members see the workspace, press "check now" and download the report. Every
  changing route (domains, settings, dismiss, team) answers 403 to a member. Removing a member ends their access at once.
- Alerts (instant, digest, monthly) go to the owner and to accepted members whose alerts are on, verified addresses only,
  each address once.
- Limits: 20 invitations per owner per day; re-inviting a pending address re-sends the same invitation.

**Monthly PDF** (`services/business_report.py`, GET `/isletme/panel/report.pdf`, 10 per account per hour, `?lang=tr|en`):
the last 30 days from stored data only (nothing is scanned): average status, number of changes, open look-alikes, a
"what to do" list built from current warnings/problems and high-risk look-alikes, then per verified domain the current
checks, the status week by week, the changes and the open look-alikes, and how to read the report.

**Monthly email**: beat `business-monthly-reports` (hourly, bulk queue) on days 1–3 of the month, 09:00–21:00 Türkiye
time, once a month per workspace (`last_report_month`): a short note with a link to the workspace (no attachment, so no
report data travels by email). Workspaces without a verified domain are skipped for that month.

Migration `f2c6e9a4b7d1`: `business_member`, and `last_report_month` on `business_workspace`.

**Telling your own names from imitations** (migration `a4d9c3e7f1b5`): each recorded look-alike also gets public facts,
read from DNS and RDAP (the site is never opened), at most 12 lookups per run, new names first, older names later:
- a hint when it shares **all** name servers, an IP address or a mail server with the watched domain: shown as "might be
  yours: … A hint, not proof" (customers of the same provider can share them);
- the registration date and registrar; a name registered in the last 30 days moves up one risk step;
- the owner can press **This is mine** (status `mine`): no more alerts, listed separately as "marked as yours";
- a "Is this name mine?" help list (check the registrar's domain list, ask the agency, then dismiss or follow the
  fake-site steps).
- In alert emails and the monthly PDF, look-alike names are written defanged (`magazam-giris[.]com`): mail apps and PDF
  viewers turn bare domain names into links, and an imitation must never become a clickable link from us.

# Business+ 1: uptime (availability) monitoring

`services/business_uptime.py`, beat `business-uptime-due` every 5 minutes (bulk queue, `expires` 280 s so a busy worker
never builds a backlog). Each run fetches the home page of every verified domain once through the public-network
session (HTTPS; plain HTTP only when HTTPS cannot connect; at most 64 KB read; nothing submitted).
- Down = timeout, refused/broken connection or a 5xx answer; any other answer (also a firewall's 4xx) means up.
- Two failures in a row open an outage (`site_down`, bad); the first success after it closes it (`site_up`, with the
  minutes). Both are instant alerts. A single slow answer never alerts.
- A control address (Google / Cloudflare) is asked first; when even that fails, our own network is down and the run
  concludes nothing.
- Daily counts (`business_uptime_day`: checks, answers, total response time) give the 30-day percentage and average
  response time shown in the workspace and the monthly PDF (below 99% it becomes a to-do item).
- The bulk worker runs one task at a time: during a long look-alike or weekly run, uptime checks wait (the outage is
  still detected, a few minutes later).

Migration `c7e1f4a8b2d6`: uptime columns on `business_domain`, table `business_uptime_day`.

# Business+ 2: Telegram alerts

`services/business_telegram.py`. Instant alerts (the same ones as the instant email) also go to Telegram for people
who linked a chat; digests and the monthly report stay in email.
- **Linking without a phone number**: "Link Telegram" (owner or member, 10 per hour) creates a one-time code valid
  for 15 minutes and opens `t.me/<bot>?start=<code>`. Pressing Start links that private chat. Groups and channels are
  never linked. `/stop` in the bot or "Unlink" in the workspace removes it.
- **Nothing listens on our site**: beat `business-telegram-poll` (every 60 s, bulk queue) reads new messages with
  `getUpdates`; the update offset is kept in `business_setting`.
- **Recipients**: the owner and accepted members with alerts on, verified accounts only, each chat once.
  Look-alike names are defanged and link previews are off.
- **Secret**: the bot token is only in the bulk worker (`TELEGRAM_BOT_TOKEN_FILE`), never logged (errors are logged
  without request details). The public bot name (`TELEGRAM_BOT_USERNAME`) shows the card in the workspace.

Setup on the server (once):
1. In Telegram, talk to @BotFather: `/newbot`, choose a name ending in `bot`.
2. `python3 scripts/init_vps_stack.py` (creates the empty secret file; existing secrets are kept).
3. `python3 scripts/configure_telegram.py` (hidden prompt; prints only the bot's public name).
4. Add `TELEGRAM_BOT_USERNAME=<name>` to `.env.vps.rehearsal`, then `dc up -d web bulk-worker`.

Migration `d3a8f6b1c9e2`: `business_chat`, `business_setting`.

# Business+ 3: takedown assistant

`services/business_takedown.py`, page `/isletme/panel/lookalikes/<id>/takedown` ("Report" on each look-alike; owner and
members may open it, 30 per hour; `no-store`, `no-referrer`).
- Evidence: registration date, first seen, registrar, hosting IP and network owner, page title, risk. The abuse
  contacts of the registrar and of the hosting network come from public RDAP (`rdap.org`, followed to the registry);
  read at most once a day per name. The fake site itself is never opened here.
- Ready-to-send reports, most direct first: email to the registrar's abuse desk, email to the hosting provider's
  abuse desk, Cloudflare's abuse form (when the name is on Cloudflare), USOM, Google Safe Browsing. Emails open in the
  owner's own mail app (`mailto:`); MyScanner never sends reports in the customer's name. Texts are in English for
  international desks and Turkish for USOM, with every address defanged (`hxxps://name[.]com/`). The plain address is
  shown only in a read-only field for pasting into forms, never as a link.
- "I reported it" (owner) stores the date; the daily look-alike watch sends `lookalike_gone` when the name disappears
  from DNS (any open name, reported or not).
- The styled confirmation dialog is shared by all business pages (`templates/_business_confirm.html`).

Migration `e9b2d7c4a1f3`: host and abuse-contact columns and `reported_at` on `business_lookalike`.

# Business+ 4: KVKK and legal pages checklist

`services/business_compliance.py`, run with the weekly site inspection (`business_weekly_due`). It reads the home page
and up to six of the site's **own** pages it links to whose address or link text looks legal (KVKK, gizlilik, çerez,
iletişim, iade, mesafeli satış…). Public pages only, 1 MB each, nothing submitted; snapshot kind `kvkk`.
- Items: KVKK notice, privacy policy, cookie policy, cookie consent (a consent tool, or tracking code without one:
  Google Analytics, Meta Pixel, Hotjar, Yandex Metrica, Clarity, TikTok), contact details, forms that post over http.
- Online shops (cart words and prices) also get: distance-selling contract / pre-information form, returns and
  withdrawal terms, MERSİS / tax number, ETBİS.
- A footer link named "KVKK" does not count by itself: the linked page (read as well) must show the notice.
- The first run is quiet; later runs report items that disappear (`kvkk_missing`) or appear (`kvkk_fixed`). A site
  that does not answer concludes nothing.
- Shown on each domain in the workspace and in the monthly PDF (missing items become to-do lines). Always worded as a
  checklist, not legal advice.

# Business+ roadmap: where we paused (2026-11-06)

Done and merged: 1 uptime monitoring, 2 Telegram alerts, 3 takedown assistant, 4 KVKK / legal pages checklist,
5 exposed sensitive files (see its section below).

Next, in this order:
5. **Exposed sensitive files** (replaces "open ports"). Shodan InternetDB is free for non-commercial use only, and a
   real port scan would mean opening the worker's egress firewall beyond 80/443/43/25, so neither is used. Instead,
   weekly and only for verified domains, about 12 GET requests over HTTPS: `/.env`, `/.git/config`, `/.git/HEAD`,
   `backup.zip`, `backup.sql`, `db.sql`, `phpinfo.php`, `/server-status`, `/phpmyadmin/`. Read at most 4 KB, confirm by
   content (KEY=value, `[core]`, `ref: refs/`, SQL, zip magic, page title) so soft-404 pages never alarm, never store
   the content, urgent alert with fix steps. Approved and built.
6. **Visual fake-page detection**: compare a live look-alike's screenshot with the customer's own site (isolated
   browser already used by the link scanner); a copied design raises the risk to high.
Dropped (2026-11-24): agency mode (one agency account managing many client workspaces). The plan is to open a
company and sell directly, so no resale channel is built.

Before testing all of them together: configure the Telegram bot (`docs` above), enable Google Web Risk, then deploy
with `git pull --ff-only && python3 scripts/init_vps_stack.py && dc up -d --build`.

# Business+ 5: exposed sensitive files

`services/business_exposure.py`, run with the weekly site inspection, verified domains only. About 17 GET requests over
HTTPS on a fixed list: `/.env`, `/.git/config`, `/.git/HEAD`, `/backup.sql`, `/db.sql`, `/dump.sql`, `/database.sql`,
`/backup.zip`, `/site.zip`, `/www.zip`, `/wp-config.php.bak`, `/wp-config.php~`, `/phpinfo.php`, `/info.php`,
`/server-status`, `/phpmyadmin/`, `/.DS_Store`. Redirects are not followed and at most 4 KB is read.
- A path counts only when its content proves it (KEY=value lines and no HTML for `.env`, `[core]` for `.git/config`,
  `ref: refs/` for `HEAD`, SQL statements, zip magic bytes, `DB_PASSWORD` + `define(`, phpinfo / Apache status /
  phpMyAdmin markers, `Bud1`). A random address is asked first; an answer identical to it is ignored, so sites that
  answer 200 for everything never alarm. One proof per finding; its other paths are not asked.
- File contents are never stored, only which path answered.
- `exposure_found` (bad for .env, .git, dumps, archives, WordPress config backups; warn for the rest) is an instant
  alert even on the first run; `exposure_fixed` when it is gone. Workspace card and monthly PDF (first on the to-do list),
  each with a fix step.
- Stays on 443 (the egress firewall is unchanged). Not a penetration test: no logins, nothing written.

# Free check (`/isletme/ucretsiz-kontrol`)
A first look at any company domain, for the conversations with companies in the first weeks: the person
types a domain and, about a minute later, sees four checks and a short PDF.

- **Who:** a signed-in account with a verified email. 3 checks a day per person (`business-free-check-day`)
  and 300 a day in total (`business-free-check-all`); administrators are not counted. A domain checked by
  anyone in the last 24 hours is answered from that result and costs nothing.
- **What:** look-alike names (`services/business_lookalike.py`: the first 400 generated names in DNS plus
  crt.sh, the home page of at most 12 registered ones, DNS of at most 20 to spot "might be yours"), SPF/DMARC,
  the TLS certificate and the registration end date (`services/business_monitor.py` probes and readers).
  A check that cannot run is "not checked", never "ok".
- **Only counts:** anyone can type any domain, so the result never holds look-alike names; they are shown
  only in the workspace after the DNS ownership proof. The page sends people there (`/isletme/panel?domain=`)
  or to the setup-help form with `src=free-check`, which the admin leads page counts.
- **Where:** `services/business_free_check.py` (checks, score, rows), `business_free_check_page.py` (TR/EN/AR
  text), `business_free_check_report.py` (PDF, Turkish or English), the `business_free_check` Celery task on
  the bulk queue, table `business_free_check` (migration `b3f9e1c7a5d2`; deleted with the account).
