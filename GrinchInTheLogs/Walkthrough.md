# Grinch in the Logs — Walkthrough

## Challenge Metadata

| Field | Value |
|---|---|
| Event | North Pole CTF — 2026 Winter Edition (HackFury) |
| Challenge | Grinch in the Logs |
| Author | tekila |
| Category | DFIR |
| Difficulty | Beginner |
| Points | 66 |
| Flag format | `HackFury{...}` |

## Scenario

On December 18th someone broke into the North Pole Gift Portal at `gifts.northpole.local` and walked away with something valuable. The elves pulled the web server's access log and the application's event log for that day. The task is to rebuild the attacker's timeline before Christmas is ruined.

## Files Provided

* `grinch-in-the-logs.7z` → `access.log` (web server, combined log format, 7129 lines) and `app.log` (application events, JSON lines, 110 entries)

## Reconnaissance

Initial shape of both logs:

```bash
7z x grinch-in-the-logs.7z
wc -l *.log
head -3 access.log
head -3 app.log
```

`access.log` is in Combined log format. `app.log` is one JSON object per line with fields `ts`, `level`, `event`, `user`, `src_ip`, and event-specific extras such as `reason`, `file`, `rows`, `length`, and `note`.

The business IPs all sit in the internal `10.12.0.0/16` range. External traffic covers a long tail of residential and datacenter addresses.

## Enumeration

### Candidate attacker fingerprinting

Pulling every unique User-Agent out of the access log surfaced two non-browser clients immediately:

```bash
awk -F'"' '{print $6}' access.log | sort -u
```

```
gobuster/3.6
python-requests/2.31.0
Mozilla/5.0 zgrab/0.x
Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)
<regular browser strings>
```

Both `gobuster/3.6` and `python-requests/2.31.0` came from the same source:

```bash
grep -E 'gobuster|python-requests' access.log | awk '{print $1}' | sort -u
# 203.0.113.66
```

`203.0.113.66` belongs to the RFC 5737 TEST-NET-3 documentation range, which no legitimate internet client should be using. That IP sent 105 requests over the day, including a short, fast directory-enumeration burst at 14:02:10–14:02:32 and a login brute-force burst at 14:09–14:11.

### Brute-force and successful compromise

Filtering `app.log` for the attacker IP:

```bash
grep '203.0.113.66' app.log | grep -c 'login_failed'   # 47
grep '203.0.113.66' app.log | grep  'login_success'
```

```
{"ts":"2026-12-18T14:11:24Z","event":"login_success","user":"jingle.admin","src_ip":"203.0.113.66"}
```

The attacker tried 8 failed logins against the user `santa` (rejected as `unknown_user`), then switched to `jingle.admin` and ran 39 password attempts over 112 seconds before one succeeded. A warning event confirmed why the account was not locked out:

```
{"event":"account_lockout_skipped","user":"jingle.admin","note":"lockout policy disabled for role=admin"}
```

### Post-authentication actions

After login the attacker switched from `python-requests` to a Firefox 128 user agent and walked the admin area:

```
GET /admin
GET /admin/users
GET /admin/export
GET /admin/export?file=../../../../etc/passwd    (export error: path outside export dir)
GET /admin/export?file=naughty_nice_list.csv     (200, 884213 bytes, 7741 rows)
POST /admin/notes?msg=<base64>                   (201 created)
GET /logout
```

The path-traversal attempt was logged as an `ERROR` in `app.log` with `note: "path outside export dir"`, which confirms the export of `/etc/passwd` failed. The next export line records the successful theft of `naughty_nice_list.csv` (7741 rows, ~884 KB response body).

### Calling card decoding

The note creation request carried its payload in the query string as base64:

```
POST /admin/notes?msg=VGhlIEdyaW5jaCB3YXMgaGVyZS4gVGhhbmtzIGZvciB0aGUgbGlzdCEg
HackFury{...}
```

```bash
echo 'VGhlIEdyaW5jaCB3YXMgaGVyZS4gVGhhbmtzIGZvciB0aGUgbGlzdCEgSGFja0Z1cnl7Z3IxbmNoX2wzZnRfNF9jNGxsMW5nX2M0cmR9' | base64 -d
# The Grinch was here. Thanks for the list! HackFury{gr1nch_l3ft_4_c4ll1ng_c4rd}
```

## Attacker Timeline

| UTC | Event |
|---|---|
| 14:02:10–14:02:32 | Gobuster directory brute-force from 203.0.113.66 |
| 14:09:02–14:09:24 | 8 failed logins as `santa` (unknown user) |
| 14:09:28–14:11:21 | 39 failed logins as `jingle.admin` (invalid password) |
| 14:11:24 | Successful login as `jingle.admin` |
| 14:11:25 | Lockout bypassed because policy was disabled for admin role |
| 14:12:59–14:13:44 | Attacker browses `/admin`, `/admin/users`, `/admin/export` |
| 14:14:06 | Path-traversal export attempt for `/etc/passwd` blocked |
| 14:14:53 | Export of `naughty_nice_list.csv` succeeds (7741 rows) |
| 14:17:53 | Calling-card note posted to `/admin/notes` (base64) |
| 14:18:02 | Logout |

## Answers

### Q1 — Attacker IP (8 pts)

**`203.0.113.66`**

Only IP seen using automated tooling (`gobuster/3.6` and `python-requests/2.31.0`) and the only external source of 47 failed login attempts in a 2-minute window.

### Q2 — Directory enumeration tool (8 pts)

**`gobuster`**

Found by searching the access log for non-browser User-Agent strings, which surfaced `gobuster/3.6`. The burst at 14:02:10–14:02:32 shows a short, fast flood of 100+ one-off path requests against roots such as `/admin`, `/phpmyadmin`, `/uploads`, `/orders`, `/sleigh`, `/santa`, which is the classic gobuster signature.

### Q3 — Total failed login attempts (9 pts)

**`47`**

Counted with `grep '203.0.113.66' app.log | grep -c 'login_failed'`. Split as 8 against `santa` and 39 against `jingle.admin`.

### Q4 — Compromised account (9 pts)

**`jingle.admin`**

Only `login_success` event associated with `203.0.113.66`, immediately after the 39-attempt password spray.

### Q5 — Successful login time, UTC (9 pts)

**`14:11:24`**

Timestamp on the `login_success` event in `app.log`.

### Q6 — File stolen via admin export (11 pts)

**`naughty_nice_list.csv`**

The `/etc/passwd` export failed with a path-traversal guard. The next export call returned HTTP 200 with 884213 bytes and `app.log` records `{"event":"export","file":"naughty_nice_list.csv","rows":7741}`.

### Q7 — Calling card flag (12 pts)

**`HackFury{gr1nch_l3ft_4_c4ll1ng_c4rd}`**

Recovered by base64-decoding the `msg` query parameter on the `POST /admin/notes` request. Decoded payload: `The Grinch was here. Thanks for the list! HackFury{gr1nch_l3ft_4_c4ll1ng_c4rd}`.

## Answer Table

| Question | Answer |
|---|---|
| Q1. Attacker IP | `203.0.113.66` |
| Q2. Enumeration tool | `gobuster` |
| Q3. Failed login attempts | `47` |
| Q4. Compromised account | `jingle.admin` |
| Q5. Successful login time (UTC) | `14:11:24` |
| Q6. Stolen file | `naughty_nice_list.csv` |
| Q7. Flag | `HackFury{gr1nch_l3ft_4_c4ll1ng_c4rd}` |

## Key Commands Used

| Command | Purpose |
|---|---|
| `awk -F'"' '{print $6}' access.log \| sort -u` | Pull every distinct User-Agent |
| `grep -E 'gobuster\|python-requests' access.log \| awk '{print $1}' \| sort -u` | Attribute tooling to a single source IP |
| `grep '203.0.113.66' app.log` | Full attacker event trail in application log |
| `grep '203.0.113.66' app.log \| grep -c 'login_failed'` | Count failed authentication attempts |
| `grep '^203.0.113.66 ' access.log \| grep -E '14:1[1-8]'` | Post-authentication HTTP requests |
| `base64 -d` | Decode the calling-card note from the POST query |

## Lessons Learned

* Non-browser User-Agent strings (`gobuster`, `python-requests`, `curl`, `zgrab`) survive a quick `awk \| sort -u` sweep of access logs and often identify the attacker in a single step.
* Documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and reserved ranges should never appear in production access logs, so their presence is itself an indicator of compromise.
* An `account_lockout_skipped` event with `lockout policy disabled for role=admin` is the actual root cause of this intrusion. The password spray would have been stopped after a few attempts otherwise.
* Correlating `app.log` events (`login_failed`, `login_success`, `export`, `note_created`) with matching `access.log` HTTP requests gives both the business-level action and the raw HTTP that caused it, which is more useful than either log alone.
* Attackers routinely stuff payloads into URL query strings because they survive redirects and get into access logs verbatim. Base64 in a URL is almost always worth decoding.

## Artifacts

* `artifacts/access.log` — web server combined log
* `artifacts/app.log` — application events, JSON lines
* `grinch-in-the-logs.7z` — original archive
