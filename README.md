# osint-lookup: free OSINT lookup (Ubuntu)

One input, auto-detected: **username** (Maigret), **email** (holehe), **phone** (PhoneInfoga + `phonenumbers`).
Free and open source. No paid APIs, no accounts, no API keys, no telemetry. It does not bypass CAPTCHAs or blocks,
rate-limits itself, and keeps password-recovery probes off. Use it only on yourself or with permission, and follow the law where you live.

## Install (Ubuntu 22.04 / 24.04)

```bash
sudo apt update && sudo apt install -y python3 python3-venv python3-pip curl gnupg
git clone https://github.com/moutasim037/osint-lookup.git && cd osint-lookup
chmod +x install.sh lookup.sh
./install.sh
```

`install.sh` creates a venv, installs **hash-pinned** packages (`pip install --require-hashes --no-deps -r requirements.txt`, the list is fully pinned),
and downloads PhoneInfoga v2.11.0 after checking its SHA256 against both the release's `phoneinfoga_checksums.txt`
and the value pinned in the script. Any mismatch stops the install.
To update dependencies: edit `requirements.in`, then run `uv pip compile --python-version 3.12 --generate-hashes --override overrides.txt requirements.in -o requirements.txt`.

## Use

```bash
./lookup.sh exampleuser                  # username -> Maigret
./lookup.sh someone@example.com          # email    -> holehe
./lookup.sh "+966 50 123 4567"           # phone    -> PhoneInfoga (country code required, or --region SA)
```

All-digit input (like `12345678`) is detected as a phone number. For a username that is only digits use `--type username`.

| Option | What it does |
| --- | --- |
| `--type username\|email\|phone` | override detection |
| `--sites social,dev` | limit a scan. Categories: social, dev, gaming, video, music, photo, news, finance, crypto, blog, forum, art, sport, tech (email: social, dev, music, shopping, jobs, forum, video, payment, ...). Or site names: `--sites GitHub,GitLab`. Do not mix the two. |
| `--file targets.txt` | several lookups, one target per line (`#` comments ok, max 50, bad lines are skipped and reported) |
| `--no-history` | save nothing: no history, no cache, no passphrase needed |
| `--refresh` / `--no-cache` | ignore or skip the 24 h result cache |
| `--purge 30` | securely delete history and cache older than 30 days, then exit |
| `--view FILE` | decrypt a saved archive from `history/` and open its report |
| `--export DIR` | also write plaintext `.html`, `.json`, `.csv` into DIR (your responsibility to protect them) |
| `--proxy socks5h://127.0.0.1:9050` | optional, off by default (Tor or any proxy). Use `socks5h` so DNS goes through the proxy too. |
| `--health-check` | test each site module against a known-existing and a known-fake account, disable the ones that answer wrong |
| `--top-sites 500` / `--all-sites`, `--timeout 10`, `--delay 1.0`, `--workers 6`, `--connections 30`, `--region SA`, `--no-open`, `--no-follow` | tuning |

## Where results go (privacy)

- **History is encrypted.** Each search is saved as `history/<time>_<type>_<id>.tar.gpg` (gpg symmetric, AES256).
  File names contain no input. The passphrase is asked once per run (at least 8 characters, there is no recovery).
  For scripts set `OSINT_PASSPHRASE_FILE=/path/to/file` (chmod 600).
- Raw working files (Maigret output, logs) live in a private temp folder and are overwritten and deleted when the run ends.
- The report is opened from a private temp copy that is deleted when you press Enter.
- The 24 h cache is encrypted the same way, and its file names are an HMAC keyed by your passphrase, so they do not reveal what you searched.
- `history/` is in `.gitignore`. It must never be committed.
- Secure delete overwrites then unlinks. SSDs and snapshotting file systems can keep old copies, so use full-disk encryption too.

## What the tool sends, and where

Only to the sites being checked (the profile pages, and for email each site's sign-up check). Maigret's database auto-update is off,
PhoneInfoga's `ovh`, `numverify` and `googlecse` scanners are off, and there is no telemetry. The phone search links are only generated,
never fetched. `tests/socks_log.py` is a logging SOCKS proxy you can put in front of a run to see every destination yourself.

## Input handling and report safety

- Inputs pass an allow-list before use: username `[A-Za-z0-9._-]` up to 64 chars, a strict email pattern, phone parsed to E.164.
  Nothing from the input or from a site reaches a shell. Subprocesses get argument lists only, and file names never contain input.
- Everything from profile pages is treated as untrusted: HTML-escaped, only plain `http(s)` links, a Content-Security-Policy that blocks scripts,
  control characters stripped before printing to the terminal, CSV cells guarded against spreadsheet formulas.
- Run the offline tests: `.venv/bin/python -m unittest discover -s tests -v`

## How accuracy works

**Username.** Maigret finds candidates. For each one this tool makes a second request to the profile page and checks:
HTTP status, captcha/block pages, "not found" text, whether the username appears in the page, and a control request
with a made-up username (replaced in the URL path or query only, never the host). If the site returns the same page for that, the hit is rejected.
- Confirmed: second request OK, username on page, made-up username gives a different page or an error.
- Possible: page loads but the username is not in static HTML (JavaScript sites), or no control was possible.
- Flagged: errors, captcha, blocks, login walls, same page for any name. Never counted as matches.

**Confidence score (0 to 100)** is the weight of passed checks: Maigret claimed (10), re-check OK (25), no "not found" text (10),
username in page (30), control differs (25). Possible results are capped at 69. Email Confirmed is 80 at most because there is no page to read.

**Email.** holehe asks each site's sign-up endpoint whether the email exists. Confirmed means two separate requests agreed.
Rate-limited or erroring sites are Flagged, not counted.

**Phone.** Country, validity, original carrier (can differ if ported), line type and time zone come from `phonenumbers`.
PhoneInfoga's local scanner adds formatting data and the tool lists generated search links as Possible. Open them yourself.

**Leads.** Emails, usernames, names and links found in verified profile data are listed as unverified pointers. In a terminal you can
type a lead's number at the end of a run to search it right away (`--no-follow` turns that off).

## Round 3 features

**Same person?** Confirmed profiles that share an avatar (same image bytes, hashed only, never decoded), a bio, a link to each other or to the
same outside page are grouped as "Likely the same person" with the shared evidence shown. A shared display name alone is marked weak.
Text that the made-up-username control page also shows, and values seen on more than 5 sites, are ignored as site templates.
Avatars are fetched only from public hosts (no localhost, private or link-local addresses, ports 80/443 only, redirects re-checked, 1.5 MB cap).

**JS-rendered sites.** A site stuck at "Possible" because its page is an empty shell is checked against the public JSON/API endpoint in Maigret's
own site data (`urlProbe`): real username yes and made-up username no = Confirmed; real no = rejected. A block, login wall or odd answer leaves it Possible. No custom headers are sent, nothing is bypassed.

**Wrong results.** Every report row has a `--mark-wrong 'username:Site'` command. `./lookup.sh --mark-wrong GitHub` (or `email:module`) counts one
mistake for that site (only the site name is stored, in `state/marks.json`). After 2 marks the next `--health-check` disables that site or module.
`--unmark SITE` takes one back, `--list-marks` shows them.

**Local web UI.** `./lookup.sh --ui` (port 8765, `--port N`) serves on 127.0.0.1 only. Open the URL printed in the terminal (it has a one-time token).
Unlock with your history passphrase, search with live results, open saved runs, mark wrong results. Reports show in a sandboxed frame without scripts.
Only one search runs at a time (rate limits stay on).

**Compare runs.** `./lookup.sh alice --compare <archive name>` runs a fresh search and shows accounts new, gone or changed since that saved run.
`./lookup.sh --compare <archive name>` alone compares it with the newest later run of the same input.

**Arabic report.** `--lang ar` writes the HTML report right-to-left with Arabic labels. Site names, URLs and the technical "why" text stay in English.

**Auto-lock.** Temporary working and viewing folders are shredded on normal exit, on a crash, and on Ctrl+C, SIGTERM or SIGHUP; Maigret is stopped first and the
passphrase is wiped from memory. SIGKILL or power loss cannot be caught: the next start removes leftover temp folders of dead runs.

**CI.** `.github/workflows/ci.yml` runs the offline tests (Python 3.12) and `pip-audit` on every pull request. The audit has no ignore list: any known vulnerability in the pinned packages fails the job.
The dependency set targets Python 3.12 (pillow 13 needs 3.11 or newer). `overrides.txt` lets soupsieve 3.x replace the `<3.0` cap that maigret 0.6.7 declares, because every soupsieve 2.x has known CVEs.

## Google account step (optional, Gmail addresses, GHunt)

Off by default. `./lookup.sh you@gmail.com --ghunt --ghunt-creds FILE` adds a second step after holehe and a "Google account" section to the
report: Gaia ID, last profile edit, whether the profile photo is custom (plus GHunt's average-hash of it), user types, activated Google services,
Workspace customer ID, Play Games profile, number of public Maps reviews and photos (up to 10 reviews listed), and whether a public calendar exists.
It only runs for gmail.com and googlemail.com addresses, one address at a time, at least 5 seconds apart and at most 5 per run.

**Limits, honestly.**
- GHunt is an unofficial third-party tool that calls Google's private APIs. It breaks whenever Google changes them. When it fails, the report says so and counts nothing.
- **It cannot return the account name.** GHunt 2.3.x says in its own code that Google removed names from the API it uses.
- It needs a logged-in Google session. The session file contains an Android **master token**: treat it like the account password.
  **Use a secondary account you can lose.** Google may lock an account that makes automated lookups. Do not use this tool to look up other people; test it with your own address.
- Nothing is bypassed: no captcha solving, no proxy rotation. A Google block or challenge is reported and skipped.
- GHunt decodes the Google profile photo with Pillow to compute its hash. That is the one place where an image from outside is decoded; it happens inside the separate GHunt environment, with Pillow 13 (all known CVEs fixed), and only for images served by Google.
- GHunt's own pins (httpx<0.28, pillow<11, ...) conflict with the main requirements, so it is installed in its own `.venv-ghunt`. `overrides-ghunt.txt` lifts only the pillow cap. `pip check` in that environment prints one warning about it. `pip-audit` is run on both requirement files in CI.

**Set up (once).**
1. `./install-ghunt.sh` (Python 3.11+, installs hash-pinned packages into `.venv-ghunt`).
2. Install the GHunt Companion browser extension (https://github.com/mxrch/ghunt_companion), sign in to the **secondary** Google account in that browser, and use the extension's "base64 / clipboard" method (GHunt's option 2).
3. Run `.venv-ghunt/bin/ghunt login`, choose `[2] (Companion) Paste base64-encoded authentication`, paste. GHunt writes `~/.malfrats/ghunt/creds.m`.
4. Move it somewhere outside this folder and lock it down:
   `mkdir -p ~/.config/osint-lookup && chmod 700 ~/.config/osint-lookup && mv ~/.malfrats/ghunt/creds.m ~/.config/osint-lookup/ghunt-creds.m && chmod 600 ~/.config/osint-lookup/ghunt-creds.m`
   You can set `OSINT_GHUNT_CREDS=~/.config/osint-lookup/ghunt-creds.m` instead of passing `--ghunt-creds` each time. When the session expires, repeat steps 2 to 4.

**What the tool does with the file.** It refuses to start unless the file is a regular file (not a symlink) that you own, mode 0600, outside this folder, in a folder that
group and others cannot write to. It only reads it. GHunt runs in a child process with an empty environment, no stdin, CPU/memory/file limits and a
2-minute timeout, with a private copy of the file in a 0700 temporary folder (RAM-backed `/dev/shm` when available) that is overwritten and removed
after every run, even on error or timeout. GHunt's token refreshes are written to that copy only, so your file is never modified. Every error text is
scrubbed of the file's values and of anything that looks like a Google token. Only a fixed list of result fields is kept. The credentials are never
written to history, cache, reports, logs or the repository (`.gitignore` also blocks `creds.m` and `.malfrats/`). The Google results themselves are stored like all
other results: in the passphrase-encrypted history and cache (never with `--no-history`). `--export` writes a plaintext report, as for any result.
The web UI never runs this step.

## Limits, honestly

- Blocks depend on your IP. VPNs and datacenter IPs get many more blocks (the health check from such an IP will wrongly disable sites). Run from your home connection.
- A "Confirmed" username only means an account with that name exists, not that it is the same person.
- holehe has no known-existing account to test against, so `--health-check` for email only catches modules that say "registered" for made-up addresses.
- Site modules change often. Update by editing `requirements.in` and recompiling the hashes.
