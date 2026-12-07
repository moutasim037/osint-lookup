# lookup.sh: free OSINT lookup (Ubuntu)

One input, auto-detected: **username** (Maigret), **email** (holehe), **phone** (PhoneInfoga + `phonenumbers`).
Free and open source. No paid APIs, no accounts, no API keys. It does not bypass CAPTCHAs or blocks.

## Install (Ubuntu 22.04 / 24.04)

```bash
sudo apt update && sudo apt install -y python3 python3-venv python3-pip curl unzip
unzip osint-lookup.zip && cd osint-lookup
chmod +x install.sh lookup.sh
./install.sh
```

`install.sh` does this for you (manual version):

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
mkdir -p bin
curl -fsSL https://github.com/sundowndev/phoneinfoga/releases/download/v2.11.0/phoneinfoga_Linux_x86_64.tar.gz | tar xz -C bin phoneinfoga
```
(on ARM use `phoneinfoga_Linux_arm64.tar.gz`)

## Use

```bash
./lookup.sh tutialghayma                 # username  -> Maigret
./lookup.sh someone@gmail.com            # email     -> holehe
./lookup.sh "+966 50 123 4567"           # phone     -> PhoneInfoga (country code required, or --region SA)
```

Options: `--type username|email|phone` (override detection), `--top-sites 500` / `--all-sites`,
`--timeout 10`, `--delay 1.0` (seconds between requests to the same site), `--workers 6`, `--connections 30`, `--region SA`, `--no-open`.

Results print live. At the end you get an HTML report (it opens automatically if you have a desktop).
Every search is saved to `history/<timestamp>_<type>_<input>/` with `report.html`, `results.json` and raw logs.

## How accuracy works

**Username.** Maigret finds candidates. For each one this tool makes a second request to the profile page and checks:
HTTP status, captcha/block pages, "not found" text, whether the username appears in the page, and a control request
with a made-up username (if the site returns the same page for that, the site cannot be trusted and the hit is rejected).
- Confirmed: second request OK, username on page, made-up username gives a different page or an error.
- Possible: page loads but the username is not in static HTML (JavaScript sites), or no control was possible.
- Flagged: errors, captcha, blocks, login walls, same page for any name. Never counted as matches.

**Email.** holehe asks each site's sign-up/reset endpoint whether the email exists. There is no profile page to read,
so Confirmed means two separate requests agreed. Password-recovery probes are turned off (they can trigger emails to the owner).
Rate-limited or erroring sites are Flagged, not counted.

**Phone.** Country, validity, original carrier (can differ if the number was ported), line type and time zone come from the
`phonenumbers` library. PhoneInfoga adds its local and OVH scanners and generates search links for the public footprint.
The tool does not fetch those search links (search engines block bots); open them yourself. They are listed as Possible.
Numverify and Google CSE keys for PhoneInfoga are optional and not used.

## Limits, honestly

- Blocks depend on your IP. VPNs and datacenter IPs get many more blocks. Run from your home connection.
- A "Confirmed" username only means an account with that name exists, not that it is the same person.
- holehe sites change often; some modules break. Update with `pip install -U holehe maigret`.
- Use only on yourself or with permission, and follow the law where you live.
