# checkup-lopseg-tool

Quick all-in-one passive + light-active recon on a single domain. Runs a chain
of well-known tools (subfinder, dnsx, httpx, tlsx, cdncheck, naabu, gau,
waybackurls, urlfinder, gowitness, github-subdomains) and writes everything to
`<output>/<domain>/`. Streams progress to the terminal and (optionally) pings
Discord per phase.

Designed to be portable: every tool is auto-detected at runtime. **If a tool is
missing, the corresponding phase is skipped and an install hint is printed** —
the script never aborts because of a missing dependency.

## What it does

| Phase | Tool                | Output                                  |
|-------|---------------------|-----------------------------------------|
| 1     | subfinder           | `subfinder.txt`                         |
| 2     | crt.sh (curl)       | `crt_sh.txt`                            |
| 3     | github-subdomains   | `github_subdomains.txt`                 |
| 4     | dnsx (wildcard+brute) | `dnsx_brute.txt`                      |
| 5     | merge               | `subdomains_all.txt`                    |
| 6     | httpx               | `httpx_results.txt`, `live_urls.txt`    |
| 6.5   | tlsx (SAN harvest)  | `tlsx_sans*.txt`                        |
| 7     | cdncheck + naabu    | `naabu_results.{txt,json}`              |
| 8     | dnsx (CNAME takeover) | `cnames.txt`, `takeover_candidates.txt` |
| 9     | gau / waybackurls / urlfinder | `urls_all.txt`                |
| 10    | gowitness           | `screenshots/*.png`                     |

`nuclei` and `nmap` are intentionally skipped — keep this fast and noiseless.

## Install

```bash
git clone https://github.com/<you>/checkup-lopseg-tool.git
cd checkup-lopseg-tool
chmod +x checkup.sh install.sh
./install.sh                 # installs every supported Go-based tool
cp .env.example .env         # optional: configure webhook, GH token, wordlist
```

`install.sh` requires Go 1.21+. Each tool is `go install`-ed only if it is not
already on `PATH`. `naabu` may need `sudo apt install libpcap-dev`; `gowitness`
needs Chrome/Chromium for the headless screenshot phase.

You can also install tools manually — `checkup.sh` only cares that they are on
`PATH`.

## Usage

```bash
./checkup.sh example.com
```

Output goes to `$CHECKUP_BASE_DIR/example.com/` (default
`$HOME/checkup-output/example.com/`). All errors and full command logs are
written to `errors.log` inside that folder.

Run inside `tmux` if you want to walk away and start the next target.

## Configuration

Every setting can be overridden via env var, a `.env` next to `checkup.sh`, or
`~/.checkup.env`. See `.env.example` for the full list.

| Variable               | Default                              | Purpose |
|------------------------|--------------------------------------|---------|
| `CHECKUP_BASE_DIR`     | `$HOME/checkup-output`               | Where per-domain output lands |
| `CHECKUP_WORDLIST`     | _(unset → bruteforce skipped)_       | DNS bruteforce wordlist (e.g. SecLists' `subdomains-top1million-20000.txt`) |
| `GITHUB_TOKEN`         | _(unset → github-subdomains skipped)_| GitHub PAT (`read:public_repo`) for github-subdomains |
| `DISCORD_WEBHOOK_ALERTS` | _(unset → no Discord pings)_       | Webhook URL for phase pings |
| `CHECKUP_DNSX_RL`      | `500`                                | dnsx rate limit |
| `CHECKUP_DNSX_T`       | `25`                                 | dnsx threads |
| `CHECKUP_HTTPX_THREADS`| `50`                                 | httpx threads |
| `CHECKUP_NAABU_PORTS`  | top-1000 + extended HTTP high ports  | naabu `-p` value |

## Tool list and install hints

Run `checkup.sh <any-domain>` once and the banner will show, per tool, whether
it was found and the install command if missing. Manual reference:

```bash
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install -v github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest
go install -v github.com/projectdiscovery/tlsx/cmd/tlsx@latest
go install -v github.com/projectdiscovery/urlfinder/cmd/urlfinder@latest
go install -v github.com/lc/gau/v2/cmd/gau@latest
go install -v github.com/tomnomnom/waybackurls@latest
go install -v github.com/sensepost/gowitness@latest
go install -v github.com/gwen001/github-subdomains@latest
```

## Legal

Use only against domains you own or have explicit, written authorization to
test. The author accepts no responsibility for misuse.

## License

MIT — see `LICENSE`.
