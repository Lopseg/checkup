#!/usr/bin/env bash
# =============================================================================
# install.sh — Install every tool checkup.sh can use.
# Idempotent: skips anything already on PATH. Requires Go 1.21+ and curl.
# =============================================================================
set -euo pipefail

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; RESET='\033[0m'

need() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo -e "${YELLOW}[!]${RESET} prerequisite missing: $1"
    return 1
  fi
}

need go || { echo "Install Go 1.21+ first: https://go.dev/dl/"; exit 1; }
need curl || true
need python3 || true

export PATH="${PATH}:${HOME}/go/bin"

install_go() {
  local name="$1"; local pkg="$2"
  if command -v "$name" >/dev/null 2>&1; then
    echo -e "${GREEN}[ok]${RESET} ${name} already installed at $(command -v "$name")"
    return 0
  fi
  echo -e "${CYAN}[*]${RESET} go install ${pkg}"
  go install -v "$pkg"
}

install_go subfinder         github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
install_go dnsx               github.com/projectdiscovery/dnsx/cmd/dnsx@latest
install_go httpx              github.com/projectdiscovery/httpx/cmd/httpx@latest
install_go naabu              github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
install_go cdncheck           github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest
install_go tlsx               github.com/projectdiscovery/tlsx/cmd/tlsx@latest
install_go urlfinder          github.com/projectdiscovery/urlfinder/cmd/urlfinder@latest
install_go gau                github.com/lc/gau/v2/cmd/gau@latest
install_go waybackurls        github.com/tomnomnom/waybackurls@latest
install_go gowitness          github.com/sensepost/gowitness@latest
install_go github-subdomains  github.com/gwen001/github-subdomains@latest

cat <<EOF

Done. Add Go bin to PATH if you haven't:
  export PATH="\$PATH:\$HOME/go/bin"

Optional next steps:
  1. cp .env.example .env  &&  edit .env  (Discord webhook, GitHub token, wordlist path)
  2. naabu may need libpcap:    sudo apt install libpcap-dev
  3. gowitness needs Chrome/Chromium installed for headless screenshots.
EOF
