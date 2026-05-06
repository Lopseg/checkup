#!/usr/bin/env bash
# =============================================================================
# checkup.sh — Quick all-in-one recon on a single domain (no nuclei, no nmap)
# Usage:  checkup.sh <domain>
#
# Portable edition: auto-detects every tool with `command -v`. Missing tools
# only cause the related phase to be skipped, with a hint on how to install
# them. Designed to be run inside tmux while you move on to the next target.
# Streams all output to the terminal AND (optionally) pings Discord per phase.
# =============================================================================

set -uo pipefail

# ─── Colours ─────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; MAGENTA='\033[0;35m'; BOLD='\033[1m'; RESET='\033[0m'

# ─── User config (override via env or .env beside the script) ────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ -f "${SCRIPT_DIR}/.env" ]] && source "${SCRIPT_DIR}/.env"
[[ -f "${HOME}/.checkup.env" ]] && source "${HOME}/.checkup.env"

BASE_DIR="${CHECKUP_BASE_DIR:-${HOME}/checkup-output}"
WORDLIST_DNS="${CHECKUP_WORDLIST:-}"
GITHUB_TOKEN="${GITHUB_TOKEN:-}"
HOOK="${DISCORD_WEBHOOK_ALERTS:-}"

DNSX_RL="${CHECKUP_DNSX_RL:-500}"
DNSX_T="${CHECKUP_DNSX_T:-25}"
HTTPX_THREADS="${CHECKUP_HTTPX_THREADS:-50}"

# Top 1000 ports + extensive HTTP-on-high-ports (alt panels, dashboards, dev servers, k8s/docker UIs, etc.)
NAABU_PORTS="${CHECKUP_NAABU_PORTS:-1-1000,1311,1880,2082,2083,2086,2087,2095,2096,2375,2376,2480,3000,3001,3002,3003,3128,3333,4000,4001,4002,4040,4243,4443,4444,4445,4567,4711,4712,4848,4993,5000,5001,5104,5108,5280,5281,5443,5555,5601,5800,5985,5986,6000,6001,6080,6379,6443,6543,6660-6669,7000,7001,7002,7070,7080,7170,7171,7396,7474,7547,7777,7778,8000-8100,8118,8123,8161,8172,8180,8181,8200,8222,8243,8280,8281,8333,8400,8443,8444,8500,8530,8531,8800,8834,8880,8881,8888,8983,9000-9100,9200,9300,9443,9800,9981,9999,10000,10001,10080,10250,10443,11371,12443,15672,16080,18080,18081,18091,18092,20000,20720,28017,32400,50000,55440,55672}"

# Make Go-installed tools reachable when invoked from cron
export PATH="${PATH}:${HOME}/go/bin:/usr/local/go/bin:/usr/local/bin:/usr/bin:/usr/sbin:/sbin:/bin"

# ─── Args ────────────────────────────────────────────────────────────────────
[[ $# -lt 1 ]] && { echo "Usage: $0 <domain>"; exit 1; }
DOMAIN="$1"
OUTDIR="${BASE_DIR}/${DOMAIN}"
ERR_LOG="${OUTDIR}/errors.log"
mkdir -p "$OUTDIR"
cd "$OUTDIR"

# ─── Tool detection (auto-discover via PATH) ─────────────────────────────────
# Each entry: TOOL_NAME|install hint
TOOL_HINTS=(
  "subfinder|go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
  "dnsx|go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
  "httpx|go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest"
  "github-subdomains|go install -v github.com/gwen001/github-subdomains@latest"
  "naabu|go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
  "cdncheck|go install -v github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest"
  "gowitness|go install -v github.com/sensepost/gowitness@latest"
  "gau|go install -v github.com/lc/gau/v2/cmd/gau@latest"
  "waybackurls|go install -v github.com/tomnomnom/waybackurls@latest"
  "tlsx|go install -v github.com/projectdiscovery/tlsx/cmd/tlsx@latest"
  "urlfinder|go install -v github.com/projectdiscovery/urlfinder/cmd/urlfinder@latest"
  "curl|apt install curl  # or: brew install curl"
  "python3|apt install python3  # or: brew install python3"
)

declare -A TOOL_PATH=()
declare -A TOOL_HINT=()
for entry in "${TOOL_HINTS[@]}"; do
  name="${entry%%|*}"
  hint="${entry#*|}"
  TOOL_HINT["$name"]="$hint"
  if path=$(command -v "$name" 2>/dev/null); then
    TOOL_PATH["$name"]="$path"
  else
    TOOL_PATH["$name"]=""
  fi
done

have()    { [[ -n "${TOOL_PATH[$1]:-}" ]]; }
toolpath(){ printf '%s' "${TOOL_PATH[$1]:-$1}"; }

missing_tool_warn() {
  local name="$1"
  echo -e "[$(ts)] ${YELLOW}[!]${RESET} ${name} not found — skipping. Install with: ${BOLD}${TOOL_HINT[$name]:-<not registered>}${RESET}"
  echo "[$(date '+%F %T')] MISSING tool=${name} install_hint=${TOOL_HINT[$name]:-?}" >> "$ERR_LOG"
}

# ─── Helpers ─────────────────────────────────────────────────────────────────
ts()    { date '+%H:%M:%S'; }
log()   { echo -e "[$(ts)] ${CYAN}[*]${RESET} $*"; }
ok()    { echo -e "[$(ts)] ${GREEN}[+]${RESET} $*"; }
warn()  { echo -e "[$(ts)] ${YELLOW}[!]${RESET} $*"; echo "[$(date '+%F %T')] WARN  $*" >> "$ERR_LOG"; }
err()   { echo -e "[$(ts)] ${RED}[x]${RESET} $*"; echo "[$(date '+%F %T')] ERROR $*" >> "$ERR_LOG"; }
phase() { echo -e "\n${BOLD}${MAGENTA}── $* ──${RESET}"; }
count() { wc -l < "$1" 2>/dev/null | tr -d ' ' || echo 0; }

scope_filter() {
  local f="$1"
  [[ -s "$f" ]] || { : > "$f"; return 0; }
  local tmp="${f}.scope.$$"
  grep -E "(^|\.)${DOMAIN//./\\.}$" "$f" > "$tmp" 2>> "$ERR_LOG" || true
  mv "$tmp" "$f"
}

# Discord ping — silent on failure, no-op if no webhook
discord() {
  [[ -z "$HOOK" ]] && return 0
  have curl || return 0
  have python3 || return 0
  local msg="$1"
  curl -s -m 8 -H "Content-Type: application/json" \
    -d "$(python3 -c "import sys,json; print(json.dumps({'content': sys.argv[1]}))" "$msg")" \
    "$HOOK" >/dev/null 2>&1 || true
}

run_step() {
  local name="$1"; shift
  {
    echo ""
    echo "=============================================================="
    echo "[$(date '+%F %T')] STEP: ${name}"
    echo "CMD : $*"
    echo "--------------------------------------------------------------"
  } >> "$ERR_LOG"
  "$@" 2>> "$ERR_LOG"
  local rc=$?
  echo "[$(date '+%F %T')] STEP END: ${name} rc=${rc}" >> "$ERR_LOG"
  return $rc
}

shell_run() {
  local name="$1"; shift
  local snippet="$*"
  {
    echo ""
    echo "=============================================================="
    echo "[$(date '+%F %T')] STEP: ${name}"
    echo "CMD : ${snippet}"
    echo "--------------------------------------------------------------"
  } >> "$ERR_LOG"
  bash -c "$snippet" 2>> "$ERR_LOG"
  local rc=$?
  echo "[$(date '+%F %T')] STEP END: ${name} rc=${rc}" >> "$ERR_LOG"
  return $rc
}

# ─── Banner ──────────────────────────────────────────────────────────────────
echo -e "${BOLD}${CYAN}"
cat <<'BANNER'
   ██████╗██╗  ██╗███████╗ ██████╗██╗  ██╗██╗   ██╗██████╗
  ██╔════╝██║  ██║██╔════╝██╔════╝██║ ██╔╝██║   ██║██╔══██╗
  ██║     ███████║█████╗  ██║     █████╔╝ ██║   ██║██████╔╝
  ██║     ██╔══██║██╔══╝  ██║     ██╔═██╗ ██║   ██║██╔═══╝
  ╚██████╗██║  ██║███████╗╚██████╗██║  ██╗╚██████╔╝██║
   ╚═════╝╚═╝  ╚═╝╚══════╝ ╚═════╝╚═╝  ╚═╝ ╚═════╝ ╚═╝
BANNER
echo -e "${RESET}  Target  : ${BOLD}${DOMAIN}${RESET}"
echo -e "  Output  : ${BOLD}${OUTDIR}${RESET}"
echo -e "  Errors  : ${BOLD}${ERR_LOG}${RESET}"
echo -e "  Skip    : ${YELLOW}nuclei, nmap${RESET}"
echo "  ─────────────────────────────────────────────"

# Tool availability summary
echo -e "  ${BOLD}Tool availability:${RESET}"
for entry in "${TOOL_HINTS[@]}"; do
  name="${entry%%|*}"
  if have "$name"; then
    printf "    ${GREEN}[ok]${RESET} %-20s %s\n" "$name" "$(toolpath "$name")"
  else
    printf "    ${YELLOW}[--]${RESET} %-20s %s\n" "$name" "(missing — ${TOOL_HINT[$name]})"
  fi
done
echo "  ─────────────────────────────────────────────"

START=$(date +%s)
{
  echo "################################################################"
  echo "# checkup.sh @ $(date '+%F %T')   domain=${DOMAIN}"
  echo "################################################################"
} >> "$ERR_LOG"

discord "🚀 **checkup.sh started** for \`${DOMAIN}\`"

# =============================================================================
# PHASE 1 — PASSIVE SUBDOMAIN ENUMERATION
# =============================================================================
phase "PHASE 1 · subfinder"
: > subfinder.txt
if have subfinder; then
  log "subfinder..."
  run_step "subfinder" "$(toolpath subfinder)" -d "$DOMAIN" -silent -o subfinder.txt || true
  scope_filter subfinder.txt
  ok "subfinder → $(count subfinder.txt)"
else
  missing_tool_warn subfinder
fi

phase "PHASE 2 · crt.sh"
: > crt_sh.txt
if have curl && have python3; then
  log "crt.sh (with retries)..."
  shell_run "crt.sh" '
    domain="'"$DOMAIN"'"
    out="crt_sh.txt"
    for i in 1 2 3 4 5; do
      resp=$(curl -sS --max-time 45 "https://crt.sh/?q=%25.${domain}&output=json")
      if printf "%s" "$resp" | head -c 1 | grep -q "\["; then
        printf "%s" "$resp" | python3 -c "
import sys, json
try:
    data = json.load(sys.stdin)
    names = set()
    for e in data:
        v = e.get(\"name_value\", \"\")
        for s in v.split(\"\\n\"):
            s = s.strip().lstrip(\"*.\")
            if s:
                names.add(s.lower())
    for n in sorted(names):
        print(n)
except Exception as ex:
    sys.stderr.write(f\"crt.sh parse failed: {ex}\\n\")
    sys.exit(1)
" > "$out" && exit 0
      fi
      echo "crt.sh attempt ${i} failed, sleeping..." >&2
      sleep $(( i * 5 ))
    done
    exit 1
  ' || true
  scope_filter crt_sh.txt
  ok "crt.sh → $(count crt_sh.txt)"
else
  have curl    || missing_tool_warn curl
  have python3 || missing_tool_warn python3
fi

phase "PHASE 3 · github-subdomains"
: > github_subdomains.txt
if have github-subdomains; then
  if [[ -n "$GITHUB_TOKEN" ]]; then
    log "github-subdomains..."
    run_step "github-subdomains" "$(toolpath github-subdomains)" -t "$GITHUB_TOKEN" -d "$DOMAIN" -o github_subdomains.txt || true
    scope_filter github_subdomains.txt
    ok "github-subdomains → $(count github_subdomains.txt)"
  else
    warn "GITHUB_TOKEN unset — skipping github-subdomains. Export GITHUB_TOKEN=ghp_... (or put it in .env)"
  fi
else
  missing_tool_warn github-subdomains
fi

# =============================================================================
# PHASE 4 — WILDCARD PROBE + DNSX BRUTEFORCE
# =============================================================================
phase "PHASE 4 · dnsx bruteforce"

WILDCARD_DETECTED=0
: > dnsx_brute.txt
if have dnsx; then
  log "Wildcard DNS probe..."
  : > .wildcard_probe.txt
  for i in 1 2 3; do
    rand="wcprobe-$(head -c 8 /dev/urandom | xxd -p 2>/dev/null || head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    echo "${rand}.${DOMAIN}"
  done > .wildcard_candidates.txt
  "$(toolpath dnsx)" -l .wildcard_candidates.txt -a -resp -silent -nc 2>> "$ERR_LOG" \
    | awk '{print $NF}' | tr -d '[]' | tr ',' '\n' | sort -u > .wildcard_probe.txt
  if [[ -s .wildcard_probe.txt ]]; then
    WILDCARD_DETECTED=1
    WILDCARD_IPS=$(paste -sd '|' - < .wildcard_probe.txt)
    warn "Wildcard DNS detected → IPs: ${WILDCARD_IPS//|/, } (skipping bruteforce)"
  fi
  rm -f .wildcard_candidates.txt .wildcard_probe.txt

  if [[ -z "$WORDLIST_DNS" ]]; then
    warn "CHECKUP_WORDLIST unset — skipping bruteforce. Try SecLists: https://github.com/danielmiessler/SecLists (e.g. Discovery/DNS/subdomains-top1million-20000.txt)"
  elif [[ ! -f "$WORDLIST_DNS" ]]; then
    warn "Wordlist not found: $WORDLIST_DNS — skipping bruteforce"
  elif [[ "$WILDCARD_DETECTED" == "1" ]]; then
    : # already warned
  else
    log "dnsx -w ${WORDLIST_DNS} -rl ${DNSX_RL} -t ${DNSX_T}"
    run_step "dnsx-brute" "$(toolpath dnsx)" -d "$DOMAIN" -w "$WORDLIST_DNS" \
        -rl "$DNSX_RL" -t "$DNSX_T" -silent -o dnsx_brute.txt || true
    scope_filter dnsx_brute.txt
  fi
  ok "dnsx brute → $(count dnsx_brute.txt)"
else
  missing_tool_warn dnsx
fi

# =============================================================================
# PHASE 5 — MERGE
# =============================================================================
phase "PHASE 5 · merge"
cat dnsx_brute.txt subfinder.txt crt_sh.txt github_subdomains.txt 2>/dev/null \
  | sort -u > subdomains_all.txt
scope_filter subdomains_all.txt
cp subdomains_all.txt subdomains_phase1.txt
cp subdomains_all.txt subdomains_resolved.txt
TOTAL_SUBS=$(count subdomains_all.txt)
ok "subdomains_all.txt → ${TOTAL_SUBS}"
discord "📡 \`${DOMAIN}\` enum done → **${TOTAL_SUBS}** unique subs (subfinder=$(count subfinder.txt), crt.sh=$(count crt_sh.txt), gh=$(count github_subdomains.txt), brute=$(count dnsx_brute.txt))"

# =============================================================================
# PHASE 6 — HTTPX
# =============================================================================
phase "PHASE 6 · httpx"
: > httpx_results.txt
: > live_urls.txt
LIVE=0
if have httpx; then
  if [[ -s subdomains_all.txt ]]; then
    log "httpx -threads ${HTTPX_THREADS} -title -tech-detect -status-code -content-length"
    run_step "httpx" "$(toolpath httpx)" -l subdomains_all.txt \
        -title -tech-detect -status-code -content-length \
        -follow-redirects -threads "$HTTPX_THREADS" -silent -o httpx_results.txt || true
    awk '{print $1}' httpx_results.txt | sort -u > live_urls.txt
    LIVE=$(count live_urls.txt)
    ok "httpx → ${LIVE} live hosts"
    discord "🌐 \`${DOMAIN}\` httpx → **${LIVE}** live hosts"
  else
    warn "No subs to feed httpx"
  fi
else
  missing_tool_warn httpx
fi

# =============================================================================
# PHASE 6.5 — TLSX SAN HARVEST (passive — read certs of live HTTPS hosts)
# =============================================================================
phase "PHASE 6.5 · tlsx SAN harvest"
: > tlsx_raw.txt
: > tlsx_sans.txt
: > tlsx_sans_inscope.txt
: > tlsx_sans_outofscope.txt
: > tlsx_sans_resolved.txt
: > httpx_sans_results.txt

if [[ ! -s live_urls.txt ]]; then
  warn "No live_urls.txt — skipping tlsx"
elif ! have tlsx; then
  missing_tool_warn tlsx
else
  awk '{print $1}' live_urls.txt | sed -E 's#^https?://##; s#/.*$##' | sort -u > .tlsx_input.txt

  log "tlsx (SAN extraction on $(count .tlsx_input.txt) live hosts)..."
  run_step "tlsx-san" "$(toolpath tlsx)" \
      -l .tlsx_input.txt \
      -san -cn \
      -silent -nc \
      -c 50 \
      -timeout 8 \
      -o tlsx_raw.txt || true
  rm -f .tlsx_input.txt

  # tlsx -san output: host:port [san1,san2,...]  → extract DNS names, normalize, dedup
  awk -F'[][]' '{print $2}' tlsx_raw.txt \
    | tr ',' '\n' \
    | sed -E 's/^[[:space:]]+|[[:space:]]+$//g; s/^\*\.//' \
    | tr 'A-Z' 'a-z' \
    | grep -E '^[a-z0-9._-]+\.[a-z]{2,}$' \
    | sort -u > tlsx_sans.txt

  grep -E "(^|\.)${DOMAIN//./\\.}$" tlsx_sans.txt > tlsx_sans_inscope.txt || true
  grep -vE "(^|\.)${DOMAIN//./\\.}$" tlsx_sans.txt > tlsx_sans_outofscope.txt || true
  ok "tlsx SANs total → $(count tlsx_sans.txt) (in-scope: $(count tlsx_sans_inscope.txt), out-of-scope: $(count tlsx_sans_outofscope.txt))"

  if [[ -s tlsx_sans_inscope.txt ]] && have dnsx; then
    comm -23 <(sort -u tlsx_sans_inscope.txt) <(sort -u subdomains_all.txt) > tlsx_sans_new.txt
    NEW=$(count tlsx_sans_new.txt)
    if [[ "$NEW" -gt 0 ]]; then
      log "Resolving ${NEW} net-new SAN subdomains via dnsx..."
      run_step "dnsx-sans" "$(toolpath dnsx)" -l tlsx_sans_new.txt \
          -rl "$DNSX_RL" -t "$DNSX_T" -silent -o tlsx_sans_resolved.txt || true
      scope_filter tlsx_sans_resolved.txt
      RESOLVED=$(count tlsx_sans_resolved.txt)
      ok "tlsx → ${RESOLVED} new resolvable subdomains added"
      cat tlsx_sans_resolved.txt >> subdomains_all.txt
      sort -u subdomains_all.txt -o subdomains_all.txt
      scope_filter subdomains_all.txt
    else
      ok "tlsx → no net-new in-scope SANs"
    fi
  fi

  # httpx pass-2 on the new SAN-derived subdomains so they feed naabu/takeover/gowitness
  if [[ -s tlsx_sans_resolved.txt ]] && have httpx; then
    log "httpx pass-2 on $(count tlsx_sans_resolved.txt) SAN-derived subdomains..."
    run_step "httpx-sans" "$(toolpath httpx)" -l tlsx_sans_resolved.txt \
        -title -tech-detect -status-code -content-length \
        -follow-redirects -threads "$HTTPX_THREADS" -silent \
        -o httpx_sans_results.txt || true
    if [[ -s httpx_sans_results.txt ]]; then
      cat httpx_sans_results.txt >> httpx_results.txt
      sort -u httpx_results.txt -o httpx_results.txt
      awk '{print $1}' httpx_results.txt | sort -u > live_urls.txt
      LIVE=$(count live_urls.txt)
      ok "httpx pass-2 → $(count httpx_sans_results.txt) additional live hosts (live total: ${LIVE})"
    fi
  fi

  discord "🔐 \`${DOMAIN}\` tlsx → **$(count tlsx_sans.txt)** SANs (in-scope new: $(count tlsx_sans_resolved.txt), cross-scope: $(count tlsx_sans_outofscope.txt))"
fi

# =============================================================================
# PHASE 7 — CDNCHECK + NAABU (port scan, extended HTTP high ports)
# =============================================================================
phase "PHASE 7 · cdncheck + naabu"
: > naabu_targets.txt
: > naabu_results.txt
: > naabu_results.json

if [[ ! -s httpx_results.txt ]]; then
  warn "No httpx live hosts — skipping naabu"
elif ! have naabu; then
  missing_tool_warn naabu
else
  awk '{print $1}' httpx_results.txt \
    | sed -E 's#^https?://##; s#[:/].*$##' \
    | sort -u > naabu_hosts_live.txt

  if have cdncheck; then
    log "cdncheck filter on $(count naabu_hosts_live.txt) hosts..."
    run_step "cdncheck" bash -c \
      "'$(toolpath cdncheck)' -silent -nc -resp -l naabu_hosts_live.txt \
         | awk '/\[cdn\]/ {next} {print \$1}' \
         | sort -u > naabu_targets.txt" || cp naabu_hosts_live.txt naabu_targets.txt
    DROPPED=$(( $(count naabu_hosts_live.txt) - $(count naabu_targets.txt) ))
    ok "cdncheck → $(count naabu_targets.txt) targets (${DROPPED} CDN-fronted dropped)"
  else
    missing_tool_warn cdncheck
    cp naabu_hosts_live.txt naabu_targets.txt
  fi

  if [[ -s naabu_targets.txt ]]; then
    log "naabu -p (extended HTTP high ports) → JSON+TXT..."
    run_step "naabu" "$(toolpath naabu)" -l naabu_targets.txt -p "$NAABU_PORTS" \
        -silent -j -o naabu_results.json || true
    if [[ -s naabu_results.json ]] && have python3; then
      shell_run "naabu-json-to-txt" 'python3 -c "
import json
seen = set()
out = []
with open(\"naabu_results.json\") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
        except Exception:
            continue
        host = d.get(\"host\") or d.get(\"ip\") or \"\"
        port = d.get(\"port\", \"\")
        key = f\"{host}:{port}\"
        if key not in seen:
            seen.add(key)
            out.append(key)
with open(\"naabu_results.txt\", \"w\") as fo:
    fo.write(\"\n\".join(out) + (\"\n\" if out else \"\"))
"' || true
    fi
    PORTS=$(count naabu_results.txt)
    JSON_LINES=$(count naabu_results.json)
    ok "naabu → ${PORTS} open ports (detailed JSON: ${JSON_LINES} entries → naabu_results.json)"
    discord "🔌 \`${DOMAIN}\` naabu → **${PORTS}** open ports across $(count naabu_targets.txt) hosts (detailed JSON saved)"
  else
    warn "All live hosts are CDN-fronted — skipping naabu"
  fi
fi

# =============================================================================
# PHASE 8 — TAKEOVER (CNAME-based, no nuclei)
# =============================================================================
phase "PHASE 8 · takeover (CNAME match)"
: > cnames.txt
: > takeover_candidates.txt
if [[ ! -s subdomains_all.txt ]]; then
  warn "No subs — skipping takeover phase"
elif ! have dnsx; then
  missing_tool_warn dnsx
else
  log "Resolving CNAMEs..."
  run_step "dnsx-cname" "$(toolpath dnsx)" -l subdomains_all.txt -cname -resp -silent -o cnames.txt || true

  TAKEOVER_RE='(\.s3-website[-.].*\.amazonaws\.com$|\.s3\.amazonaws\.com$|\.cloudfront\.net$|\.elasticbeanstalk\.com$|\.azurewebsites\.net$|\.cloudapp\.net$|\.trafficmanager\.net$|\.blob\.core\.windows\.net$|\.herokuapp\.com$|\.herokudns\.com$|\.github\.io$|\.netlify\.app$|\.netlify\.com$|\.ghost\.io$|\.shopify\.com$|\.myshopify\.com$|\.surge\.sh$|\.readme\.io$|\.statuspage\.io$|\.wordpress\.com$|\.zendesk\.com$|\.pantheonsite\.io$|\.wpengine\.com$|\.unbouncepages\.com$|\.tumblr\.com$|\.fastly\.net$|\.bitbucket\.io$|\.launchrock\.com$|\.getresponse\.com$|\.helpjuice\.com$|\.helpscoutdocs\.com$|\.tictail\.com$|\.teamwork\.com$|\.tave\.com$|\.uservoice\.com$|\.webflow\.io$|\.wishpond\.com$|\.acquia-sites\.com$|\.frontify\.me$|\.cargocollective\.com$|\.smartjobboard\.com$)'
  awk '{print $1" "$NF}' cnames.txt \
    | tr -d '[]' \
    | grep -iE " ${TAKEOVER_RE}" \
    > takeover_candidates.txt || true
  CAND=$(count takeover_candidates.txt)
  ok "takeover CNAME candidates → ${CAND}"
  if [[ "$CAND" -gt 0 ]]; then
    discord "🚨 \`${DOMAIN}\` **${CAND}** takeover CNAME candidate(s)! See \`${OUTDIR}/takeover_candidates.txt\`"
  fi
fi

# =============================================================================
# PHASE 9 — GAU + WAYBACKURLS + URLFINDER (URL harvest)
# =============================================================================
phase "PHASE 9 · gau + waybackurls + urlfinder"
: > gau.txt
: > waybackurls.txt
: > urlfinder.txt
: > urls_all.txt
if [[ ! -s subdomains_all.txt ]]; then
  warn "No subs to harvest URLs from"
else
  if have gau; then
    log "gau (subs included)..."
    run_step "gau" bash -c \
      "'$(toolpath gau)' --subs --threads 5 --timeout 45 --o gau.txt < subdomains_all.txt" || true
    ok "gau → $(count gau.txt) urls"
  else
    missing_tool_warn gau
  fi

  if have waybackurls; then
    log "waybackurls..."
    run_step "waybackurls" bash -c \
      "'$(toolpath waybackurls)' < subdomains_all.txt > waybackurls.txt" || true
    ok "waybackurls → $(count waybackurls.txt) urls"
  else
    missing_tool_warn waybackurls
  fi

  if have urlfinder; then
    log "urlfinder -all (subdomains_all.txt)..."
    run_step "urlfinder" "$(toolpath urlfinder)" -list subdomains_all.txt -all \
        -silent -duc -o urlfinder.txt || true
    ok "urlfinder → $(count urlfinder.txt) urls"
  else
    missing_tool_warn urlfinder
  fi

  cat gau.txt waybackurls.txt urlfinder.txt 2>/dev/null | sort -u > urls_all.txt
  ok "urls_all.txt → $(count urls_all.txt) unique"
fi

# =============================================================================
# PHASE 10 — GOWITNESS (screenshots)
# =============================================================================
phase "PHASE 10 · gowitness"
SHOTS_DIR="${OUTDIR}/screenshots"
mkdir -p "$SHOTS_DIR"
SHOT_COUNT=0
if [[ ! -s live_urls.txt ]]; then
  warn "No live URLs — skipping gowitness"
elif ! have gowitness; then
  missing_tool_warn gowitness
else
  log "gowitness on $(count live_urls.txt) live hosts..."
  run_step "gowitness" "$(toolpath gowitness)" scan file \
      -f live_urls.txt \
      --screenshot-path "$SHOTS_DIR" \
      --screenshot-format png \
      --threads 8 \
      --timeout 20 \
      --chrome-window-x 1280 \
      --chrome-window-y 800 \
      -q || true
  SHOT_COUNT=$(find "$SHOTS_DIR" -maxdepth 1 -name '*.png' | wc -l | tr -d ' ')
  ok "gowitness → ${SHOT_COUNT} screenshots"
fi

# =============================================================================
# SUMMARY
# =============================================================================
END=$(date +%s); ELAPSED=$(( END - START ))
MIN=$(( ELAPSED / 60 )); SEC=$(( ELAPSED % 60 ))

echo -e "\n${BOLD}${GREEN}══════════ SUMMARY ══════════${RESET}"
printf "  ${BOLD}%-22s${RESET} %s\n" "Domain:"               "$DOMAIN"
printf "  ${BOLD}%-22s${RESET} %s\n" "Output dir:"           "$OUTDIR"
printf "  ${BOLD}%-22s${RESET} %s\n" "Wildcard DNS:"         "$([[ $WILDCARD_DETECTED == 1 ]] && echo yes || echo no)"
printf "  ${BOLD}%-22s${RESET} %s\n" "subfinder:"            "$(count subfinder.txt)"
printf "  ${BOLD}%-22s${RESET} %s\n" "crt.sh:"               "$(count crt_sh.txt)"
printf "  ${BOLD}%-22s${RESET} %s\n" "github-subdomains:"    "$(count github_subdomains.txt)"
printf "  ${BOLD}%-22s${RESET} %s\n" "dnsx brute:"           "$(count dnsx_brute.txt)"
printf "  ${BOLD}%-22s${RESET} %s\n" "Final subs:"           "$(count subdomains_all.txt)"
printf "  ${BOLD}%-22s${RESET} %s\n" "httpx live hosts:"     "$(count live_urls.txt)"
printf "  ${BOLD}%-22s${RESET} %s\n" "tlsx SANs total:"      "$(count tlsx_sans.txt)"
printf "  ${BOLD}%-22s${RESET} %s\n" "tlsx in-scope new:"    "$(count tlsx_sans_resolved.txt)"
printf "  ${BOLD}%-22s${RESET} %s\n" "tlsx cross-scope:"     "$(count tlsx_sans_outofscope.txt)"
printf "  ${BOLD}%-22s${RESET} %s\n" "naabu targets:"        "$(count naabu_targets.txt)"
printf "  ${BOLD}%-22s${RESET} %s\n" "naabu open ports:"     "$(count naabu_results.txt)"
printf "  ${BOLD}%-22s${RESET} %s\n" "naabu detail (JSON):"  "$(count naabu_results.json)"
printf "  ${BOLD}%-22s${RESET} %s\n" "Takeover candidates:"  "$(count takeover_candidates.txt)"
printf "  ${BOLD}%-22s${RESET} %s\n" "gau urls:"             "$(count gau.txt)"
printf "  ${BOLD}%-22s${RESET} %s\n" "waybackurls urls:"     "$(count waybackurls.txt)"
printf "  ${BOLD}%-22s${RESET} %s\n" "urlfinder urls:"       "$(count urlfinder.txt)"
printf "  ${BOLD}%-22s${RESET} %s\n" "urls_all unique:"      "$(count urls_all.txt)"
printf "  ${BOLD}%-22s${RESET} %s\n" "Screenshots:"          "${SHOT_COUNT}"
printf "  ${BOLD}%-22s${RESET} %s\n" "Elapsed:"              "${MIN}m${SEC}s"
echo -e "${BOLD}${GREEN}═════════════════════════════${RESET}"

discord "$(printf '✅ **checkup.sh done** for \`%s\` in %dm%ds\n• subs: **%d** • live: **%d** • ports: **%d** • takeover: **%d** • urls: **%d** • shots: **%d**' \
  "$DOMAIN" "$MIN" "$SEC" \
  "$(count subdomains_all.txt)" "$(count live_urls.txt)" \
  "$(count naabu_results.txt)"  "$(count takeover_candidates.txt)" \
  "$(count urls_all.txt)"       "$SHOT_COUNT")"
