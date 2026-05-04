#!/usr/bin/env bash
# ============================================================
#  Bounty Boys — recon.sh
#  Author: Marcos Rodríguez Rodríguez
#
#  Automated web reconnaissance pipeline for bug bounty.
#  Covers subdomain enumeration, service detection,
#  technology fingerprinting, historical URL analysis,
#  crawling, parameter classification, directory fuzzing,
#  vulnerability scanning and optional active checks
#  (SQLi, XSS, open redirect).
#
#  USE ONLY ON AUTHORIZED TARGETS.
# ============================================================

set -uo pipefail

# ── TrueColor helpers ────────────────────────────────────────
tc() { printf "\033[38;2;%s;%s;%sm" "$1" "$2" "$3"; }
RESET=$'\033[0m'; BOLD=$'\033[1m'; DIM=$'\033[2m'

C_GOLD=$(tc 255 200 50);    C_CYAN=$(tc 80 220 255)
C_GREEN=$(tc 80 255 160);   C_RED=$(tc 255 80 100)
C_ORANGE=$(tc 255 140 60);  C_PURPLE=$(tc 200 120 255)
C_MAGENTA=$(tc 255 80 200); C_GRAY=$(tc 100 100 130)
C_WHITE=$(tc 230 230 245);  C_BLUE=$(tc 100 160 255)

# ── Log helpers ──────────────────────────────────────────────
# _log respects --silent: nothing is printed when SILENT=true
_log() { [[ "${SILENT:-false}" == true ]] && return 0; printf "$@"; }

log_info()    { _log " ${C_CYAN}${BOLD}◆${RESET} ${C_WHITE}%s${RESET}\n" "$1"; }
log_ok()      { _log " ${C_GREEN}${BOLD}✔${RESET} ${C_WHITE}%s${RESET}\n" "$1"; }
log_ok_line() { [[ "${SILENT:-false}" == true ]] && return 0; printf " ${C_GREEN}${BOLD}✔${RESET} %s${RESET}\n" "$1"; }
log_warn()    { _log " ${C_ORANGE}${BOLD}⚡${RESET} ${C_WHITE}%s${RESET}\n" "$1"; }
log_error()   { printf " ${C_RED}${BOLD}✘${RESET} ${C_WHITE}%s${RESET}\n" "$1"; }

# ── Phase header — width adapts to the label length ──────────
log_phase() {
    [[ "${SILENT:-false}" == true ]] && return 0
    local n="$1"; local txt="$2"
    printf '\n'
    python3 - "$n" "$txt" << 'PYEOF'
import sys
n, txt = sys.argv[1], sys.argv[2]
t = float(n) / 12.0
r = 255
g = int(80 + (200 - 80) * t)
b = int(255 + (50 - 255) * t)
label = f"PHASE {n}  ·  {txt}"
width = max(len(label) + 6, 38)
bar = "─" * width
print(f"\033[38;2;{r};{g};{b}m  {bar}\033[0m")
print(f"\033[38;2;{r};{g};{b}m\033[1m  ▸  {label}\033[0m")
print(f"\033[38;2;{r};{g};{b}m  {bar}\033[0m")
print()
PYEOF
}

# ── Spinner ──────────────────────────────────────────────────
SPINNER_PID=""
_spinner_frames=("⣾" "⣽" "⣻" "⢿" "⡿" "⣟" "⣯" "⣷")

spinner_start() {
    [[ "${SILENT:-false}" == true ]] && return 0
    local msg="$1"
    (
        local i=0
        while true; do
            printf "\r  ${C_PURPLE}${BOLD}%s${RESET}  ${C_GRAY}%s${RESET}   " \
                "${_spinner_frames[$((i % 8))]}" "$msg"
            sleep 0.07; ((i++))
        done
    ) &
    SPINNER_PID=$!
}

spinner_stop() {
    [[ -n "$SPINNER_PID" ]] || return 0
    kill "$SPINNER_PID" 2>/dev/null || true
    wait "$SPINNER_PID" 2>/dev/null || true
    SPINNER_PID=""
    [[ "${SILENT:-false}" != true ]] && printf "\r\033[2K"
}
trap 'spinner_stop' EXIT

# ── RGB gradient progress bar ────────────────────────────────
show_progress() {
    [[ "${SILENT:-false}" == true ]] && return 0
    local pct="$1"; local label="$2"
    python3 - "$pct" "$label" << 'PYEOF'
import sys
pct, label = int(sys.argv[1]), sys.argv[2]
width = 36
filled = pct * width // 100
empty  = width - filled
bar = ""
for i in range(filled):
    t = i / max(filled - 1, 1)
    r = 255; g = int(80 + (200-80)*t); b = int(255 + (50-255)*t)
    bar += f"\033[38;2;{r};{g};{b}m█\033[0m"
bar += f"\033[38;2;60;60;90m{'░' * empty}\033[0m"
print(f"\r  \033[38;2;255;200;50m\033[1m[{bar}\033[38;2;255;200;50m\033[1m] {pct:3d}%\033[0m  \033[38;2;180;180;220m{label}\033[0m   ", end="", flush=True)
PYEOF
}

# ── TrueColor banner (magenta → orange gradient) ─────────────
show_banner() {
    clear
    python3 - << 'PYEOF'
art = [
    '                                                            ..\';::;,.',
    '                                                         ...,odooodONWWd.',
    '                                  c                    \'c  llllok0NWWWWWW0',
    '                                  :  :      ......;..   ...,;,:loooolc:,..  .;c; ....',
    '                             .    :  :         ,,.   .;..,:.;       ,.\':,.ok,  .\'\'.',
    '                                  .  : : \'..c:  ...  ;\' x;l\'..     ..O0k. d:; ,:\'  ,;\' \'              .',
    '                                 .:. : ;      l:...  ;,       ;x\':x  ,.   :d\' ,,;;l,           ;c:      .lO.',
    '            .    .   .  . .\'\'..   .  : : ,       ...   .\'\'\'.,x:   .Nkcldoc.  .,,         .,::;...  .   :KWNo.',
    '                       \',;cccc:.  .;\', ; ,.\' ;       .,     \'kl;Nx:NWdo;  c,             ,;c:\'.      .xk,      ,',
    '           .    ...:c::.\'cccccc   .. \'.. \'.. ;  .;.       , \'\'xcNXk0:l           ..\'\'.......               .....\'\',,,,,,,\'\'..',
    '                    ...    ....         .... ,          .     ..WK .  .  .\',;;;,\'...       \'lkX0  .;;;,\'\'....           .:.',
    '                ..\',,\'...      .\';cdkx.   ..     ......    ..        ,   .    .\':  .;lx0NWWN0d:    .\'      xKNNWWWW:   ,,',
    '       ..\';;,\'..    ..:oxOKXNNX00KKKXNkk:       .\':.        .;l      ,ll  \'o0WWNl.WWWWNNWWWNWWWWWWWN.    .NXK0KNKk   .:.',
    '       .:.   \'cdOK0k000000000000000000KK:;.  oNKkXNNWO;  xWWWWd   xWWNWW,  ,XOOK.XWK00XXXKxl:o0XX00Nx   lN0O00KK;   ;\'',
    '        .:,   ..,,ldkO0OOOOOOko:\'.:00OO0o  :X0O00o.O00N; XO00N.   OOOxNWX  l0OOld0o;.;xOkX    d0KOO:O  0KOOOxdl   \',.',
    '          ,,  .coxkkOOklc,..    cKOO00o  .0OOOk;  ,0OON..KOOO0   \'OOOOdKNc OkkO,    OOOkkK     xkkkO.,KkkkkOk.  .;.        . .',
    ' ;l\'  .    .;  .l:,. .cdO0Ol  o0kkkl\'    oOkxl.   lkkkK ;kkkk;  .lxkkkkkkX.xkkko   .kxxxko  .   xxxxxxkxxdx,   ,.  .;;   .oO\'',
    '   .0WWWk.   ;      .dcdkkO:kkxxxodxkc.  .oxx0    ddxdc cdxxx.  ;xxxx.lkxkdxxxx:   ;cxl:l,  ..   :,dddcoxc   \'\'     ..,kWX,',
    '.:xxkKWWWWNd. ....  :xxddxkddxxxxxxxxxx0 l::lx   \'l:::: ;\';lc   ood0x  xoxocc:o. . o\'o:;k        ;l;.,od.   \'   .. .kWNWWXXNx;',
    '    .l0Wk.  ....    dddddd,     .::cl:ll :::o;   d;;;o\' k;;;\';dKWNko;   klc::;x    d;:;;d   .   d:;;co:   .          cNWOc.',
    '         .;.        d;;;;k   .lo;;;;oOO.\'c::l.\'ol;;oo\' .x;:cc:dl:cod  . .k::lxo .  o;\'.,,  .  ;dc:;oo. ..\'    ,:;  :d,     .c;',
    '   ...       .  \'  .O:;:;,,oo:;;;cxk;    ,dol:;;cc\'     :xcx:odc.      . \'OOl.     :..o:    .dod,.o.   .....\'',
    '    .....\'.\'.. .\'  .,:::::::;:co;\'    ..     .\'.  ..      ,;.  ..\'..   .                   .,..        .,   ..,;    ;::;;        .',
    '  ...  . ...   .   kcc:::lccc.    ...    ..,;.              ..      .\'c ;.   .;;cok0x     ..,;:loddddxdd.    .,    .,:::\'.',
    '      ..       ....k::lxxc\'     .\';:loolc::codo.    ;   .\';:c; .odc::;od .   ;l:;;dc \':;c:::ccc::;;;cld.    \';   \':cc\'. .     .',
    '         .\',\'.    ;00d.   .\':oolccc;;;;;;;;;;::ld    :xc:ccccoxl .l;,;ck\'   ;:;;;d, o;;,,;;;;;;;;;;;;o     ,,    \'ccc,',
    '     ..\'.      .:c;    .\';c:;;;;;;;;;,..  ,;,;;c   :oo;;;,\'...,o:  c,,;;l  ,:;;;c. c:;;;,..   .l:,;;:     ,,          .',
    '          .;   .    ,,,,,;;;;;;;;,      cx;;,;;  .c,:;;,.   ;;;c.  .c;;;l ,;;;;c  :c,:;;;;l\'     .\';  .. \';\'\'\'\'\'\'......',
    '       .          .  .,;;;,.. .;;:.   cl;,,;;.  .d;;;,.    .;;;l.   \'c:;;:;;;;:   \'clc;;;;;,:ll;.        . \'\'\'\'\',;    .  .. .',
    '         .            .    ,c;;;;o .lc;;,..     .l;;:O,    ;,;:l     :\';;;;;;\'         .\':c:;;::;codc,     .        ,,',
    '              ..   ,      .d:;:::lc:::cokkdlxl. ,c;;cX  . .l;;c,  \'. .l;;;;c  .;      ..    .\';;;:::;cxkx.   .. .   ..',
    '             .ccl.  .  ;  lkl:;;:;;;::;::;;;;;l .;;;:c    c:;;l\'    \'d:;;:l  ,\'  lxxolcc:;\'..loc;::;:ck,  ..  .;.',
    '        .::  .clc.    .,  Od:;;:.      ,::;;;c, c;;;:. \'cl::col.   c:;;;:\'  d. \'o;::;;::;;kxc;::;:::l   ..  \':.',
    '         \'.     ..    ,. ;lc;;;k    .cc;;;;:oo. l:;;;:c,,clc\'    \'xcc;cl\'  ,  lo:::;:c:::::;;c::\':;   .   ;cc;;;,,\'\'\'....',
    '            .   .,    \'  ....:;, .c:;;;;;:l;.    .,cc:cc,.     .KKd;...   ,            .\',\'  .\';.        ccc, c',
    '        ,.  ;o       ..  ::;;;clc:;\':;:::,   .\'..    .   ..    .    ...\';::ccloxkOOkkxddol:;\'..          .:   :  ..',
    '            .     :  ,  .c::;::;:;c;.\'c\'   \'.         ..,;codxxxddolodxoloxk0KKXXKK0Okddllc::;,\'\'\'....    ;',
    '                      .\';c:;;::::.   .       .\'.\'looooloxkxdoloooooolc:;,\'..   d x,    .. ...\'\'.          :    .',
    '                .   .   ::::\':,   .    .;:llllc;c:::;;::,.,,,\'.   ...,\'\'.      l o.       .\';,\',          ;',
    '                       .:cc,     .\'\'\'.\',c:c:c:,.. .\'.     ..\';;;\'..  .         . ;   :l.    .             :',
    '                .\'.    ;c\'  ..,.   \';:cl:,.          ..\'..   . .                 ;',
    '             ..        .       .,::,.\'                       .                      ..',
    '                 ..        .\',.. \'\' ..     .',
    '                ..     ..\'.    . ..',
    '                    .,.          ..',
    '                  ..             ..',
]
total = len(art)
for i, line in enumerate(art):
    t = i / max(total - 1, 1)
    r = 255; g = int(0 + (136-0)*t); b = int(255 + (0-255)*t)
    print(f"\033[38;2;{r};{g};{b}m{line}\033[0m")
print()
warn = "⚠  USE ONLY ON AUTHORIZED TARGETS  ⚠"
bar  = "─" * (len(warn) + 4)
print(f"\033[38;2;255;80;100m\033[1m {bar}\033[0m")
print(f"\033[38;2;255;80;100m\033[1m   {warn}\033[0m")
print(f"\033[38;2;255;80;100m\033[1m {bar}\033[0m")
print()
PYEOF
}

# ── Utility functions ────────────────────────────────────────
check_cmd()            { command -v "$1" &>/dev/null; }
file_lines()           { wc -l < "${1:-/dev/null}" 2>/dev/null || echo 0; }
file_exists_nonempty() { [[ -f "$1" && -s "$1" ]]; }
# Strip leading wildcard characters from domain strings (e.g. *.example.com → example.com)
clean_domain()         { echo "$1" | sed 's/^\*\.//' | sed 's/^\*//' | tr -d ' '; }

# Returns 0 (true) if the target is a private, loopback or link-local IPv4 address.
# Private IPs are never indexed by Wayback Machine and have no public subdomains,
# so several phases can be safely skipped when this returns true.
is_private_ip() {
    local target="$1"
    if [[ ! "$target" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        return 1
    fi
    python3 - "$target" << 'PYEOF'
import sys, ipaddress
try:
    ip = ipaddress.ip_address(sys.argv[1])
    sys.exit(0 if (ip.is_private or ip.is_loopback or ip.is_link_local) else 1)
except ValueError:
    sys.exit(1)
PYEOF
}

# ════════════════════════════════════════════════════════════
#  GLOBAL FLAGS
# ════════════════════════════════════════════════════════════
PASSIVE_ONLY=false
RUN_NUCLEI=true
RUN_FUZZING=true
RUN_SQLMAP=false    # disabled by default — opt-in with --sqlmap
RUN_WAYBACK=true
RUN_XSS=false       # disabled by default — opt-in with --xss
RUN_REDIRECT=false  # disabled by default — opt-in with --redirect
VERBOSE=false
SILENT=false
THREADS=50
DOMAIN=""
TARGET_FILE=""
DOMAIN_LIST=()
HISTORIAL="$HOME/.bounty_boys_history.log"

# ════════════════════════════════════════════════════════════
#  INTERACTIVE MENU
# ════════════════════════════════════════════════════════════
menu_personalizado() {
    echo ""
    printf " ${C_PURPLE}${BOLD}Configure each module:${RESET}\n\n"

    toggle() {
        local label="$1"; local var="$2"
        local val="${!var}"
        local estado_txt estado_col
        if [[ "$val" == true ]]; then
            estado_txt="ON "; estado_col="${C_GREEN}${BOLD}"
        else
            estado_txt="OFF"; estado_col="${C_RED}${BOLD}"
        fi
        printf "   %-32s ${estado_col}[%s]${RESET}  ${C_GRAY}(y/n)${RESET}: " "$label" "$estado_txt"
        read -r r
        [[ "$r" =~ ^[Yy]$ ]] && eval "$var=true"
        [[ "$r" =~ ^[Nn]$ ]] && eval "$var=false"
    }

    toggle "Passive only (no active phases)" PASSIVE_ONLY
    toggle "Nuclei CVE/misconfig scan"       RUN_NUCLEI
    toggle "Directory fuzzing (ffuf)"        RUN_FUZZING
    toggle "SQLMap (SQLi detection)"         RUN_SQLMAP
    toggle "dalfox (XSS detection)"          RUN_XSS
    toggle "Open Redirect"                   RUN_REDIRECT
    toggle "Wayback Machine / CDX API"       RUN_WAYBACK

    echo ""
    printf "   ${C_WHITE}Current threads: ${C_GOLD}${BOLD}%s${RESET} — new value or Enter to keep: " "$THREADS"
    read -r t_input
    [[ -n "$t_input" && "$t_input" =~ ^[0-9]+$ ]] && THREADS="$t_input"
    log_ok "Configuration applied."
}

menu_principal() {
    show_banner

    if [[ -z "$DOMAIN" && -z "$TARGET_FILE" ]]; then
        printf " ${C_WHITE}${BOLD}Input mode:${RESET}\n\n"
        printf "   ${C_CYAN}1)${RESET}  Single domain\n"
        printf "   ${C_CYAN}2)${RESET}  Domain list from file\n\n"
        printf "   ${C_GOLD}${BOLD}-> ${RESET}"; read -r TARGET_MODE

        if [[ "$TARGET_MODE" == "2" ]]; then
            printf "\n   ${C_WHITE}File path: ${C_CYAN}"; read -r TARGET_FILE; printf "${RESET}"
            [[ ! -f "$TARGET_FILE" ]] && { log_error "File not found: $TARGET_FILE"; exit 1; }
        else
            printf "\n   ${C_WHITE}Target domain: ${C_GOLD}${BOLD}"; read -r DOMAIN; printf "${RESET}"
            [[ -z "$DOMAIN" ]] && { log_error "Empty domain. Exiting."; exit 1; }
        fi
    fi

    if [[ -n "$TARGET_FILE" ]]; then
        mapfile -t DOMAIN_LIST < <(grep -v '^#' "$TARGET_FILE" | grep -v '^$' | sort -u)
        DOMAIN="${DOMAIN_LIST[0]}"
        printf "\n ${C_GREEN}${BOLD}OK${RESET} ${C_WHITE}%s domains loaded from %s${RESET}\n\n" "${#DOMAIN_LIST[@]}" "$TARGET_FILE"
    else
        DOMAIN_LIST=("$DOMAIN")
    fi

    printf "\n ${C_WHITE}${BOLD}Scan mode:${RESET}\n\n"
    printf "   ${C_CYAN}1)${RESET}  Full Reconnaissance   ${C_GRAY}(2-3h)${RESET}\n"
    printf "   ${C_CYAN}2)${RESET}  Passive Only          ${C_GRAY}(10-15min)${RESET}\n"
    printf "   ${C_CYAN}3)${RESET}  Custom\n"
    printf "   ${C_CYAN}4)${RESET}  Exit\n\n"
    printf "   ${C_GOLD}${BOLD}-> ${RESET}"; read -r MODO

    case "$MODO" in
        1) PASSIVE_ONLY=false; RUN_NUCLEI=true;  RUN_FUZZING=true
           RUN_SQLMAP=false;   RUN_WAYBACK=true; RUN_XSS=false; RUN_REDIRECT=false
           log_ok "Mode: Full Reconnaissance" ;;
        2) PASSIVE_ONLY=true;  RUN_NUCLEI=false; RUN_FUZZING=false
           RUN_SQLMAP=false;   RUN_WAYBACK=true; RUN_XSS=false; RUN_REDIRECT=false
           log_ok "Mode: Passive Only" ;;
        3) menu_personalizado ;;
        4) printf "\n  ${C_GRAY}Goodbye.${RESET}\n\n"; exit 0 ;;
        *) log_warn "Invalid option. Using full mode." ;;
    esac

    printf "\n  ${C_WHITE}Run now? ${C_CYAN}[Y/n]${RESET}: "; read -r CONFIRM
    [[ "$CONFIRM" =~ ^[Nn]$ ]] && { printf "\n  ${C_GRAY}Cancelled.${RESET}\n\n"; exit 0; }
}

# ════════════════════════════════════════════════════════════
#  ARGUMENT PARSING
# ════════════════════════════════════════════════════════════
SKIP_MENU=false
_next_file=false
_next_threads=false

print_help() {
    show_banner
    printf "${C_WHITE}${BOLD}Usage:${RESET}\n"
    printf "  ./recon.sh [domain|-f file] [options]\n"
    printf "  No arguments → interactive menu\n\n"
    printf "${C_WHITE}${BOLD}Options:${RESET}\n"
    printf "  ${C_CYAN}--passive-only${RESET}   Passive enumeration only\n"
    printf "  ${C_CYAN}--no-nuclei${RESET}      Skip Nuclei\n"
    printf "  ${C_CYAN}--no-fuzzing${RESET}     Skip fuzzing\n"
    printf "  ${C_CYAN}--sqlmap${RESET}         Enable SQLMap\n"
    printf "  ${C_CYAN}--xss${RESET}            Enable dalfox XSS detection\n"
    printf "  ${C_CYAN}--redirect${RESET}       Enable open redirect checks\n"
    printf "  ${C_CYAN}--no-wayback${RESET}     Skip Wayback/CDX lookup\n"
    printf "  ${C_CYAN}--threads N${RESET}      Thread count (default: 50)\n"
    printf "  ${C_CYAN}--silent${RESET}         Final results only\n"
    printf "  ${C_CYAN}--verbose${RESET}        Extra per-phase output\n"
    printf "  ${C_CYAN}--help${RESET}           Show this help\n\n"
    exit 0
}

for arg in "$@"; do
    if [[ "$_next_file" == true ]];    then TARGET_FILE="$arg"; SKIP_MENU=true; _next_file=false;    continue; fi
    if [[ "$_next_threads" == true ]]; then THREADS="$arg";     _next_threads=false; continue; fi
    case "$arg" in
        --help)         print_help ;;
        -f)             _next_file=true ;;
        --passive-only) PASSIVE_ONLY=true;  SKIP_MENU=true ;;
        --no-nuclei)    RUN_NUCLEI=false;   SKIP_MENU=true ;;
        --no-fuzzing)   RUN_FUZZING=false;  SKIP_MENU=true ;;
        --sqlmap)       RUN_SQLMAP=true;    SKIP_MENU=true ;;
        --xss)          RUN_XSS=true;       SKIP_MENU=true ;;
        --redirect)     RUN_REDIRECT=true;  SKIP_MENU=true ;;
        --no-wayback)   RUN_WAYBACK=false;  SKIP_MENU=true ;;
        --silent)       SILENT=true;        SKIP_MENU=true ;;
        --verbose)      VERBOSE=true;       SKIP_MENU=true ;;
        --threads)      _next_threads=true; SKIP_MENU=true ;;
        *)
            if [[ ! "$arg" =~ ^-- && -z "$DOMAIN" && -z "$TARGET_FILE" ]]; then
                DOMAIN="$arg"; SKIP_MENU=true
            fi ;;
    esac
done

if [[ "$SKIP_MENU" == false ]]; then
    menu_principal
else
    show_banner
    if [[ -n "$TARGET_FILE" ]]; then
        [[ ! -f "$TARGET_FILE" ]] && { log_error "File not found: $TARGET_FILE"; exit 1; }
        mapfile -t DOMAIN_LIST < <(grep -v '^#' "$TARGET_FILE" | grep -v '^$' | sort -u)
        DOMAIN="${DOMAIN_LIST[0]}"
        log_ok "${#DOMAIN_LIST[@]} domains loaded from $TARGET_FILE"
    elif [[ -n "$DOMAIN" ]]; then
        DOMAIN_LIST=("$DOMAIN")
    else
        log_error "Specify a target: ./recon.sh <domain> or ./recon.sh -f <file>"
        exit 1
    fi
fi

# ════════════════════════════════════════════════════════════
#  MAIN PIPELINE — runs once per domain
# ════════════════════════════════════════════════════════════
procesar_dominio() {
    local RAW_DOMAIN="$1"
    local DOMAIN; DOMAIN=$(clean_domain "$RAW_DOMAIN")

    local START_TIME; START_TIME=$(date +%s)
    local TIMESTAMP;  TIMESTAMP=$(date +%Y%m%d_%H%M%S)
    local WORKDIR="$PWD/recon_${DOMAIN}_${TIMESTAMP}"

    # Output directory structure — one folder per phase
    local D_SUB="$WORKDIR/01_subdomains"
    local D_WEB="$WORKDIR/02_web_services"
    local D_TECH="$WORKDIR/03_technologies"
    local D_WAY="$WORKDIR/04_wayback"
    local D_CRAWL="$WORKDIR/05_crawling"
    local D_GF="$WORKDIR/06_gf_params"
    local D_FUZZ="$WORKDIR/07_fuzzing"
    local D_VULN="$WORKDIR/08_nuclei"
    local D_SQLI="$WORKDIR/09_sqlmap"
    local D_XSS="$WORKDIR/10_xss"
    local D_REDIR="$WORKDIR/11_redirect"
    local D_REP="$WORKDIR/report"

    mkdir -p "$D_SUB" "$D_WEB" "$D_TECH" "$D_WAY" "$D_CRAWL" "$D_GF" \
             "$D_FUZZ" "$D_VULN" "$D_SQLI" "$D_XSS" "$D_REDIR" "$D_REP"

    _log "\n ${C_CYAN}${BOLD}Target:${RESET}    ${C_GOLD}${BOLD}%s${RESET}\n" "$DOMAIN"
    _log " ${C_GRAY}Directory:${RESET} %s\n" "$WORKDIR"

    # Counters — populated as each phase runs, used in the final summary and HTML report
    local TOTAL_SUBS=0 ACTIVE_COUNT=0
    local WAY_TOTAL=0 WAY_INTERESTING=0 WAY_PARAMS=0
    local CRAWL_URLS=0 CRAWL_JS=0 CRAWL_PARAMS=0
    local GF_SQLI=0 GF_XSS=0 GF_REDIR=0 GF_SSRF=0 GF_RCE=0
    local FUZZ_JSON=0 NUCLEI_COUNT=0 NUCLEI_DEDUP=0
    local SQLI_COUNT=0 XSS_COUNT=0 REDIR_COUNT=0

    # ── PHASE 0 — Tool check ─────────────────────────────────
    log_phase "0" "Checking required tools"
    show_progress 3 "Verifying dependencies..."

    local REQUIRED=(amass assetfinder httpx whatweb nuclei ffuf)
    local MISSING=()
    for t in "${REQUIRED[@]}"; do check_cmd "$t" || MISSING+=("$t"); done
    if [[ ${#MISSING[@]} -gt 0 ]]; then
        printf '\n'; log_error "Missing tools: ${MISSING[*]}"; log_error "Run ./setup.sh first."; exit 1
    fi
    printf '\n\n'; log_ok "All required tools found."

    # ── PHASE 1 — Subdomain enumeration ─────────────────────
    # Passive sources run in parallel; active amass scan follows if not passive-only.
    # IP targets skip this phase entirely — they have no subdomains.
    log_phase "1" "Subdomain enumeration"
    show_progress 10 "Enumerating (passive)..."

    if [[ "$DOMAIN" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        log_info "Target is an IP address — skipping subdomain enumeration."
        echo "$DOMAIN" > "$D_SUB/all.txt"
    else
        amass enum -passive -d "$DOMAIN" -o "$D_SUB/amass_passive.txt" > /dev/null 2>&1 &
        assetfinder --subs-only "$DOMAIN" > "$D_SUB/assetfinder.txt" 2>/dev/null &
        check_cmd subfinder && subfinder -d "$DOMAIN" -silent -o "$D_SUB/subfinder.txt" > /dev/null 2>&1 &
        wait

        if [[ "$PASSIVE_ONLY" == false ]]; then
            show_progress 18 "Enumerating (active — up to 5 min)..."
            timeout 300 amass enum -active -d "$DOMAIN" -o "$D_SUB/amass_active.txt" > /dev/null 2>&1 || true
        fi

        # Merge all sources, normalize to lowercase, filter to the target domain only
        {
            echo "$DOMAIN"
            cat "$D_SUB"/*.txt 2>/dev/null
        } | grep -v -- '-->' \
          | tr '[:upper:]' '[:lower:]' \
          | grep -oP '(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,}' \
          | grep -E "(^|\.)${DOMAIN//./\\.}$" \
          | sed '/^$/d' \
          | sort -u > "$D_SUB/all.txt"
    fi

    TOTAL_SUBS=$(file_lines "$D_SUB/all.txt")
    printf '\n\n'; log_ok "Unique subdomains: ${BOLD}${C_GOLD}$TOTAL_SUBS${RESET}"

    # ── PHASE 2 — Live service detection ────────────────────
    # httpx probes each host and records status, title, server header and detected tech.
    log_phase "2" "Detecting live web services"
    show_progress 28 "Probing hosts with httpx..."

    httpx -l "$D_SUB/all.txt" \
        -status-code -title -tech-detect -web-server \
        -timeout 10 -retries 2 -silent -threads "$THREADS" \
        -o "$D_WEB/httpx_detailed.txt" > /dev/null 2>&1

    awk '{print $1}' "$D_WEB/httpx_detailed.txt" 2>/dev/null \
        | grep -E '^https?://' \
        | sort -u > "$D_WEB/alive.txt"

    ACTIVE_COUNT=$(file_lines "$D_WEB/alive.txt")
    printf '\n\n'; log_ok "Live web services: ${BOLD}${C_GOLD}$ACTIVE_COUNT${RESET}"
    [[ "$ACTIVE_COUNT" -eq 0 && "$PASSIVE_ONLY" == false ]] && \
        log_warn "No live services found. Active phases will produce no results."

    # ── PHASE 3 — Technology fingerprinting ─────────────────
    # WhatWeb identifies CMS, frameworks, server software and plugins.
    # Capped at 50 targets to keep runtime reasonable.
    log_phase "3" "Technology fingerprinting"
    show_progress 35 "Running WhatWeb..."

    if [[ "$ACTIVE_COUNT" -gt 0 ]]; then
        head -50 "$D_WEB/alive.txt" > "$D_TECH/whatweb_targets.txt"
        whatweb -i "$D_TECH/whatweb_targets.txt" --color=never \
            --log-verbose="$D_TECH/whatweb.txt" > /dev/null 2>/dev/null
    fi
    printf '\n\n'; log_ok "Fingerprinting complete."

    # ── PHASE 4 — Wayback Machine & CDX API ─────────────────
    # Queries the Internet Archive CDX API for historical URLs.
    # Private/loopback IPs are never indexed publicly, so this phase
    # is skipped for them to avoid a pointless timeout.
    log_phase "4" "Wayback Machine & CDX API"

    local _SKIP_WAYBACK=false
    if is_private_ip "$DOMAIN"; then
        _SKIP_WAYBACK=true
        log_info "Private/loopback IP — Wayback skipped (not publicly indexed)."
    elif [[ "$RUN_WAYBACK" == false ]]; then
        _SKIP_WAYBACK=true
    fi

    if [[ "$_SKIP_WAYBACK" == false ]] && check_cmd curl; then
        show_progress 42 "Querying CDX API..."
        curl -s "https://web.archive.org/cdx/search/cdx?url=*.${DOMAIN}/*&collapse=urlkey&output=text&fl=original&limit=2000" \
            2>/dev/null \
            | grep -v '^$' \
            | awk 'length($0) < 400' \
            | grep -v 'http[s]\?://[^ ]*http[s]\?://' \
            | sort -u > "$D_WAY/urls.txt"

        WAY_TOTAL=$(file_lines "$D_WAY/urls.txt")

        # Highlight URLs pointing to potentially sensitive file types
        grep -iE "\.(php|asp|aspx|jsp|json|xml|env|bak|sql|conf|config|log|backup|old|tar\.gz|zip|pem|key|crt)" \
            "$D_WAY/urls.txt" 2>/dev/null | sort -u > "$D_WAY/sensitive.txt"
        WAY_INTERESTING=$(file_lines "$D_WAY/sensitive.txt")

        grep "?" "$D_WAY/urls.txt" 2>/dev/null | sort -u > "$D_WAY/with_params.txt"
        WAY_PARAMS=$(file_lines "$D_WAY/with_params.txt")

        printf '\n\n'
        log_ok_line "${C_WHITE}Historical URLs: ${C_GOLD}${BOLD}${WAY_TOTAL}${RESET}${C_WHITE}  |  Sensitive: ${C_RED}${BOLD}${WAY_INTERESTING}${RESET}${C_WHITE}  |  With params: ${C_ORANGE}${BOLD}${WAY_PARAMS}${RESET}"
    else
        printf '\n'
        if [[ "$_SKIP_WAYBACK" == false ]]; then
            log_warn "curl not available."
        elif [[ "$RUN_WAYBACK" == false ]]; then
            log_info "Wayback skipped by configuration."
        fi
        # Create empty files so later phases that read these paths don't fail
        touch "$D_WAY/urls.txt" "$D_WAY/sensitive.txt" "$D_WAY/with_params.txt"
    fi

    # ── PHASE 5 — Crawling ───────────────────────────────────
    # katana crawls live services for endpoints, JS files and forms.
    # -jc parses JS files for additional URLs; -kf all follows known fields.
    log_phase "5" "Crawling with Katana"

    if [[ "$PASSIVE_ONLY" == false && "$ACTIVE_COUNT" -gt 0 ]] && check_cmd katana; then
        show_progress 52 "Discovering endpoints and JS files..."
        katana -list "$D_WEB/alive.txt" -silent -jc -kf all -d 3 \
            -o "$D_CRAWL/katana.txt" > /dev/null 2>&1

        sort -u "$D_CRAWL/katana.txt" 2>/dev/null > "$D_CRAWL/all.txt"
        grep "\.js" "$D_CRAWL/all.txt"  2>/dev/null | sort -u > "$D_CRAWL/js.txt"
        grep "?"    "$D_CRAWL/all.txt"  2>/dev/null | sort -u > "$D_CRAWL/with_params.txt"

        CRAWL_URLS=$(file_lines "$D_CRAWL/all.txt")
        CRAWL_JS=$(file_lines "$D_CRAWL/js.txt")
        CRAWL_PARAMS=$(file_lines "$D_CRAWL/with_params.txt")
        printf '\n\n'
        log_ok_line "${C_WHITE}URLs: ${C_GOLD}${BOLD}${CRAWL_URLS}${RESET}${C_WHITE}  |  JS: ${C_BLUE}${BOLD}${CRAWL_JS}${RESET}${C_WHITE}  |  With params: ${C_ORANGE}${BOLD}${CRAWL_PARAMS}${RESET}"
    else
        printf '\n'
        [[ "$PASSIVE_ONLY" == true ]] && log_info "Crawling skipped in passive mode." \
                                      || log_warn "Katana not found or no live services."
    fi

    # ── PHASE 6 — Parameter classification with gf ───────────
    # gf matches URL patterns against known vulnerability signatures.
    # Input: all parameterized URLs from Wayback + crawl.
    log_phase "6" "Parameter classification with gf"

    if check_cmd gf; then
        cat "$D_WAY/with_params.txt" "$D_CRAWL/with_params.txt" 2>/dev/null \
            | sort -u > "$D_GF/all_params.txt"
        local TOTAL_PARAMS; TOTAL_PARAMS=$(file_lines "$D_GF/all_params.txt")

        if [[ "$TOTAL_PARAMS" -gt 0 ]]; then
            show_progress 60 "Classifying by vulnerability type..."
            gf sqli     "$D_GF/all_params.txt" 2>/dev/null | sort -u > "$D_GF/sqli.txt"
            gf xss      "$D_GF/all_params.txt" 2>/dev/null | sort -u > "$D_GF/xss.txt"
            gf redirect "$D_GF/all_params.txt" 2>/dev/null | sort -u > "$D_GF/redirect.txt"
            gf ssrf     "$D_GF/all_params.txt" 2>/dev/null | sort -u > "$D_GF/ssrf.txt"
            gf rce      "$D_GF/all_params.txt" 2>/dev/null | sort -u > "$D_GF/rce.txt"
            GF_SQLI=$(file_lines "$D_GF/sqli.txt");  GF_XSS=$(file_lines "$D_GF/xss.txt")
            GF_REDIR=$(file_lines "$D_GF/redirect.txt"); GF_SSRF=$(file_lines "$D_GF/ssrf.txt")
            GF_RCE=$(file_lines "$D_GF/rce.txt")
            printf '\n\n'
            log_ok_line "${C_WHITE}SQLi: ${C_RED}${BOLD}${GF_SQLI}${RESET}${C_WHITE}  |  XSS: ${C_ORANGE}${BOLD}${GF_XSS}${RESET}${C_WHITE}  |  Redirect: ${C_BLUE}${BOLD}${GF_REDIR}${RESET}${C_WHITE}  |  SSRF: ${C_PURPLE}${BOLD}${GF_SSRF}${RESET}${C_WHITE}  |  RCE: ${C_MAGENTA}${BOLD}${GF_RCE}${RESET}"
        else
            printf '\n'; log_warn "No parameterized URLs to classify."
        fi
    else
        printf '\n'; log_warn "gf not found. Install it with setup.sh."
    fi

    # ── PHASE 7 — Directory and file fuzzing ─────────────────
    # ffuf brute-forces paths using raft-small wordlists.
    # The target list is built exclusively from alive.txt, filtered to
    # the exact domain/IP being scanned — no external hosts leak through.
    # Up to 5 base URLs are fuzzed in parallel.
    log_phase "7" "Directory and file fuzzing"

    if [[ "$RUN_FUZZING" == true && "$PASSIVE_ONLY" == false && "$ACTIVE_COUNT" -gt 0 ]]; then
        local WL_DIRS="$HOME/SecLists/Discovery/Web-Content/raft-small-directories.txt"
        local WL_FILES="$HOME/SecLists/Discovery/Web-Content/raft-small-files.txt"
        if [[ -f "$WL_DIRS" ]]; then
            local FUZZ_LIST="$D_FUZZ/targets.txt"

            # Python script to build the filtered target list.
            # Written to a temp file instead of a heredoc to avoid bash
            # misinterpreting the try/except block as the end of PYEOF.
            local _PY_FUZZ; _PY_FUZZ=$(mktemp /tmp/bb_fuzz_filter_XXXXXX.py)
            cat > "$_PY_FUZZ" << 'ENDPY'
import sys, ipaddress
from urllib.parse import urlparse

target       = sys.argv[1]
activos_file = sys.argv[2]
out_file     = sys.argv[3]

def is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False

seen    = set()
results = []

try:
    with open(activos_file) as f:
        for line in f:
            url = line.strip()
            if not url:
                continue
            parsed = urlparse(url)
            host   = parsed.hostname or ""

            if is_ip(target):
                match = (host == target)
            else:
                match = (host == target or host.endswith("." + target))

            if not match:
                continue

            port = parsed.port
            base = f"{parsed.scheme}://{host}:{port}" if port else f"{parsed.scheme}://{host}"

            if base not in seen:
                seen.add(base)
                results.append(base)
except Exception:
    pass

results = results[:5]
with open(out_file, "w") as f:
    f.write("\n".join(results) + ("\n" if results else ""))
ENDPY
            python3 "$_PY_FUZZ" "$DOMAIN" "$D_WEB/alive.txt" "$FUZZ_LIST"
            rm -f "$_PY_FUZZ"

            local FTARGETS; FTARGETS=$(file_lines "$FUZZ_LIST")

            if [[ "$FTARGETS" -eq 0 ]]; then
                printf '\n'; log_warn "No valid fuzzing targets after filtering."
            else
                show_progress 70 "Fuzzing $FTARGETS targets in parallel..."
                local PIDS=()
                while read -r URL; do
                    local NAME; NAME=$(echo "$URL" | sed 's~https\?://~~;s~/~_~g;s~:~_~g' | cut -c1-80)
                    ffuf -u "$URL/FUZZ" -w "$WL_DIRS" -mc 200,301,302,403 -t 40 -s \
                        -o "$D_FUZZ/dirs_${NAME}.json" -of json > /dev/null 2>&1 &
                    PIDS+=($!)
                    if [[ -f "$WL_FILES" ]]; then
                        ffuf -u "$URL/FUZZ" -w "$WL_FILES" -mc 200,301,302,403 -t 40 -s \
                            -o "$D_FUZZ/files_${NAME}.json" -of json > /dev/null 2>&1 &
                        PIDS+=($!)
                    fi
                done < "$FUZZ_LIST"
                wait "${PIDS[@]}" 2>/dev/null || true
                FUZZ_JSON=$(ls "$D_FUZZ"/*.json 2>/dev/null | wc -l || echo 0)
                printf '\n\n'; log_ok "Fuzzing complete. JSON files: ${C_GOLD}${BOLD}$FUZZ_JSON${RESET}"
            fi
        else
            printf '\n'; log_warn "SecLists not found at ~/SecLists."
        fi
    else
        printf '\n'
        [[ "$RUN_FUZZING" == false ]] && log_info "Fuzzing skipped by configuration."
        [[ "$PASSIVE_ONLY" == true ]]  && log_info "Fuzzing skipped in passive mode."
        [[ "$ACTIVE_COUNT" -eq 0 ]]    && log_warn "No live services to fuzz."
    fi

    # ── PHASE 8 — Nuclei vulnerability scan ─────────────────
    # Nuclei runs community-maintained templates covering CVEs,
    # misconfigurations and information exposures.
    # Results are deduplicated by template + URL to reduce noise.
    log_phase "8" "Nuclei vulnerability scan"

    if [[ "$RUN_NUCLEI" == true && "$ACTIVE_COUNT" -gt 0 ]]; then
        show_progress 80 "Nuclei scanning (may take several minutes)..."
        nuclei -l "$D_WEB/alive.txt" \
            -severity critical,high,medium,low \
            -tags exposure,technology,cve,misconfig \
            -silent -o "$D_VULN/raw.txt" > /dev/null 2>&1
        if file_exists_nonempty "$D_VULN/raw.txt"; then
            {
                grep -i '\[critical\]' "$D_VULN/raw.txt"
                grep -i '\[high\]'     "$D_VULN/raw.txt"
                grep -i '\[medium\]'   "$D_VULN/raw.txt"
                grep -i '\[low\]'      "$D_VULN/raw.txt"
            } 2>/dev/null > "$D_VULN/sorted.txt" || true
            awk '!seen[$2" "$NF]++' "$D_VULN/sorted.txt" > "$D_VULN/dedup.txt" 2>/dev/null || true
            NUCLEI_COUNT=$(grep -c '^\[' "$D_VULN/raw.txt"   2>/dev/null || echo 0)
            NUCLEI_DEDUP=$(grep -c '^\[' "$D_VULN/dedup.txt" 2>/dev/null || echo 0)
        fi
        printf '\n\n'; log_ok_line "${C_WHITE}Nuclei: ${C_RED}${BOLD}${NUCLEI_COUNT}${RESET}${C_WHITE} findings (${C_ORANGE}${BOLD}${NUCLEI_DEDUP}${RESET}${C_WHITE} unique)${RESET}"
    else
        printf '\n'
        [[ "$RUN_NUCLEI" == false ]] && log_info "Nuclei skipped by configuration."
        [[ "$ACTIVE_COUNT" -eq 0 ]]  && log_warn "No live services for Nuclei."
    fi

    # ── PHASE 9 — SQL injection detection (opt-in) ───────────
    # SQLMap tests candidate URLs for injectable parameters.
    # Runs in detection-only mode (level 1, risk 1).
    # Disabled by default — enable with --sqlmap.
    log_phase "9" "SQLMap — SQL injection detection"

    if [[ "$RUN_SQLMAP" == true ]]; then
        if ! check_cmd sqlmap; then
            log_warn "sqlmap not found. Install with: sudo apt install sqlmap"
        else
            local SQLI_RAW="$D_SQLI/candidates.txt"; > "$SQLI_RAW"
            file_exists_nonempty "$D_GF/sqli.txt"             && head -30 "$D_GF/sqli.txt"             >> "$SQLI_RAW"
            file_exists_nonempty "$D_WAY/with_params.txt"     && head -20 "$D_WAY/with_params.txt"     >> "$SQLI_RAW"
            file_exists_nonempty "$D_CRAWL/with_params.txt"   && head -20 "$D_CRAWL/with_params.txt"   >> "$SQLI_RAW"
            sort -u "$SQLI_RAW" -o "$SQLI_RAW"
            local SQLI_CANDS; SQLI_CANDS=$(file_lines "$SQLI_RAW")
            if [[ "$SQLI_CANDS" -eq 0 ]]; then
                log_warn "No SQLi candidates to test."
            else
                show_progress 88 "Filtering live URLs ($SQLI_CANDS candidates)..."
                httpx -l "$SQLI_RAW" -silent -threads 30 -o "$D_SQLI/targets.live" > /dev/null 2>&1
                > "$D_SQLI/targets.final"
                while read -r base; do
                    grep "^${base}" "$SQLI_RAW" 2>/dev/null | head -3 >> "$D_SQLI/targets.final"
                done < "$D_SQLI/targets.live"
                [[ ! -s "$D_SQLI/targets.final" ]] && cp "$SQLI_RAW" "$D_SQLI/targets.final"
                sort -u "$D_SQLI/targets.final" -o "$D_SQLI/targets.final"
                local LIVE_COUNT; LIVE_COUNT=$(file_lines "$D_SQLI/targets.final")
                show_progress 91 "SQLMap testing $LIVE_COUNT live URLs..."
                while read -r URL; do
                    [[ -z "$URL" ]] && continue
                    local HASH; HASH=$(echo "$URL" | md5sum | cut -d' ' -f1)
                    local OUT="$D_SQLI/result_${HASH}.txt"
                    sqlmap -u "$URL" --dbs --batch --level=1 --risk=1 \
                        --timeout=10 --retries=1 --output-dir="$D_SQLI" > "$OUT" 2>&1
                    if grep -qiE "is vulnerable|Parameter .* is vulnerable|Type: (boolean-based|time-based|error-based|UNION query|stacked queries)" "$OUT" 2>/dev/null; then
                        printf '\n'
                        _log " ${C_RED}${BOLD}[SQLi CONFIRMED]${RESET} ${C_WHITE}%s${RESET}\n" "$URL"
                        echo "$URL" >> "$D_SQLI/vulnerable.txt"
                        ((SQLI_COUNT++)) || true
                    fi
                done < "$D_SQLI/targets.final"
                printf '\n\n'; log_ok "SQLMap complete. Vulnerable: ${C_RED}${BOLD}$SQLI_COUNT${RESET}"
            fi
        fi
    else
        log_info "SQLMap skipped. Enable with --sqlmap or custom menu."
    fi

    # ── PHASE 10 — XSS detection (opt-in) ───────────────────
    # dalfox tests parameterized URLs for reflected XSS.
    # Disabled by default — enable with --xss.
    log_phase "10" "dalfox — XSS detection"

    if [[ "$RUN_XSS" == true ]]; then
        if ! check_cmd dalfox; then
            log_warn "dalfox not found. Install with: go install github.com/hahwul/dalfox/v2@latest"
        else
            local XSS_CANDS="$D_XSS/candidates.txt"; > "$XSS_CANDS"
            file_exists_nonempty "$D_GF/xss.txt"             && head -50 "$D_GF/xss.txt"             >> "$XSS_CANDS"
            file_exists_nonempty "$D_WAY/with_params.txt"    && head -30 "$D_WAY/with_params.txt"    >> "$XSS_CANDS"
            file_exists_nonempty "$D_CRAWL/with_params.txt"  && head -30 "$D_CRAWL/with_params.txt"  >> "$XSS_CANDS"
            sort -u "$XSS_CANDS" -o "$XSS_CANDS"
            local XSS_TOTAL; XSS_TOTAL=$(file_lines "$XSS_CANDS")
            if [[ "$XSS_TOTAL" -eq 0 ]]; then
                log_warn "No XSS candidates to test."
            else
                show_progress 93 "dalfox testing $XSS_TOTAL URLs..."
                dalfox file "$XSS_CANDS" --silence --no-spinner \
                    -o "$D_XSS/findings.txt" > /dev/null 2>&1
                XSS_COUNT=$(grep -c '\[V\]' "$D_XSS/findings.txt" 2>/dev/null || echo 0)
                printf '\n\n'; log_ok "dalfox complete. Confirmed XSS: ${C_RED}${BOLD}$XSS_COUNT${RESET}"
            fi
        fi
    else
        log_info "dalfox skipped. Enable with --xss or custom menu."
    fi

    # ── PHASE 11 — Open redirect detection (opt-in) ──────────
    # Injects a known external URL into common redirect parameters
    # and checks whether the server actually redirects to it.
    # Disabled by default — enable with --redirect.
    log_phase "11" "Open redirect detection"

    if [[ "$RUN_REDIRECT" == true ]]; then
        local R_CANDS="$D_REDIR/candidates.txt"; > "$R_CANDS"
        file_exists_nonempty "$D_GF/redirect.txt"        && cat "$D_GF/redirect.txt"        >> "$R_CANDS"
        file_exists_nonempty "$D_WAY/with_params.txt"    && cat "$D_WAY/with_params.txt"    >> "$R_CANDS"
        file_exists_nonempty "$D_CRAWL/with_params.txt"  && cat "$D_CRAWL/with_params.txt"  >> "$R_CANDS"
        sort -u "$R_CANDS" -o "$R_CANDS"
        local R_TOTAL; R_TOTAL=$(file_lines "$R_CANDS")
        if [[ "$R_TOTAL" -eq 0 ]]; then
            log_warn "No open redirect candidates."
        else
            show_progress 95 "Checking $R_TOTAL URLs for open redirect..."
            local PAYLOAD="https://evil.com"
            local PARAM_NAMES="url redirect next return redir goto location dest destination forward target link go continue returnUrl redirectUrl returnTo back"
            while read -r URL; do
                [[ -z "$URL" ]] && continue
                local INJECTED
                INJECTED=$(python3 - "$URL" "$PAYLOAD" "$PARAM_NAMES" << 'PYEOF'
import sys
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
url, payload, param_names = sys.argv[1], sys.argv[2], set(sys.argv[3].split())
parsed = urlparse(url); params = parse_qs(parsed.query, keep_blank_values=True)
injected = False; new_params = {}
for k, v in params.items():
    if k.lower() in param_names: new_params[k] = [payload]; injected = True
    else: new_params[k] = v
if not injected: new_params = {k: [payload] for k in params}
print(urlunparse(parsed._replace(query=urlencode(new_params, doseq=True))))
PYEOF
)
                [[ -z "$INJECTED" ]] && INJECTED="$URL"
                local RESP; RESP=$(curl -s -o /dev/null -w "%{http_code}|%{redirect_url}" \
                    --max-time 5 --max-redirs 0 "$INJECTED" 2>/dev/null)
                local CODE="${RESP%%|*}"; local LOC="${RESP##*|}"
                if echo "$CODE" | grep -qE '^3[0-9]{2}$' && echo "$LOC" | grep -q "evil\.com"; then
                    echo "$INJECTED" >> "$D_REDIR/vulnerable.txt"
                    ((REDIR_COUNT++)) || true
                fi
            done < "$R_CANDS"
            printf '\n\n'
            log_ok_line "${C_WHITE}Open redirect complete. Confirmed: ${C_RED}${BOLD}${REDIR_COUNT}${RESET}"
        fi
    else
        log_info "Open redirect skipped. Enable with --redirect or custom menu."
    fi

    # ── Risk scoring ─────────────────────────────────────────
    # Each live target receives a numeric priority score based on
    # what was found during the scan. Higher scores = review first.
    local SCORE_FILE="$D_REP/risk_score.txt"; > "$SCORE_FILE"

    calcular_score() {
        local tgt="$1"; local score=0; local tags=""
        file_exists_nonempty "$D_SQLI/vulnerable.txt" && \
            grep -qF "$tgt" "$D_SQLI/vulnerable.txt" 2>/dev/null && { score=$((score+3)); tags="$tags SQLi"; }
        file_exists_nonempty "$D_XSS/findings.txt" && \
            grep -qF "$tgt" "$D_XSS/findings.txt"    2>/dev/null && { score=$((score+2)); tags="$tags XSS"; }
        file_exists_nonempty "$D_REDIR/vulnerable.txt" && \
            grep -qF "$tgt" "$D_REDIR/vulnerable.txt" 2>/dev/null && { score=$((score+2)); tags="$tags Redirect"; }
        if file_exists_nonempty "$D_VULN/raw.txt" && grep -qF "$tgt" "$D_VULN/raw.txt" 2>/dev/null; then
            grep -qiE "critical|high" <(grep -F "$tgt" "$D_VULN/raw.txt" 2>/dev/null) 2>/dev/null \
                && { score=$((score+2)); tags="$tags Nuclei-HIGH"; } \
                || { score=$((score+1)); tags="$tags Nuclei"; }
        fi
        grep -qF "$tgt" "$D_WAY/with_params.txt" "$D_CRAWL/with_params.txt" 2>/dev/null \
            && { score=$((score+1)); tags="$tags Params"; }
        file_exists_nonempty "$D_TECH/whatweb.txt" && \
            grep -qiE "WordPress|Laravel|Drupal|Joomla|Jenkins|Grafana|GitLab" "$D_TECH/whatweb.txt" 2>/dev/null && \
            grep -qF "$tgt" "$D_TECH/whatweb.txt" 2>/dev/null && { score=$((score+1)); tags="$tags InterestingTech"; }
        echo "$score|$tgt|$tags"
    }

    if [[ "$ACTIVE_COUNT" -gt 0 ]]; then
        while read -r t; do calcular_score "$t" >> "$SCORE_FILE"; done < "$D_WEB/alive.txt"
        sort -t'|' -k1 -rn "$SCORE_FILE" -o "$SCORE_FILE"
    fi

    # ── PHASE 12 — HTML report generation ───────────────────
    # Produces a self-contained, dark-themed HTML file with
    # a sticky nav sidebar, stats grid, risk ranking and
    # collapsible sections for every phase's output.
    log_phase "12" "Generating HTML report"
    show_progress 98 "Building report..."
    local REPORT="$D_REP/BOUNTY_BOYS_${DOMAIN}.html"

    cat > "$REPORT" << HTML_HEAD
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Bounty Boys — ${DOMAIN}</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@300;400;600;700&family=Space+Grotesk:wght@300;400;500;700&display=swap');
:root{--bg:#09090f;--bg2:#0f0f1a;--bg3:#14141f;--border:#1e1e35;--gold:#ffc940;--cyan:#50dcff;--green:#50ffa0;--red:#ff5064;--orange:#ff8c3c;--purple:#c878ff;--blue:#64a0ff;--gray:#64647a;--text:#e6e6f0;--text-dim:#8888a0;--mono:'JetBrains Mono',monospace;--sans:'Space Grotesk',sans-serif}
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}html{scroll-behavior:smooth}
body{font-family:var(--sans);background:var(--bg);color:var(--text);min-height:100vh;line-height:1.6;font-size:14px}
.wrap{max-width:1320px;margin:0 auto;padding:0 24px 64px}
.hero{position:relative;padding:48px 0 36px;text-align:center;overflow:hidden}
.hero::before{content:'';position:absolute;inset:0;background:radial-gradient(ellipse 70% 50% at 50% 0%,rgba(255,80,100,.06) 0%,transparent 70%),radial-gradient(ellipse 40% 30% at 80% 80%,rgba(80,220,255,.04) 0%,transparent 60%);pointer-events:none}
.hero-ascii{font-family:var(--mono);font-size:clamp(5px,1.1vw,10px);line-height:1.2;white-space:pre;background:linear-gradient(160deg,#ff5064 0%,#ff8c3c 40%,#ffc940 100%);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text;display:inline-block}
.hero-sub{margin-top:16px;font-size:11px;letter-spacing:4px;text-transform:uppercase;color:var(--gray)}
.hero-domain{margin-top:8px;font-size:clamp(18px,3vw,28px);font-weight:700;color:var(--gold);letter-spacing:1px}
.hero-warning{display:inline-block;margin-top:18px;padding:5px 18px;border:1px solid rgba(255,80,100,.4);border-radius:999px;font-size:11px;letter-spacing:2px;text-transform:uppercase;color:var(--red)}
.layout{display:grid;grid-template-columns:200px 1fr;gap:28px;margin-top:32px;align-items:start}
.nav{position:sticky;top:24px;background:var(--bg2);border:1px solid var(--border);border-radius:12px;padding:16px 0}
.nav-item{display:flex;align-items:center;gap:10px;padding:8px 16px;font-size:11px;font-family:var(--mono);color:var(--text-dim);text-decoration:none;border-left:2px solid transparent;transition:all .15s}
.nav-item:hover{color:var(--cyan);border-left-color:var(--cyan);background:rgba(80,220,255,.04)}
.nav-item .num{color:var(--gray);font-size:10px}
.nav-section{padding:14px 16px 4px;font-size:9px;letter-spacing:2px;text-transform:uppercase;color:var(--gray)}
@media(max-width:900px){.layout{grid-template-columns:1fr}.nav{display:none}}
.card{background:var(--bg2);border:1px solid var(--border);border-radius:14px;padding:24px 28px;margin-bottom:20px;position:relative;overflow:hidden;animation:fadeUp .4s ease both}
.card::before{content:'';position:absolute;top:0;left:0;right:0;height:1px;background:linear-gradient(90deg,transparent,rgba(255,200,60,.3),transparent)}
.card-title{font-size:13px;font-weight:600;color:var(--cyan);letter-spacing:.5px;margin-bottom:16px;display:flex;align-items:center;gap:8px}
.badge{display:inline-block;background:rgba(255,200,60,.1);color:var(--gold);border:1px solid rgba(255,200,60,.3);padding:1px 8px;border-radius:999px;font-size:10px;font-family:var(--mono);font-weight:700}
.badge-red{background:rgba(255,80,100,.1);color:var(--red);border-color:rgba(255,80,100,.3)}
.badge-green{background:rgba(80,255,160,.1);color:var(--green);border-color:rgba(80,255,160,.3)}
.badge-blue{background:rgba(100,160,255,.1);color:var(--blue);border-color:rgba(100,160,255,.3)}
.stats{display:grid;grid-template-columns:repeat(auto-fill,minmax(120px,1fr));gap:12px;margin-bottom:4px}
.stat{background:var(--bg3);border:1px solid var(--border);border-radius:10px;padding:16px 14px;text-align:center}
.stat-n{font-family:var(--mono);font-size:26px;font-weight:700;line-height:1;background:linear-gradient(135deg,var(--gold),var(--orange));-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text}
.stat-n.danger{background:linear-gradient(135deg,#ff5064,#ff8c3c);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text}
.stat-n.ok{background:linear-gradient(135deg,#50ffa0,#50dcff);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text}
.stat-n.info{background:linear-gradient(135deg,#64a0ff,#c878ff);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text}
.stat-l{font-size:9px;letter-spacing:1.5px;text-transform:uppercase;color:var(--text-dim);margin-top:4px}
.risk-item{display:flex;align-items:center;gap:10px;padding:7px 0;border-bottom:1px solid rgba(255,255,255,.03)}
.risk-score{font-family:var(--mono);font-size:11px;font-weight:700;width:26px;text-align:right;flex-shrink:0}
.risk-bar{height:5px;border-radius:3px;background:linear-gradient(90deg,var(--red),var(--orange))}
.risk-url{font-family:var(--mono);font-size:11px;color:var(--blue);flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.risk-url a{color:inherit;text-decoration:none}.risk-url a:hover{color:var(--cyan)}
.risk-tags{font-size:10px;color:var(--gray);font-family:var(--mono);flex-shrink:0}
.url-list{list-style:none;max-height:380px;overflow-y:auto}
.url-list li,.url-list-full li{font-family:var(--mono);font-size:11px;padding:5px 8px;border-bottom:1px solid rgba(255,255,255,.03);word-break:break-all}
.url-list li:hover,.url-list-full li:hover{background:rgba(80,220,255,.04)}
.url-list-full{list-style:none}
.url-list a,.url-list-full a{color:var(--blue);text-decoration:none}
.url-list a:hover,.url-list-full a:hover{color:var(--cyan)}
.scroll-hint{font-size:10px;color:var(--gray);margin-top:4px;font-style:italic}
.vuln-item{display:flex;gap:8px;align-items:flex-start;padding:8px 10px;margin-bottom:4px;border-radius:6px;border:1px solid var(--border);font-family:var(--mono);font-size:11px;background:var(--bg3);word-break:break-all}
.vuln-item.crit{border-left:3px solid var(--red);background:rgba(255,80,100,.04)}
.vuln-item.high{border-left:3px solid var(--orange);background:rgba(255,140,60,.04)}
.vuln-item.med{border-left:3px solid var(--gold);background:rgba(255,200,60,.04)}
.vuln-item.low{border-left:3px solid var(--blue);background:rgba(100,160,255,.04)}
.sev{font-weight:700;flex-shrink:0;font-size:10px;padding:1px 6px;border-radius:4px;margin-top:1px}
.sev.crit{background:rgba(255,80,100,.2);color:var(--red)}.sev.high{background:rgba(255,140,60,.2);color:var(--orange)}
.sev.med{background:rgba(255,200,60,.2);color:var(--gold)}.sev.low{background:rgba(100,160,255,.2);color:var(--blue)}
.sev.info{background:rgba(100,100,130,.2);color:var(--gray)}
.info-tbl{width:100%;border-collapse:collapse}
.info-tbl td{padding:7px 0;border-bottom:1px solid rgba(255,255,255,.04);font-size:12px;vertical-align:top}
.info-tbl td:first-child{color:var(--text-dim);width:180px;font-size:11px}
code{font-family:var(--mono);font-size:11px;background:var(--bg3);padding:2px 5px;border-radius:4px}
.pill{display:inline-flex;align-items:center;padding:3px 10px;border-radius:999px;font-size:10px;font-weight:600;margin:2px}
.pill-on{background:rgba(80,255,160,.08);color:var(--green);border:1px solid rgba(80,255,160,.25)}
.pill-off{background:rgba(255,80,100,.08);color:var(--red);border:1px solid rgba(255,80,100,.25)}
.cols-2{display:grid;grid-template-columns:1fr 1fr;gap:20px}
.cols-3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:16px}
@media(max-width:900px){.cols-2,.cols-3{grid-template-columns:1fr}}
.tech-tag{display:inline-block;padding:3px 10px;border-radius:6px;font-size:11px;font-family:var(--mono);margin:3px;background:var(--bg3);border:1px solid var(--border);color:var(--text-dim)}
details{margin:8px 0}
details>summary{cursor:pointer;list-style:none;padding:7px 12px;background:var(--bg3);border:1px solid var(--border);border-radius:6px;font-size:11px;color:var(--text-dim);user-select:none;transition:all .15s}
details>summary::-webkit-details-marker{display:none}
details>summary::before{content:'> ';font-size:9px;color:var(--gray)}
details[open]>summary::before{content:'v '}
details>summary:hover{color:var(--cyan);border-color:rgba(80,220,255,.3)}
details[open]>summary{border-bottom-left-radius:0;border-bottom-right-radius:0}
.details-body{background:var(--bg);border:1px solid var(--border);border-top:none;border-radius:0 0 6px 6px;padding:12px}
pre{font-family:var(--mono);font-size:10px;line-height:1.5;background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:12px;overflow-x:auto;white-space:pre-wrap;word-break:break-all;color:var(--text-dim)}
.gf-card{background:var(--bg3);border:1px solid var(--border);border-radius:10px;padding:14px}
.gf-title{font-size:12px;font-weight:600;margin-bottom:10px}
.fuzz-entry{padding:6px 10px;border-radius:4px;background:var(--bg3);border:1px solid var(--border);margin:3px 0;font-family:var(--mono);font-size:11px;display:flex;gap:10px;align-items:center}
.s200{color:var(--green)}.s301{color:var(--gold)}.s403{color:var(--orange)}
::-webkit-scrollbar{width:5px;height:5px}::-webkit-scrollbar-track{background:var(--bg2)}::-webkit-scrollbar-thumb{background:var(--border);border-radius:99px}
.footer{text-align:center;padding:32px 0 0;font-size:11px;color:var(--gray)}.footer span{color:var(--gold)}
@keyframes fadeUp{from{opacity:0;transform:translateY(16px)}to{opacity:1;transform:translateY(0)}}
</style></head><body><div class="wrap">
<div class="hero">
  <div class="hero-ascii">BOUNTY BOYS</div>
  <div class="hero-sub">Reconnaissance Report</div>
  <div class="hero-domain">${DOMAIN}</div>
  <div class="hero-warning">USE ONLY ON AUTHORIZED TARGETS</div>
</div>
<div class="layout">
<nav class="nav">
  <div class="nav-section">Info</div>
  <a class="nav-item" href="#info"><span class="num">00</span> Scan</a>
  <a class="nav-item" href="#summary"><span class="num">S</span> Summary</a>
  <a class="nav-item" href="#risk"><span class="num">*</span> Risk</a>
  <div class="nav-section">Recon</div>
  <a class="nav-item" href="#subs"><span class="num">01</span> Subdomains</a>
  <a class="nav-item" href="#web"><span class="num">02</span> Services</a>
  <a class="nav-item" href="#tech"><span class="num">03</span> Technologies</a>
  <a class="nav-item" href="#wayback"><span class="num">04</span> Wayback</a>
  <a class="nav-item" href="#crawl"><span class="num">05</span> Crawling</a>
  <a class="nav-item" href="#gf"><span class="num">06</span> gf params</a>
  <div class="nav-section">Active analysis</div>
  <a class="nav-item" href="#fuzzing"><span class="num">07</span> Fuzzing</a>
  <a class="nav-item" href="#nuclei"><span class="num">08</span> Nuclei</a>
  <a class="nav-item" href="#sqlmap"><span class="num">09</span> SQLi</a>
  <a class="nav-item" href="#xss"><span class="num">10</span> XSS</a>
  <a class="nav-item" href="#redirect"><span class="num">11</span> Redirect</a>
</nav>
<div class="content">
HTML_HEAD

    local FUZZING_PILL="pill-on"
    [[ "$RUN_FUZZING" == false || "$PASSIVE_ONLY" == true ]] && FUZZING_PILL="pill-off"
    local KATANA_PILL="pill-off"
    check_cmd katana && [[ "$PASSIVE_ONLY" == false ]] && KATANA_PILL="pill-on"
    local GF_PILL="pill-off"; check_cmd gf && GF_PILL="pill-on"

    cat >> "$REPORT" << HTML_INFO
<div class="card" id="info">
  <div class="card-title">Scan information</div>
  <table class="info-tbl">
    <tr><td>Domain</td><td><strong style="color:var(--gold)">${DOMAIN}</strong></td></tr>
    <tr><td>Date</td><td>$(date)</td></tr>
    <tr><td>Directory</td><td><code>${WORKDIR}</code></td></tr>
    <tr><td>Mode</td><td>$([ "$PASSIVE_ONLY" = true ] && echo '<span style="color:var(--blue)">Passive Only</span>' || echo '<span style="color:var(--green)">Full</span>')</td></tr>
    <tr><td>Threads</td><td><code>${THREADS}</code></td></tr>
    <tr><td>Modules</td><td>
      <span class="pill $([ "$RUN_NUCLEI"   = true ] && echo 'pill-on' || echo 'pill-off')">Nuclei</span>
      <span class="pill ${FUZZING_PILL}">Fuzzing</span>
      <span class="pill $([ "$RUN_SQLMAP"   = true ] && echo 'pill-on' || echo 'pill-off')">SQLMap</span>
      <span class="pill $([ "$RUN_XSS"      = true ] && echo 'pill-on' || echo 'pill-off')">dalfox</span>
      <span class="pill $([ "$RUN_REDIRECT" = true ] && echo 'pill-on' || echo 'pill-off')">Redirect</span>
      <span class="pill $([ "$RUN_WAYBACK"  = true ] && echo 'pill-on' || echo 'pill-off')">Wayback</span>
      <span class="pill ${KATANA_PILL}">Katana</span>
      <span class="pill ${GF_PILL}">gf</span>
    </td></tr>
  </table>
</div>
<div class="card" id="summary">
  <div class="card-title">Executive summary</div>
  <div class="stats">
    <div class="stat"><div class="stat-n">${TOTAL_SUBS}</div><div class="stat-l">Subdomains</div></div>
    <div class="stat"><div class="stat-n ok">${ACTIVE_COUNT}</div><div class="stat-l">Live</div></div>
    <div class="stat"><div class="stat-n info">${WAY_TOTAL}</div><div class="stat-l">Wayback URLs</div></div>
    <div class="stat"><div class="stat-n">${WAY_INTERESTING}</div><div class="stat-l">Sensitive</div></div>
    <div class="stat"><div class="stat-n info">${CRAWL_URLS}</div><div class="stat-l">Crawled URLs</div></div>
    <div class="stat"><div class="stat-n info">${CRAWL_JS}</div><div class="stat-l">JS Files</div></div>
    <div class="stat"><div class="stat-n">${GF_SQLI}</div><div class="stat-l">SQLi cand.</div></div>
    <div class="stat"><div class="stat-n">${GF_XSS}</div><div class="stat-l">XSS cand.</div></div>
    <div class="stat"><div class="stat-n danger">${NUCLEI_COUNT}</div><div class="stat-l">Nuclei</div></div>
    <div class="stat"><div class="stat-n danger">${SQLI_COUNT}</div><div class="stat-l">SQLi confirmed</div></div>
    <div class="stat"><div class="stat-n danger">${XSS_COUNT}</div><div class="stat-l">XSS confirmed</div></div>
    <div class="stat"><div class="stat-n danger">${REDIR_COUNT}</div><div class="stat-l">Redirect</div></div>
  </div>
</div>
HTML_INFO

    printf '<div class="card" id="risk">\n' >> "$REPORT"
    printf '  <div class="card-title">Risk prioritization <span style="font-size:10px;color:var(--gray);font-weight:400;margin-left:8px">SQLi+3 XSS+2 Redirect+2 Nuclei-HIGH+2 Nuclei+1 Params+1 Tech+1</span></div>\n' >> "$REPORT"
    if [[ -s "$SCORE_FILE" ]]; then
        while IFS='|' read -r score target tags; do
            [[ -z "$target" ]] && continue
            local bw=$(( score * 18 )); [[ "$bw" -gt 200 ]] && bw=200; [[ "$bw" -lt 4 ]] && bw=4
            local sc='var(--gray)'; [[ "$score" -ge 2 ]] && sc='var(--orange)'; [[ "$score" -ge 4 ]] && sc='var(--red)'
            printf '  <div class="risk-item"><span class="risk-score" style="color:%s">[%s]</span><div style="flex-shrink:0"><div class="risk-bar" style="width:%spx"></div></div><span class="risk-url"><a href="%s" target="_blank" rel="noopener">%s</a></span><span class="risk-tags">%s</span></div>\n' \
                "$sc" "$score" "$bw" "$target" "$target" "$tags" >> "$REPORT"
        done < "$SCORE_FILE"
    else
        printf '  <p style="color:var(--gray);font-size:12px">No scoring data available.</p>\n' >> "$REPORT"
    fi
    printf '</div>\n' >> "$REPORT"

    printf '<div class="cols-2">\n' >> "$REPORT"
    printf '<div class="card" id="subs"><div class="card-title">Subdomains <span class="badge">%s</span></div>\n' "$TOTAL_SUBS" >> "$REPORT"
    printf '<p class="scroll-hint">amass · assetfinder · subfinder</p><ul class="url-list" style="margin-top:10px">\n' >> "$REPORT"
    while read -r line; do printf '<li>%s</li>\n' "$line" >> "$REPORT"; done < "$D_SUB/all.txt" 2>/dev/null || true
    printf '</ul></div>\n' >> "$REPORT"
    printf '<div class="card" id="web"><div class="card-title">Live services <span class="badge badge-green">%s</span></div>\n' "$ACTIVE_COUNT" >> "$REPORT"
    printf '<p class="scroll-hint">httpx — status · title · server</p><ul class="url-list" style="margin-top:10px">\n' >> "$REPORT"
    if file_exists_nonempty "$D_WEB/httpx_detailed.txt"; then
        while read -r line; do
            local u; u=$(echo "$line" | awk '{print $1}')
            local rest; rest=$(echo "$line" | cut -d' ' -f2-)
            printf '<li><a href="%s" target="_blank" rel="noopener">%s</a> <span style="color:var(--gray);font-size:10px">%s</span></li>\n' "$u" "$u" "$rest" >> "$REPORT"
        done < "$D_WEB/httpx_detailed.txt"
    else
        printf '<li style="color:var(--gray)">No live services found.</li>\n' >> "$REPORT"
    fi
    printf '</ul></div></div>\n' >> "$REPORT"

    printf '<div class="card" id="tech"><div class="card-title">Detected technologies</div><div style="margin-bottom:14px">\n' >> "$REPORT"
    file_exists_nonempty "$D_TECH/whatweb.txt" && \
        grep -Eo '\[[^]]*\]' "$D_TECH/whatweb.txt" 2>/dev/null \
        | grep -v '^\[\]$' | sort | uniq -c | sort -rn | head -25 \
        | while read -r cnt tech; do
            printf '<span class="tech-tag">%s <span class="badge">%s</span></span>\n' \
                "$(echo "$tech" | tr -d '[]')" "$cnt" >> "$REPORT"
          done
    printf '</div><details><summary>Full WhatWeb output</summary><div class="details-body"><pre>' >> "$REPORT"
    if file_exists_nonempty "$D_TECH/whatweb.txt"; then
        python3 -c "
import sys, html
with open('$D_TECH/whatweb.txt', 'r', errors='replace') as f:
    sys.stdout.write(html.escape(f.read()))
" >> "$REPORT" 2>/dev/null
    else
        printf 'No data.' >> "$REPORT"
    fi
    printf '</pre></div></details></div>\n' >> "$REPORT"

    printf '<div class="card" id="wayback"><div class="card-title">Wayback Machine <span class="badge">%s URLs</span> <span class="badge badge-red">%s sensitive</span></div>\n' "$WAY_TOTAL" "$WAY_INTERESTING" >> "$REPORT"
    printf '<div class="cols-2"><div><p style="font-size:11px;color:var(--text-dim);margin-bottom:8px">Sensitive files (%s)</p><ul class="url-list">\n' "$WAY_INTERESTING" >> "$REPORT"
    if file_exists_nonempty "$D_WAY/sensitive.txt"; then
        while read -r url; do printf '<li><a href="%s" target="_blank" rel="noopener">%s</a></li>\n' "$url" "$url" >> "$REPORT"; done < "$D_WAY/sensitive.txt"
    else printf '<li style="color:var(--gray)">No sensitive files found.</li>\n' >> "$REPORT"; fi
    printf '</ul></div><div><p style="font-size:11px;color:var(--text-dim);margin-bottom:8px">With GET parameters (%s)</p><ul class="url-list">\n' "$WAY_PARAMS" >> "$REPORT"
    if file_exists_nonempty "$D_WAY/with_params.txt"; then
        while read -r url; do printf '<li><a href="%s" target="_blank" rel="noopener">%s</a></li>\n' "$url" "$url" >> "$REPORT"; done < "$D_WAY/with_params.txt"
    else printf '<li style="color:var(--gray)">No parameterized URLs.</li>\n' >> "$REPORT"; fi
    printf '</ul></div></div><details style="margin-top:12px"><summary>All historical URLs (%s)</summary><div class="details-body"><ul class="url-list-full">\n' "$WAY_TOTAL" >> "$REPORT"
    file_exists_nonempty "$D_WAY/urls.txt" && while read -r url; do
        printf '<li><a href="%s" target="_blank" rel="noopener">%s</a></li>\n' "$url" "$url" >> "$REPORT"
    done < "$D_WAY/urls.txt"
    printf '</ul></div></details></div>\n' >> "$REPORT"

    printf '<div class="card" id="crawl"><div class="card-title">Crawling — Katana <span class="badge">%s URLs</span> <span class="badge badge-blue">%s JS</span></div>\n' "$CRAWL_URLS" "$CRAWL_JS" >> "$REPORT"
    printf '<div class="cols-2"><div><p style="font-size:11px;color:var(--text-dim);margin-bottom:8px">JS files (%s)</p><ul class="url-list">\n' "$CRAWL_JS" >> "$REPORT"
    if file_exists_nonempty "$D_CRAWL/js.txt"; then
        while read -r url; do printf '<li><a href="%s" target="_blank" rel="noopener">%s</a></li>\n' "$url" "$url" >> "$REPORT"; done < "$D_CRAWL/js.txt"
    else printf '<li style="color:var(--gray)">No JS files found.</li>\n' >> "$REPORT"; fi
    printf '</ul></div><div><p style="font-size:11px;color:var(--text-dim);margin-bottom:8px">With parameters (%s)</p><ul class="url-list">\n' "$CRAWL_PARAMS" >> "$REPORT"
    if file_exists_nonempty "$D_CRAWL/with_params.txt"; then
        while read -r url; do printf '<li><a href="%s" target="_blank" rel="noopener">%s</a></li>\n' "$url" "$url" >> "$REPORT"; done < "$D_CRAWL/with_params.txt"
    else printf '<li style="color:var(--gray)">No parameterized URLs.</li>\n' >> "$REPORT"; fi
    printf '</ul></div></div><details style="margin-top:12px"><summary>All crawled URLs (%s)</summary><div class="details-body"><ul class="url-list-full">\n' "$CRAWL_URLS" >> "$REPORT"
    file_exists_nonempty "$D_CRAWL/all.txt" && while read -r url; do
        printf '<li><a href="%s" target="_blank" rel="noopener">%s</a></li>\n' "$url" "$url" >> "$REPORT"
    done < "$D_CRAWL/all.txt"
    printf '</ul></div></details></div>\n' >> "$REPORT"

    printf '<div class="card" id="gf"><div class="card-title">Parameter classification (gf)</div><div class="cols-3">\n' >> "$REPORT"
    _gf_card() {
        local tipo="$1" icon="$2" file="$3" count="$4" color="$5"
        printf '<div class="gf-card"><div class="gf-title" style="color:%s">%s %s <span class="badge">%s</span></div><ul class="url-list">\n' "$color" "$icon" "$tipo" "$count" >> "$REPORT"
        if file_exists_nonempty "$file"; then
            while read -r url; do printf '<li><a href="%s" target="_blank" rel="noopener">%s</a></li>\n' "$url" "$url" >> "$REPORT"; done < "$file"
        else printf '<li style="color:var(--gray)">No candidates.</li>\n' >> "$REPORT"; fi
        printf '</ul></div>\n' >> "$REPORT"
    }
    _gf_card "SQLi"     "INJ" "$D_GF/sqli.txt"     "$GF_SQLI"  "var(--red)"
    _gf_card "XSS"      "XSS" "$D_GF/xss.txt"      "$GF_XSS"   "var(--orange)"
    _gf_card "Redirect" "RDR" "$D_GF/redirect.txt"  "$GF_REDIR" "var(--blue)"
    _gf_card "SSRF"     "SRF" "$D_GF/ssrf.txt"      "$GF_SSRF"  "var(--purple)"
    _gf_card "RCE"      "RCE" "$D_GF/rce.txt"       "$GF_RCE"   "var(--red)"
    printf '</div></div>\n' >> "$REPORT"

    printf '<div class="card" id="nuclei"><div class="card-title">Nuclei <span class="badge badge-red">%s findings</span> <span class="badge">%s unique</span></div>\n' "$NUCLEI_COUNT" "$NUCLEI_DEDUP" >> "$REPORT"
    if file_exists_nonempty "$D_VULN/dedup.txt" && [[ "$NUCLEI_DEDUP" -gt 0 ]]; then
        while read -r line; do
            local sev; sev=$(echo "$line" | grep -oP '(?<=\[)[^\]]+(?=\])' | sed -n '3p' | tr '[:upper:]' '[:lower:]')
            local tpl; tpl=$(echo "$line" | grep -oP '(?<=\[)[^\]]+(?=\])' | head -1)
            local url; url=$(echo "$line" | awk '{print $NF}')
            local sc="info"
            case "$sev" in critical) sc="crit";; high) sc="high";; medium) sc="med";; low) sc="low";; esac
            printf '<div class="vuln-item %s"><span class="sev %s">%s</span><span><strong>%s</strong> - <a href="%s" target="_blank" rel="noopener" style="color:var(--blue)">%s</a></span></div>\n' \
                "$sc" "$sc" "${sev:-info}" "$tpl" "$url" "$url" >> "$REPORT"
        done < "$D_VULN/dedup.txt"
    else
        printf '<p style="color:var(--gray);font-size:12px">No findings or Nuclei disabled.</p>\n' >> "$REPORT"
    fi
    printf '</div>\n' >> "$REPORT"

    printf '<div class="card" id="sqlmap"><div class="card-title">SQLMap — SQL injection <span class="badge badge-red">%s confirmed</span></div>\n' "$SQLI_COUNT" >> "$REPORT"
    if [[ "$RUN_SQLMAP" == false ]]; then
        printf '<p style="color:var(--gray);font-size:12px">SQLMap not enabled. Use --sqlmap or custom menu.</p>\n' >> "$REPORT"
    elif [[ "$SQLI_COUNT" -eq 0 ]]; then
        printf '<p style="color:var(--gray);font-size:12px">No SQL injections detected.</p>\n' >> "$REPORT"
    else
        file_exists_nonempty "$D_SQLI/vulnerable.txt" && while read -r url; do
            printf '<div class="vuln-item high"><span class="sev high">SQLi</span><a href="%s" target="_blank" rel="noopener" style="color:var(--blue)">%s</a></div>\n' "$url" "$url" >> "$REPORT"
        done < "$D_SQLI/vulnerable.txt"
    fi
    printf '</div>\n' >> "$REPORT"

    printf '<div class="card" id="xss"><div class="card-title">dalfox — XSS <span class="badge badge-red">%s confirmed</span></div>\n' "$XSS_COUNT" >> "$REPORT"
    if [[ "$RUN_XSS" == false ]]; then
        printf '<p style="color:var(--gray);font-size:12px">dalfox not enabled. Use --xss or custom menu.</p>\n' >> "$REPORT"
    elif [[ "$XSS_COUNT" -eq 0 ]]; then
        printf '<p style="color:var(--gray);font-size:12px">No XSS detected.</p>\n' >> "$REPORT"
    else
        grep '\[V\]' "$D_XSS/findings.txt" 2>/dev/null | while read -r line; do
            printf '<div class="vuln-item high"><span class="sev high">XSS</span>%s</div>\n' "$line" >> "$REPORT"
        done
        printf '<details style="margin-top:10px"><summary>Full dalfox output</summary><div class="details-body"><pre>' >> "$REPORT"
        cat "$D_XSS/findings.txt" 2>/dev/null >> "$REPORT"
        printf '</pre></div></details>\n' >> "$REPORT"
    fi
    printf '</div>\n' >> "$REPORT"

    printf '<div class="card" id="redirect"><div class="card-title">Open redirect <span class="badge badge-red">%s confirmed</span></div>\n' "$REDIR_COUNT" >> "$REPORT"
    if [[ "$RUN_REDIRECT" == false ]]; then
        printf '<p style="color:var(--gray);font-size:12px">Open redirect not enabled. Use --redirect or custom menu.</p>\n' >> "$REPORT"
    elif [[ "$REDIR_COUNT" -eq 0 ]]; then
        printf '<p style="color:var(--gray);font-size:12px">No open redirects detected.</p>\n' >> "$REPORT"
    else
        file_exists_nonempty "$D_REDIR/vulnerable.txt" && while read -r url; do
            printf '<div class="vuln-item high"><span class="sev high">REDIR</span><a href="%s" target="_blank" rel="noopener" style="color:var(--blue)">%s</a></div>\n' "$url" "$url" >> "$REPORT"
        done < "$D_REDIR/vulnerable.txt"
    fi
    printf '</div>\n' >> "$REPORT"

    printf '<div class="card" id="fuzzing"><div class="card-title">Fuzzing <span class="badge">%s JSON</span></div>\n' "$FUZZ_JSON" >> "$REPORT"
    printf '<p style="font-size:11px;color:var(--text-dim);margin-bottom:12px">ffuf + raft-small + targets filtered to the scanned domain</p>\n' >> "$REPORT"
    if ls "$D_FUZZ"/*.json > /dev/null 2>&1; then
        for jf in "$D_FUZZ"/*.json; do
            [[ -f "$jf" ]] || continue
            local jname; jname=$(basename "${jf%.json}")
            local jcount; jcount=$(python3 -c "import json;d=json.load(open('$jf'));print(len(d.get('results',[])))" 2>/dev/null || echo "?")
            printf '<details style="margin-bottom:6px"><summary>%s — %s results</summary><div class="details-body">\n' "$jname" "$jcount" >> "$REPORT"
            python3 - "$jf" >> "$REPORT" << 'PYEOF'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    for r in d.get('results', []):
        url = r.get('url',''); s = r.get('status', 0); l = r.get('length', 0)
        sc = 's200' if s == 200 else ('s301' if s in (301,302) else 's403')
        print(f'<div class="fuzz-entry"><span class="{sc}">[{s}]</span><a href="{url}" target="_blank" rel="noopener" style="color:var(--blue);font-family:var(--mono);font-size:11px">{url}</a><span style="color:var(--gray);font-size:10px">{l}b</span></div>')
except Exception as e:
    print(f'<p style="color:var(--gray);font-size:11px">Error: {e}</p>')
PYEOF
            printf '</div></details>\n' >> "$REPORT"
        done
    else
        printf '<p style="color:var(--gray);font-size:12px">No results or fuzzing disabled.</p>\n' >> "$REPORT"
    fi
    printf '</div>\n' >> "$REPORT"

    local END_TIME; END_TIME=$(date +%s)
    local DUR=$(( END_TIME - START_TIME ))
    local M=$(( DUR / 60 )); local S=$(( DUR % 60 ))

    printf '</div></div>\n' >> "$REPORT"
    printf '<div class="footer">Bounty Boys — Marcos Rodriguez Rodriguez — <span>%s</span> — %s — %sm %ss</div>\n' \
        "$DOMAIN" "$(date)" "$M" "$S" >> "$REPORT"
    printf '</div></body></html>\n' >> "$REPORT"

    # ── Final summary ────────────────────────────────────────
    printf '\n'
    python3 - "$DOMAIN" "$M" "$S" << 'PYEOF'
import sys
d, m, s = sys.argv[1], sys.argv[2], sys.argv[3]
g = "\033[38;2;80;255;160m"; c = "\033[38;2;80;220;255m"; rs = "\033[0m"; b = "\033[1m"
bar = "─" * 56
print(f"\n{c}{bar}{rs}")
print(f"{b}{g}  DONE  {d}  ·  {m}m {s}s{rs}")
print(f"{c}{bar}{rs}")
PYEOF

    printf " ${C_CYAN}Directory:${RESET} %s\n" "$WORKDIR"
    printf " ${C_CYAN}Report:${RESET}    %s\n\n" "$REPORT"
    printf " ${C_GRAY}%-26s${RESET} ${C_WHITE}%s${RESET}\n" "Subdomains"          "$TOTAL_SUBS"
    printf " ${C_GRAY}%-26s${RESET} ${C_WHITE}%s${RESET}\n" "Live services"       "$ACTIVE_COUNT"
    printf " ${C_GRAY}%-26s${RESET} ${C_WHITE}%s${RESET}\n" "Wayback URLs"        "$WAY_TOTAL"
    printf " ${C_GRAY}%-26s${RESET} ${C_WHITE}%s${RESET}\n" "Sensitive files"     "$WAY_INTERESTING"
    printf " ${C_GRAY}%-26s${RESET} ${C_WHITE}%s${RESET}\n" "Crawled URLs"        "$CRAWL_URLS"
    printf " ${C_GRAY}%-26s${RESET} ${C_WHITE}%s${RESET}\n" "JS files"            "$CRAWL_JS"
    printf " ${C_GRAY}%-26s${RESET} ${C_RED}%s${RESET}\n"   "Nuclei findings"     "$NUCLEI_COUNT ($NUCLEI_DEDUP unique)"
    printf " ${C_GRAY}%-26s${RESET} ${C_RED}%s${RESET}\n"   "SQLi confirmed"      "$SQLI_COUNT"
    printf " ${C_GRAY}%-26s${RESET} ${C_RED}%s${RESET}\n"   "XSS confirmed"       "$XSS_COUNT"
    printf " ${C_GRAY}%-26s${RESET} ${C_RED}%s${RESET}\n"   "Open redirects"      "$REDIR_COUNT"
    printf '\n'
    echo "$(date +%Y-%m-%d) $DOMAIN $DUR" >> "$HISTORIAL"
}

# ════════════════════════════════════════════════════════════
#  MULTI-DOMAIN LOOP
# ════════════════════════════════════════════════════════════
TOTAL_DOMAINS=${#DOMAIN_LIST[@]}
[[ "$TOTAL_DOMAINS" -gt 1 ]] && \
    printf " ${C_CYAN}${BOLD}Processing %s domains...${RESET}\n\n" "$TOTAL_DOMAINS"

for idx in "${!DOMAIN_LIST[@]}"; do
    local_domain="${DOMAIN_LIST[$idx]}"
    [[ "$TOTAL_DOMAINS" -gt 1 ]] && \
        printf "\n ${C_GRAY}[%s/%s]${RESET} ${C_GOLD}${BOLD}%s${RESET}\n" \
            "$(( idx + 1 ))" "$TOTAL_DOMAINS" "$local_domain"
    procesar_dominio "$local_domain"
done

[[ "$TOTAL_DOMAINS" -gt 1 ]] && \
    printf "\n ${C_GREEN}${BOLD}All domains complete.${RESET}\n"

printf " ${C_ORANGE}${BOLD}!${RESET} ${C_GRAY}Review findings manually. Happy hunting.${RESET}\n\n"
exit 0
