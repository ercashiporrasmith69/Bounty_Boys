#!/usr/bin/env bash
# ============================================================
#  Bounty Boys — setup.sh
#  Author: Marcos Rodríguez Rodríguez
#
#  Installs all dependencies required by recon.sh:
#    Go, system packages, Go-based security tools,
#    gf patterns, SecLists and Nuclei templates.
#
#  Compatible: Kali Linux · Parrot OS · Ubuntu 22.04+
#  Run as a normal user (sudo is invoked where needed)
# ============================================================

set -euo pipefail

# ── TrueColor helpers ────────────────────────────────────────
tc() { printf "\033[38;2;%s;%s;%sm" "$1" "$2" "$3"; }
RESET="\033[0m"; BOLD="\033[1m"

C_GOLD=$(tc 255 200 50);   C_CYAN=$(tc 80 220 255)
C_GREEN=$(tc 80 255 160);  C_RED=$(tc 255 80 100)
C_ORANGE=$(tc 255 140 60); C_PURPLE=$(tc 180 100 255)
C_GRAY=$(tc 120 120 150);  C_WHITE=$(tc 230 230 245)

# ── Log helpers ──────────────────────────────────────────────
log_info()  { printf " ${C_CYAN}${BOLD}◆${RESET} ${C_WHITE}%s${RESET}\n" "$1"; }
log_ok()    { printf " ${C_GREEN}${BOLD}✔${RESET} ${C_WHITE}%s${RESET}\n" "$1"; }
log_warn()  { printf " ${C_ORANGE}${BOLD}⚡${RESET} ${C_WHITE}%s${RESET}\n" "$1"; }
log_error() { printf " ${C_RED}${BOLD}✘${RESET} ${C_WHITE}%s${RESET}\n" "$1"; }
log_skip()  { printf " ${C_GRAY}${BOLD}–${RESET} ${C_GRAY}%s${RESET}\n" "$1"; }
log_step()  { printf "\n${C_PURPLE}${BOLD}▸ %s${RESET}\n" "$1"; }

# ── Spinner ──────────────────────────────────────────────────
SPINNER_PID=""

spinner_start() {
    local msg="$1"
    local frames=("⠋" "⠙" "⠹" "⠸" "⠼" "⠴" "⠦" "⠧" "⠇" "⠏")
    (
        local i=0
        while true; do
            printf "\r ${C_CYAN}${BOLD}%s${RESET} ${C_WHITE}%s${RESET}   " \
                "${frames[$((i % 10))]}" "$msg"
            sleep 0.08
            ((i++))
        done
    ) &
    SPINNER_PID=$!
}

spinner_stop() {
    if [[ -n "$SPINNER_PID" ]]; then
        kill "$SPINNER_PID" 2>/dev/null || true
        wait "$SPINNER_PID" 2>/dev/null || true
        SPINNER_PID=""
        printf "\r\033[2K"
    fi
}

trap 'spinner_stop' EXIT

# ── Banner — same ASCII art as recon.sh ─────────────────────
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
    '        .::  .clc.    .,  Od:;;:.      ,::;;;c, c;;;:. \'cl::col.   c:;;;:\'  d. \'o;::;;::;;kxc;::;:::l   ..  \':..',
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

# ── Environment detection ────────────────────────────────────
detect_shell() {
    SHELL_NAME=$(basename "${SHELL:-bash}")
    case "$SHELL_NAME" in
        bash) SHELL_RC="$HOME/.bashrc"  ;;
        zsh)  SHELL_RC="$HOME/.zshrc"   ;;
        fish) SHELL_RC="$HOME/.config/fish/config.fish" ;;
        ksh)  SHELL_RC="$HOME/.kshrc"   ;;
        *)    SHELL_RC="$HOME/.profile"  ;;
    esac
}

detect_distro() {
    if   command -v apt-get &>/dev/null; then PKG_MGR="apt"
    elif command -v dnf     &>/dev/null; then PKG_MGR="dnf"
    elif command -v pacman  &>/dev/null; then PKG_MGR="pacman"
    else PKG_MGR="unknown"
    fi
}

pkg_install() {
    case "$PKG_MGR" in
        apt)    sudo apt-get install -y -qq "$@" > /dev/null 2>&1 ;;
        dnf)    sudo dnf install -y -q "$@" > /dev/null 2>&1 ;;
        pacman) sudo pacman -S --noconfirm --quiet "$@" > /dev/null 2>&1 ;;
        *)      log_warn "Unknown package manager — install manually: $*" ;;
    esac
}

# Add Go binary paths to the user's shell RC file if not already present
add_go_path() {
    local go_line='export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin'
    [[ "$SHELL_NAME" == "fish" ]] && \
        go_line='set -gx PATH $PATH /usr/local/go/bin $HOME/go/bin'
    if ! grep -qF '/usr/local/go/bin' "$SHELL_RC" 2>/dev/null; then
        mkdir -p "$(dirname "$SHELL_RC")"
        echo "$go_line" >> "$SHELL_RC"
        log_ok "PATH added to $SHELL_RC"
    else
        log_skip "PATH already present in $SHELL_RC"
    fi
}

check_cmd() { command -v "$1" &>/dev/null; }

# ════════════════════════════════════════════════════════════
#  MAIN
# ════════════════════════════════════════════════════════════

show_banner

detect_shell
detect_distro

printf " ${C_GRAY}Shell:${RESET} ${C_GOLD}${BOLD}%s${RESET}  ${C_GRAY}→${RESET}  ${C_WHITE}%s${RESET}\n" "$SHELL_NAME" "$SHELL_RC"
printf " ${C_GRAY}Distro:${RESET} ${C_GOLD}${BOLD}%s${RESET}  ${C_GRAY}Package manager:${RESET}  ${C_WHITE}%s${RESET}\n\n" \
    "$(grep '^PRETTY_NAME' /etc/os-release 2>/dev/null | cut -d= -f2 | tr -d '"' || echo 'Linux')" \
    "$PKG_MGR"

# ── Step 1: Go runtime ───────────────────────────────────────
# Most tools are written in Go, so this comes first.
log_step "Go"

if check_cmd go; then
    log_ok "Go already installed — $(go version | awk '{print $3}')"
    export PATH=$PATH:$HOME/go/bin
else
    GO_VERSION="1.22.3"
    ARCH=$(uname -m)
    [[ "$ARCH" == "x86_64" ]] && GOARCH="amd64" || GOARCH="arm64"
    GO_TAR="go${GO_VERSION}.linux-${GOARCH}.tar.gz"

    spinner_start "Downloading Go ${GO_VERSION} (${GOARCH})..."
    if wget -q "https://go.dev/dl/${GO_TAR}" -O "/tmp/${GO_TAR}" 2>/dev/null; then
        spinner_stop
        spinner_start "Installing Go..."
        sudo rm -rf /usr/local/go
        sudo tar -C /usr/local -xzf "/tmp/${GO_TAR}"
        rm -f "/tmp/${GO_TAR}"
        spinner_stop
        add_go_path
        export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin
        if check_cmd go; then
            log_ok "Go installed — $(go version | awk '{print $3}')"
        else
            log_error "Failed to install Go. Install it manually from https://go.dev/dl/"
            exit 1
        fi
    else
        spinner_stop
        log_error "Could not download Go. Check your internet connection."
        exit 1
    fi
fi

# ── Step 2: System packages ──────────────────────────────────
log_step "System packages"

APT_PKGS=(git curl wget build-essential unzip python3 python3-pip whatweb ffuf sqlmap)

if [[ "$PKG_MGR" == "apt" ]]; then
    spinner_start "Updating APT index..."
    sudo apt-get update -qq > /dev/null 2>&1
    spinner_stop
fi

for pkg in "${APT_PKGS[@]}"; do
    if check_cmd "$pkg" || dpkg -s "$pkg" &>/dev/null 2>&1; then
        log_skip "$pkg already installed"
    else
        spinner_start "Installing $pkg..."
        pkg_install "$pkg"
        spinner_stop
        check_cmd "$pkg" && log_ok "$pkg installed" \
                         || log_warn "$pkg not available in this package manager"
    fi
done

# ── Step 3: Go-based security tools ─────────────────────────
# All from well-known open-source security projects.
log_step "Go tools (ProjectDiscovery + tomnomnom)"

declare -A GO_TOOLS=(
    [amass]="github.com/owasp-amass/amass/v4/...@latest"
    [assetfinder]="github.com/tomnomnom/assetfinder@latest"
    [httpx]="github.com/projectdiscovery/httpx/cmd/httpx@latest"
    [nuclei]="github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
    [subfinder]="github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
    [katana]="github.com/projectdiscovery/katana/cmd/katana@latest"
    [gf]="github.com/tomnomnom/gf@latest"
    [dalfox]="github.com/hahwul/dalfox/v2@latest"
)

for tool in amass assetfinder httpx nuclei subfinder katana gf dalfox; do
    if check_cmd "$tool"; then
        log_skip "$tool already installed"
    else
        spinner_start "Compiling $tool..."
        if go install "${GO_TOOLS[$tool]}" > /dev/null 2>&1; then
            spinner_stop
            log_ok "$tool installed"
        else
            spinner_stop
            log_warn "Error installing $tool — check your connection or Go version"
        fi
    fi
done

# ── Step 4: gf patterns ──────────────────────────────────────
# gf is a parameter classifier. These patterns teach it to spot
# common vulnerability indicators (SQLi, XSS, SSRF, etc.).
log_step "gf patterns (1ndianl33t)"

GF_DIR="$HOME/.gf"
mkdir -p "$GF_DIR"
GF_COUNT=$(ls "$GF_DIR"/*.json 2>/dev/null | wc -l)

if [[ "$GF_COUNT" -gt 5 ]]; then
    log_skip "gf patterns already present ($GF_COUNT patterns)"
else
    spinner_start "Cloning gf patterns..."
    if git clone --depth 1 https://github.com/1ndianl33t/Gf-Patterns.git /tmp/gf-patterns > /dev/null 2>&1; then
        cp /tmp/gf-patterns/*.json "$GF_DIR/"
        rm -rf /tmp/gf-patterns
        spinner_stop
        NEW_COUNT=$(ls "$GF_DIR"/*.json 2>/dev/null | wc -l)
        log_ok "$NEW_COUNT patterns installed in ~/.gf/"
    else
        spinner_stop
        log_warn "Could not clone patterns. Install manually:"
        log_warn "  git clone https://github.com/1ndianl33t/Gf-Patterns ~/.gf-patterns && cp ~/.gf-patterns/*.json ~/.gf/"
    fi
fi

# ── Step 5: SecLists ─────────────────────────────────────────
# Large wordlist collection used by the fuzzing phase (~1 GB).
log_step "SecLists (~1 GB)"

if [[ -d "$HOME/SecLists" ]]; then
    log_skip "SecLists already exists — updating..."
    spinner_start "Updating SecLists..."
    git -C "$HOME/SecLists" pull -q > /dev/null 2>&1 \
        && spinner_stop && log_ok "SecLists updated" \
        || { spinner_stop; log_warn "Could not update SecLists"; }
else
    log_warn "SecLists is ~1 GB. Downloading with shallow clone..."
    spinner_start "Cloning SecLists..."
    if git clone --depth 1 https://github.com/danielmiessler/SecLists.git "$HOME/SecLists" > /dev/null 2>&1; then
        spinner_stop
        log_ok "SecLists installed in ~/SecLists"
    else
        spinner_stop
        log_error "Failed to clone SecLists. Try manually:"
        log_error "  git clone --depth 1 https://github.com/danielmiessler/SecLists.git ~/SecLists"
    fi
fi

# ── Step 6: Nuclei templates ─────────────────────────────────
# Community-maintained detection templates for CVEs,
# misconfigurations and information exposures.
log_step "Nuclei templates"

if check_cmd nuclei; then
    spinner_start "Updating templates..."
    nuclei -update-templates -silent > /dev/null 2>&1
    spinner_stop
    log_ok "Nuclei templates updated"
else
    log_warn "nuclei not found — skipping template update"
fi

# ════════════════════════════════════════════════════════════
#  FINAL CHECK
# ════════════════════════════════════════════════════════════

python3 - << 'PYEOF'
t = "\033[38;2;255;200;50m"
c = "\033[38;2;80;220;255m"
r = "\033[0m"
b = "\033[1m"
print(f"\n{c}{'─'*52}{r}")
print(f"{b}{t}  FINAL CHECK{r}")
print(f"{c}{'─'*52}{r}\n")
PYEOF

TOOLS=(amass assetfinder httpx whatweb nuclei ffuf sqlmap subfinder katana gf dalfox curl git python3)
ALL_OK=true

for tool in "${TOOLS[@]}"; do
    if check_cmd "$tool"; then
        BIN=$(command -v "$tool")
        printf " ${C_GREEN}${BOLD}✔${RESET}  %-14s ${C_GRAY}%s${RESET}\n" "$tool" "$BIN"
    else
        printf " ${C_RED}${BOLD}✘${RESET}  %-14s ${C_RED}not found${RESET}\n" "$tool"
        ALL_OK=false
    fi
done

echo ""

if [[ -f "$HOME/SecLists/Discovery/Web-Content/raft-small-directories.txt" ]]; then
    printf " ${C_GREEN}${BOLD}✔${RESET}  %-14s ${C_GRAY}~/SecLists${RESET}\n" "SecLists"
else
    printf " ${C_RED}${BOLD}✘${RESET}  %-14s ${C_RED}not found${RESET}\n" "SecLists"
    ALL_OK=false
fi

GF_PATTERN_COUNT=$(ls "$HOME/.gf/"*.json 2>/dev/null | wc -l)
if [[ "$GF_PATTERN_COUNT" -gt 0 ]]; then
    printf " ${C_GREEN}${BOLD}✔${RESET}  %-14s ${C_GRAY}%s patterns in ~/.gf/${RESET}\n" "gf-patterns" "$GF_PATTERN_COUNT"
else
    printf " ${C_ORANGE}${BOLD}⚡${RESET}  %-14s ${C_ORANGE}no patterns found${RESET}\n" "gf-patterns"
fi

echo ""

if [[ "$ALL_OK" == true ]]; then
    printf " ${C_GREEN}${BOLD}All set.${RESET} ${C_WHITE}Run${RESET} ${C_GOLD}${BOLD}./recon.sh${RESET} ${C_WHITE}to start.${RESET}\n\n"
else
    printf " ${C_ORANGE}${BOLD}Some tools could not be installed.${RESET} ${C_WHITE}Review the errors above.${RESET}\n\n"
fi

printf " ${C_GRAY}Reload your PATH before using recon.sh:${RESET}\n"
printf "   ${C_GOLD}${BOLD}source %s${RESET}\n\n" "$SHELL_RC"
