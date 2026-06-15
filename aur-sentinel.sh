#!/usr/bin/env bash
# Best-effort triage for the June 2026 AUR atomic-lockfile/js-digest/lockfile-js malware campaign.
# Includes community-reported follow-on package-name indicators such as nextfile-js.
#
# Safe by default:
#   - Does not execute downloaded code.
#   - Network is disabled unless --fetch-list is supplied; downloaded content is
#     treated as plain package-name data only.
#   - Expensive broad hashing is disabled unless --deep-hash is supplied.
#
# Exit codes:
#   0 = no evidence found by enabled checks
#   1 = warnings / incomplete checks / exposure could not be ruled out
#   2 = strong IoC or affected-package evidence found

set -uo pipefail
IFS=$'\n\t'
shopt -s nullglob

VERSION="2026-06-15.1"
FETCH_LIST=0
DEEP_HASH=0
EXTENDED=0
LIST_FILE=""
SINCE_DATE="2026-06-10"

# Public lists cited by Arch/community reporting. These are data-only package
# lists; they are never executed. Because the affected-package list has changed
# over time, prefer --fetch-list or a freshly reviewed --affected-list file.
AFFECTED_URLS=(
  "https://md.archlinux.org/s/SxbqukK6IA/download"
  "https://cscs.pastes.sh/raw/aurvulnlist20260611.txt"
  "https://gist.githubusercontent.com/quantenProjects/3f768dce7331618310f016d975bf8547/raw/beef579f8a8efeed6ccf60788e5b768775550095/packages"
)

# Supplemental names retained from the 2026-06-12 Arch aur-general comparison.
# These are package names only; they are appended as data when --fetch-list is
# used, then deduplicated with fetched sources.
AFFECTED_SUPPLEMENTAL_NAMES=(
  adom-noteye
  aquaria-ose
  arachnophilia
  brother-hl3150cdw
  brother-hll6200dw
  c++-gtk-utils-gtk2
  cardano-node
  cavestory+-hb
  centerim5-git
  cint
  cjs-git
  cnijfilter-common-mg5400
  codeclimate
  compiz-fusion-plugins-extra-git
  compizconfig-python-git
  complexity
  contemporary-cursors
  linux-steam-integration
  lwan-git
  lxqt-qt5ct
  lynis-git
  lyvi-git
  lzham
  mapcrafter-git
  mbm-gpsd-pl4nkton-git
  meliora-openbox-themes
  menu-cache-git
  minder-git
  mingw-w64-libtheora
  mkdocs-bootswatch
  mojave-ct-icon-theme
  mono-addins-git
  mygnuhealth
  skdet
  toggldesktop-bin
  vim-delimitmate
  vim-hexman
  vim-omlet
  vim-pandoc-syntax-git
  wally
  wings2
  wmtop
  xevdevserver
  zxtune-git
)

# IoCs from public and community analysis as of 2026-06-15.
IOC_RE='atomic-lockfile|js-digest|lockfile-js|nextfile-js|src/hooks/deps|6144D433F8A0316869877B5F834C801251BBB936E5F1577C5680878C7443C98B|6144d433f8a0316869877b5f834c801251bbb936e5f1577c5680878c7443c98b|7883BDA1FF15425F2DBE622C45A3AE105DDFA6175009BBF0B0CAD9BF5C79B316|7883bda1ff15425f2dbe622c45a3ae105ddfa6175009bbf0b0cad9bf5c79b316|47893d9badc38c54b71321263ce8178c1abb10396e0aadf9793e61ec8829e204|42B59FDBE1B72895B2951412222EBF40|42b59fdbe1b72895b2951412222ebf40|olrh4mibs62l6kkuvvjyc5lrercqg5tz543r4lsw3o6mh5qb7g7sneid|hidden_pids|hidden_names|hidden_inodes|POST /api/agent|POST /upload|temp\.sh|monero-wallet-gui'
KNOWN_SHA256_RE='^(6144d433f8a0316869877b5f834c801251bbb936e5f1577c5680878c7443c98b|7883bda1ff15425f2dbe622c45a3ae105ddfa6175009bbf0b0cad9bf5c79b316|47893d9badc38c54b71321263ce8178c1abb10396e0aadf9793e61ec8829e204)$'

BAD=0
WARN=0
OK=0
NOTE=0
TMPDIR_CREATED="$(mktemp -d "${TMPDIR:-/tmp}/aur-ioc-check.XXXXXX")"
AFFECTED_LIST_PATH=""
trap 'rm -rf "$TMPDIR_CREATED"' EXIT

usage() {
  cat <<'USAGE'
Usage: aur-sentinel.sh [options]

Options:
  --fetch-list
      Download public affected-package lists as data and compare against pacman.
      No downloaded script/code is executed.

  --affected-list FILE
      Use a local newline-separated affected package list. You can combine this
      with --fetch-list.

  --deep-hash
      Hash more recently modified small files under /home, /var/lib, /opt,
      /usr/local, /tmp, and /etc/systemd. Slower but may catch renamed payloads.

  --extended
      Run opt-in generic Linux compromise checks. These are broader and noisier
      than campaign-specific IoCs: ld.so.preload, volatile executable paths,
      shell config injection patterns, npm/Bun lifecycle hooks, suspicious
      persistence snippets, and SSH authorized_keys forced-command entries.

  --since YYYY-MM-DD
      Date used for recent service/deep-hash checks. Default: 2026-06-10.

  -h, --help
      Show this help.

Recommended use:
  bash aur-sentinel.sh --fetch-list
  sudo bash aur-sentinel.sh --fetch-list --deep-hash
  sudo bash aur-sentinel.sh --fetch-list --deep-hash --extended
USAGE
}

while (($#)); do
  case "$1" in
    --fetch-list) FETCH_LIST=1 ;;
    --affected-list)
      shift
      if [[ $# -eq 0 || ! -r "$1" ]]; then
        echo "ERROR: --affected-list requires a readable file" >&2
        exit 1
      fi
      LIST_FILE="$1"
      ;;
    --deep-hash) DEEP_HASH=1 ;;
    --extended) EXTENDED=1 ;;
    --since)
      shift
      if [[ $# -eq 0 || ! "$1" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
        echo "ERROR: --since requires YYYY-MM-DD" >&2
        exit 1
      fi
      SINCE_DATE="$1"
      ;;
    -h|--help) usage; exit 0 ;;
    *)
      echo "ERROR: unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
  shift
done

section() { printf '\n== %s ==\n' "$*"; }
ok()      { printf '[OK]   %s\n' "$*"; OK=$((OK + 1)); }
note()    { printf '[NOTE] %s\n' "$*"; NOTE=$((NOTE + 1)); }
warn()    { printf '[WARN] %s\n' "$*"; WARN=$((WARN + 1)); }
bad()     { printf '[BAD]  %s\n' "$*"; BAD=$((BAD + 1)); }

have() { command -v "$1" >/dev/null 2>&1; }

candidate_homes() {
  # When run via sudo, $HOME is commonly /root. Include all normal user homes so
  # root-mode checks do not accidentally skip the invoking user's AUR/npm caches.
  {
    [[ -n "${HOME:-}" && -d "${HOME:-}" ]] && printf '%s\n' "$HOME"
    if [[ "$(id -u)" -eq 0 ]]; then
      [[ -d /root ]] && printf '%s\n' /root
      local h
      for h in /home/*; do
        [[ -d "$h" ]] && printf '%s\n' "$h"
      done
      if have getent; then
        getent passwd |
          awk -F: '($3 >= 1000 || $3 == 0) && $6 != "" && $6 != "/" { print $6 }'
      fi
    fi
  } | sort -u
}

normalize_pkg_list() {
  # Accept plain package names; strip comments/blank lines, Markdown code
  # fences, and simple quote wrappers that appeared in some mirrored lists.
  sed -E 's/#.*$//; s/[[:space:]]+$//; s/^[[:space:]]+//' |
    awk '
      {
        for (i = 1; i <= NF; i++) {
          gsub(/^[`"\047]+|[`"\047]+$/, "", $i)
          if ($i ~ /^[A-Za-z0-9@._+-]+$/) print $i
        }
      }' |
    sort -u
}

read_pacman_logs() {
  local log
  for log in /var/log/pacman.log /var/log/pacman.log.*; do
    [[ -e "$log" ]] || continue
    case "$log" in
      *.gz) have zcat && zcat -- "$log" 2>/dev/null ;;
      *.zst) have zstdcat && zstdcat -- "$log" 2>/dev/null ;;
      *) cat -- "$log" 2>/dev/null ;;
    esac
  done
}

hash_candidates() {
  local label="$1"
  shift
  local candidates="$TMPDIR_CREATED/hash-candidates.$label"
  : > "$candidates"

  local root
  for root in "$@"; do
    [[ -d "$root" ]] || continue
    find "$root" -xdev -type f \
      \( -name deps -o -name '*atomic-lockfile*' -o -name '*js-digest*' -o -name '*lockfile-js*' -o -name '*nextfile-js*' -o -name monero-wallet-gui -o -size 3040376c \) \
      -print0 2>/dev/null >> "$candidates"
  done

  if [[ "$DEEP_HASH" -eq 1 ]]; then
    for root in "$@"; do
      [[ -d "$root" ]] || continue
      find "$root" -xdev -type f -newermt "$SINCE_DATE" -size -12M -print0 2>/dev/null >> "$candidates"
    done
  fi

  if [[ ! -s "$candidates" ]]; then
    ok "No candidate payload files found in: $*"
    return
  fi

  local seen="$TMPDIR_CREATED/hash-candidates.$label.seen"
  tr '\0' '\n' < "$candidates" | sort -u | tr '\n' '\0' > "$seen"

  local file sha size
  local candidate_count finding_count
  candidate_count="$(tr '\0' '\n' < "$seen" | sed '/^$/d' | wc -l | tr -d ' ')"
  finding_count=0
  while IFS= read -r -d '' file; do
    [[ -r "$file" ]] || continue
    sha="$(sha256sum -- "$file" 2>/dev/null | awk '{print tolower($1)}')" || true
    size="$(stat -c '%s' -- "$file" 2>/dev/null || printf '?')"
    if [[ "$sha" =~ $KNOWN_SHA256_RE ]]; then
      bad "Known malicious SHA256 matched: $sha  $file"
      finding_count=$((finding_count + 1))
    elif [[ "$(basename -- "$file")" == "deps" || "$size" == "3040376" || "$file" == *atomic-lockfile* || "$file" == *js-digest* || "$file" == *lockfile-js* || "$file" == *nextfile-js* ]]; then
      warn "Suspicious candidate file did not match known hash: size=$size sha256=${sha:-unreadable} path=$file"
      finding_count=$((finding_count + 1))
    fi
  done < "$seen"

  if [[ "$finding_count" -eq 0 ]]; then
    ok "No known malicious hashes or suspicious payload filenames matched across $candidate_count candidate/recent file(s)."
  fi
}

print_header() {
  section "Context"
  echo "Script version: $VERSION"
  echo "Run time:       $(date -Is 2>/dev/null || date)"
  echo "User:           $(id -un 2>/dev/null || printf '?') (uid $(id -u 2>/dev/null || printf '?'))"
  if [[ -r /etc/os-release ]]; then
    . /etc/os-release
    echo "OS:             ${PRETTY_NAME:-unknown}"
  fi
  echo "Kernel:         $(uname -srmo 2>/dev/null || uname -a)"
}

build_affected_list() {
  local list="$TMPDIR_CREATED/affected-packages.txt"
  : > "$list"

  if [[ -n "$LIST_FILE" ]]; then
    normalize_pkg_list < "$LIST_FILE" >> "$list"
    note "Loaded local affected package list: $LIST_FILE"
  fi

  if [[ "$FETCH_LIST" -eq 1 ]]; then
    if ! have curl; then
      warn "curl is not installed; cannot fetch affected package lists"
    else
      local url out
      for url in "${AFFECTED_URLS[@]}"; do
        out="$TMPDIR_CREATED/$(printf '%s' "$url" | sha256sum | awk '{print $1}').txt"
        if curl -fsSL --connect-timeout 10 --max-time 30 "$url" > "$out"; then
          normalize_pkg_list < "$out" >> "$list"
          note "Fetched package-list data: $url"
        else
          warn "Could not fetch package-list data: $url"
        fi
      done
      printf '%s\n' "${AFFECTED_SUPPLEMENTAL_NAMES[@]}" | normalize_pkg_list >> "$list"
      note "Loaded supplemental Arch aur-general package names: ${#AFFECTED_SUPPLEMENTAL_NAMES[@]}"
    fi
  fi

  sort -u -o "$list" "$list"
  if [[ -s "$list" ]]; then
    note "Affected package names available for comparison: $(wc -l < "$list" | tr -d ' ')"
    AFFECTED_LIST_PATH="$list"
  else
    note "No affected package list loaded; package-name matching is limited. Use --fetch-list or --affected-list FILE."
    AFFECTED_LIST_PATH=""
  fi
}

check_packages() {
  local affected_list="$1"
  section "Pacman / AUR exposure"

  if ! have pacman; then
    warn "pacman not found; this does not look like a standard Arch system"
    return
  fi

  local foreign="$TMPDIR_CREATED/pacman-foreign.txt"
  local allpkgs="$TMPDIR_CREATED/pacman-all.txt"
  pacman -Qqm 2>/dev/null | sort -u > "$foreign" || true
  pacman -Qq 2>/dev/null | sort -u > "$allpkgs" || true

  local foreign_count
  foreign_count="$(wc -l < "$foreign" | tr -d ' ')"
  if [[ "$foreign_count" == "0" ]]; then
    ok "No current foreign packages (pacman -Qqm is empty); no currently installed AUR packages detected."
  else
    note "Current foreign packages: $foreign_count"
  fi

  if [[ -n "$affected_list" && -s "$affected_list" ]]; then
    local matched_foreign="$TMPDIR_CREATED/matched-foreign.txt"
    local matched_all="$TMPDIR_CREATED/matched-all.txt"
    comm -12 "$foreign" "$affected_list" > "$matched_foreign" || true
    comm -12 "$allpkgs" "$affected_list" > "$matched_all" || true

    if [[ -s "$matched_foreign" ]]; then
      bad "Affected AUR package name(s) currently installed as foreign packages:"
      sed 's/^/       - /' "$matched_foreign"
    else
      ok "No current foreign/AUR package names matched the affected-package list."
    fi

    if [[ -s "$matched_all" && ! -s "$matched_foreign" ]]; then
      warn "Installed package name(s) matched affected list but are not foreign packages; verify repository/build provenance:"
      sed 's/^/       - /' "$matched_all"
    fi
  elif [[ "$foreign_count" != "0" ]]; then
    warn "Foreign packages exist but no affected-package list was loaded for comparison."
  fi

  local unexpected_pkg=0 pkg
  for pkg in atomic-lockfile js-digest lockfile-js nextfile-js; do
    if pacman -Q "$pkg" >/dev/null 2>&1; then
      bad "Malicious npm package name appears as a pacman package (unexpected): $pkg"
      unexpected_pkg=1
    fi
  done
  [[ "$unexpected_pkg" -eq 0 ]] && ok "atomic-lockfile/js-digest/lockfile-js/nextfile-js are not installed as pacman packages."
}

check_logs() {
  local affected_list="$1"
  section "Pacman logs"

  if [[ ! -r /var/log/pacman.log ]]; then
    warn "/var/log/pacman.log is not readable"
    return
  fi

  local ioc_hits="$TMPDIR_CREATED/pacman-ioc-hits.txt"
  read_pacman_logs | grep -Ei "$IOC_RE" > "$ioc_hits" || true
  if [[ -s "$ioc_hits" ]]; then
    bad "Pacman log contains campaign IoC strings:"
    sed -n '1,40p' "$ioc_hits" | sed 's/^/       /'
    [[ "$(wc -l < "$ioc_hits")" -gt 40 ]] && echo "       ... truncated ..."
  else
    ok "No campaign IoC strings found in pacman logs."
  fi

  local local_installs="$TMPDIR_CREATED/pacman-local-installs.txt"
  read_pacman_logs | grep -E "\[PACMAN\] Running 'pacman .* -U|\[PACMAN\] Running 'pacman -U" > "$local_installs" || true
  if [[ -s "$local_installs" ]]; then
    warn "pacman -U local package installation(s) exist in logs; review for AUR helper activity:"
    sed -n '1,40p' "$local_installs" | sed 's/^/       /'
    [[ "$(wc -l < "$local_installs")" -gt 40 ]] && echo "       ... truncated ..."
  else
    ok "No pacman -U local package installs found in pacman logs."
  fi

  if [[ -n "$affected_list" && -s "$affected_list" ]]; then
    local log_pkgs="$TMPDIR_CREATED/pacman-log-packages.txt"
    local matched="$TMPDIR_CREATED/pacman-log-affected.txt"
    read_pacman_logs |
      awk '/\[ALPM\] (installed|upgraded|reinstalled)/ {
        for (i=1; i<=NF; i++) {
          if ($i == "installed" || $i == "upgraded" || $i == "reinstalled") {
            print $(i+1)
            break
          }
        }
      }' |
      sed 's/[[:space:](].*$//' |
      sort -u > "$log_pkgs"
    comm -12 "$log_pkgs" "$affected_list" > "$matched" || true
    if [[ -s "$matched" ]]; then
      warn "Affected package name(s) appear in pacman install/upgrade history; verify whether these came from AUR:"
      sed 's/^/       - /' "$matched"
    else
      ok "No affected package names found in pacman install/upgrade history."
    fi
  fi
}

check_aur_caches() {
  local affected_list="$1"
  section "AUR helper/build caches"

  local dirs=()
  local home_dir base_cache
  while IFS= read -r home_dir; do
    [[ -d "$home_dir" ]] || continue
    base_cache="$home_dir/.cache"
    dirs+=(
      "$base_cache/yay"
      "$base_cache/paru"
      "$base_cache/pikaur"
      "$base_cache/trizen"
      "$base_cache/aura"
      "$base_cache/pacaur"
      "$base_cache/makepkg"
    )
  done < <(candidate_homes)

  local any_dir=0
  local dir
  for dir in "${dirs[@]}"; do
    [[ -d "$dir" ]] || continue
    any_dir=1
    local hits="$TMPDIR_CREATED/cache-hits.$(basename "$dir")"
    grep -RIlE "$IOC_RE" "$dir" 2>/dev/null > "$hits" || true
    if [[ -s "$hits" ]]; then
      bad "IoC strings found in AUR/build cache $dir:"
      sed -n '1,80p' "$hits" | sed 's/^/       /'
    else
      ok "No campaign IoC strings found in cache: $dir"
    fi

    if [[ -n "$affected_list" && -s "$affected_list" ]]; then
      local cache_pkgs="$TMPDIR_CREATED/cache-pkgs.$(basename "$dir")"
      find "$dir" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' 2>/dev/null | sort -u > "$cache_pkgs"
      local matched="$TMPDIR_CREATED/cache-matched.$(basename "$dir")"
      comm -12 "$cache_pkgs" "$affected_list" > "$matched" || true
      if [[ -s "$matched" ]]; then
        warn "Affected package source cache(s) exist under $dir:"
        sed 's/^/       - /' "$matched"
      fi
    fi
  done

  if [[ "$any_dir" -eq 0 ]]; then
    ok "No common AUR helper cache directories found."
  fi
}

check_npm_bun_artifacts() {
  section "npm / Bun artifacts"

  local found=0
  if have npm; then
    local npm_hits="$TMPDIR_CREATED/npm-global-hits.txt"
    npm ls -g --depth=0 2>/dev/null | grep -E 'atomic-lockfile|js-digest|lockfile-js|nextfile-js' > "$npm_hits" || true
    if [[ -s "$npm_hits" ]]; then
      bad "Malicious npm package name found in global npm packages:"
      sed 's/^/       /' "$npm_hits"
      found=1
    fi
  fi

  if have bun; then
    local bun_hits="$TMPDIR_CREATED/bun-global-hits.txt"
    bun pm ls -g 2>/dev/null | grep -E 'atomic-lockfile|js-digest|lockfile-js|nextfile-js' > "$bun_hits" || true
    if [[ -s "$bun_hits" ]]; then
      bad "Malicious package name found in global Bun packages:"
      sed 's/^/       /' "$bun_hits"
      found=1
    fi
  fi

  local roots=()
  local home_dir
  while IFS= read -r home_dir; do
    [[ -d "$home_dir" ]] && roots+=("$home_dir")
  done < <(candidate_homes)
  roots+=("/tmp")
  local root
  local artifact_hits="$TMPDIR_CREATED/npm-artifact-hits.txt"
  : > "$artifact_hits"
  for root in "${roots[@]}"; do
    [[ -d "$root" ]] || continue
    find "$root" -xdev \
      \( -path '*/.cache/mozilla' -o -path '*/.cache/chromium' -o -path '*/.cache/google-chrome' -o -path '*/.local/share/Trash' \) -prune -o \
      \( -type d \( -path '*/node_modules/atomic-lockfile' -o -path '*/node_modules/js-digest' -o -path '*/node_modules/lockfile-js' -o -path '*/node_modules/nextfile-js' \) -o \
         -type f \( -name package.json -o -name package-lock.json -o -name pnpm-lock.yaml -o -name yarn.lock -o -name bun.lockb \) \) \
      -print 2>/dev/null |
    while IFS= read -r path; do
      if [[ -d "$path" ]]; then
        printf 'PACKAGE_DIR %s\n' "$path"
      elif grep -qE 'atomic-lockfile|js-digest|lockfile-js|nextfile-js|src/hooks/deps|6144D433F8A0316869877B5F834C801251BBB936E5F1577C5680878C7443C98B|7883BDA1FF15425F2DBE622C45A3AE105DDFA6175009BBF0B0CAD9BF5C79B316|7883bda1ff15425f2dbe622c45a3ae105ddfa6175009bbf0b0cad9bf5c79b316|47893d9badc38c54b71321263ce8178c1abb10396e0aadf9793e61ec8829e204' "$path" 2>/dev/null; then
        printf 'LOCK_OR_JSON_REF %s\n' "$path"
      fi
    done >> "$artifact_hits"
  done

  if [[ -s "$artifact_hits" ]]; then
    bad "Malicious npm/Bun package artifacts found:"
    sed -n '1,80p' "$artifact_hits" | sed 's/^/       /'
    found=1
  fi

  if [[ "$found" -eq 0 ]]; then
    ok "No atomic-lockfile/js-digest/lockfile-js/nextfile-js artifacts found in checked npm/Bun locations."
  fi
}

check_systemd() {
  section "Systemd persistence"

  local unit_dirs=(
    "/etc/systemd/system"
    "/run/systemd/system"
    "$HOME/.config/systemd/user"
  )
  if [[ "$(id -u)" -eq 0 ]]; then
    unit_dirs+=("/usr/lib/systemd/system")
    local user_unit_dir
    for user_unit_dir in /home/*/.config/systemd/user; do
      [[ -d "$user_unit_dir" ]] && unit_dirs+=("$user_unit_dir")
    done
    [[ -d /root/.config/systemd/user ]] && unit_dirs+=("/root/.config/systemd/user")
  else
    note "Not running as root; system-wide/user-unit search is limited. Rerun with sudo for broader coverage."
  fi

  local existing_dirs=()
  local dir
  for dir in "${unit_dirs[@]}"; do
    [[ -d "$dir" ]] && existing_dirs+=("$dir")
  done

  if [[ "${#existing_dirs[@]}" -eq 0 ]]; then
    ok "No readable systemd unit directories in scope."
    return
  fi

  local hits="$TMPDIR_CREATED/systemd-ioc-hits.txt"
  grep -RIlE "$IOC_RE" "${existing_dirs[@]}" 2>/dev/null > "$hits" || true
  if [[ -s "$hits" ]]; then
    bad "Campaign IoC strings found in systemd unit files:"
    sed -n '1,80p' "$hits" | sed 's/^/       /'
  else
    ok "No campaign IoC strings found in checked systemd unit files."
  fi

  local recent="$TMPDIR_CREATED/recent-restart-services.txt"
  : > "$recent"
  for dir in "${existing_dirs[@]}"; do
    find "$dir" -type f -name '*.service' -newermt "$SINCE_DATE" -print0 2>/dev/null |
      while IFS= read -r -d '' svc; do
        if grep -qE '^Restart=always|^RestartSec=30' "$svc" 2>/dev/null; then
          {
            echo "$svc"
            grep -E '^(ExecStart|Restart|RestartSec)=' "$svc" 2>/dev/null | sed 's/^/  /'
          } >> "$recent"
        fi
      done
  done

  if [[ -s "$recent" ]]; then
    warn "Recent persistent service(s) with Restart behavior found; review manually:"
    sed -n '1,120p' "$recent" | sed 's/^/       /'
  else
    ok "No recent Restart=always/RestartSec=30 services found since $SINCE_DATE in checked unit dirs."
  fi
}

check_bpf() {
  section "eBPF rootkit indicators"

  if [[ ! -d /sys/fs/bpf ]]; then
    ok "/sys/fs/bpf is not present."
    return
  fi

  if ! ls /sys/fs/bpf >/dev/null 2>&1; then
    note "/sys/fs/bpf is not readable as uid $(id -u); rerun with sudo to inspect pinned BPF maps."
    return
  fi

  local map
  local found=0
  for map in hidden_pids hidden_names hidden_inodes; do
    if [[ -e "/sys/fs/bpf/$map" ]]; then
      bad "Suspicious pinned BPF map exists: /sys/fs/bpf/$map"
      found=1
    fi
  done

  if have bpftool; then
    local bpftool_out="$TMPDIR_CREATED/bpftool-map-list.txt"
    bpftool map list 2>/dev/null > "$bpftool_out" || true
    if grep -E 'hidden_pids|hidden_names|hidden_inodes' "$bpftool_out" >/dev/null 2>&1; then
      bad "bpftool map list shows suspicious hidden_* map(s):"
      grep -E 'hidden_pids|hidden_names|hidden_inodes' "$bpftool_out" | sed 's/^/       /'
      found=1
    fi
  else
    note "bpftool is not installed; name checks in /sys/fs/bpf were still attempted."
  fi

  if [[ "$found" -eq 0 ]]; then
    ok "No hidden_pids/hidden_names/hidden_inodes BPF maps found in /sys/fs/bpf."
  fi
}

check_processes_and_network() {
  section "Process and socket IoCs"

  local proc_hits="$TMPDIR_CREATED/proc-ioc-hits.txt"
  : > "$proc_hits"
  local pid cmd exe
  for p in /proc/[0-9]*; do
    pid="${p##*/}"
    [[ "$pid" == "$$" || "$pid" == "$BASHPID" ]] && continue
    cmd="$(tr '\0' ' ' 2>/dev/null < "$p/cmdline" || true)"
    if [[ -n "$cmd" ]] && grep -Eiq "$IOC_RE" <<<"$cmd"; then
      printf 'PID %s CMD %s\n' "$pid" "$cmd" >> "$proc_hits"
    fi
    exe="$(readlink -f "$p/exe" 2>/dev/null || true)"
    if [[ -n "$exe" && -r "$exe" ]]; then
      case "$(basename -- "$exe")" in
        deps|monero-wallet-gui|*atomic-lockfile*|*js-digest*|*lockfile-js*|*nextfile-js*)
          printf 'PID %s EXE %s\n' "$pid" "$exe" >> "$proc_hits"
          ;;
      esac
    fi
  done

  if [[ -s "$proc_hits" ]]; then
    bad "Campaign IoC strings or suspicious executable names found in processes:"
    sed -n '1,80p' "$proc_hits" | sed 's/^/       /'
  else
    ok "No process command line/executable-name IoCs found."
  fi

  if have ss; then
    local ss_out="$TMPDIR_CREATED/ss.txt"
    ss -ntup 2>/dev/null > "$ss_out" || true
    # The onion host will not normally appear in ss; this catches only unusual
    # direct strings from process details if visible.
    if grep -Eiq 'olrh4mibs62l6kku|temp\.sh|/api/agent|monero-wallet-gui' "$ss_out"; then
      bad "Socket listing contains campaign IoC strings:"
      grep -Ei 'olrh4mibs62l6kku|temp\.sh|/api/agent|monero-wallet-gui' "$ss_out" | sed 's/^/       /'
    else
      ok "No obvious socket-listing IoC strings found."
    fi
  else
    note "ss not found; skipped socket listing."
  fi
}

check_files() {
  section "Payload file/hash candidates"
  local roots=()
  local home_dir
  while IFS= read -r home_dir; do
    [[ -d "$home_dir" ]] && roots+=("$home_dir")
  done < <(candidate_homes)
  roots+=("/tmp" "/var/lib" "/etc/systemd" "/usr/local" "/opt")
  hash_candidates "default" "${roots[@]}"
}

check_extended_ld_preload() {
  local preload="/etc/ld.so.preload"
  if [[ -s "$preload" ]]; then
    local entries
    entries="$(tr '\n' ' ' < "$preload" 2>/dev/null | sed -E 's/[[:space:]]+/ /g; s/^ //; s/ $//')" || entries="unreadable"
    warn "$preload exists and is non-empty; review dynamic linker preload injection risk: ${entries:-unreadable}"
  else
    ok "No non-empty /etc/ld.so.preload file found."
  fi
}

check_extended_volatile_executables() {
  local hits="$TMPDIR_CREATED/extended-volatile-executables.txt"
  : > "$hits"

  local pid_dir pid exe comm
  for pid_dir in /proc/[0-9]*/; do
    pid="${pid_dir%/}"
    pid="${pid##*/}"
    [[ "$pid" == "$$" || "$pid" == "$BASHPID" ]] && continue
    exe="$(readlink "$pid_dir/exe" 2>/dev/null || true)"
    [[ -n "$exe" ]] || continue
    [[ "$exe" == memfd:* ]] && continue

    if [[ "$exe" == *" (deleted)" ]]; then
      comm="$(cat "$pid_dir/comm" 2>/dev/null || true)"
      case "$comm" in
        chrome|google-chrome|chromium|chromium-browser|electron|electron[0-9]*|firefox|firefox-bin|brave|brave-browser|opera|opera-browser|vivaldi|vivaldi-bin|msedge|microsoft-edge|nacl_helper|chrome_crashpad|chrome_sandbox|renderer|gpu-process|utility)
          continue
          ;;
      esac
      printf 'PID %s deleted executable: %s\n' "$pid" "$exe" >> "$hits"
      continue
    fi

    case "$exe" in
      /tmp/*|/var/tmp/*|/dev/shm/*)
        printf 'PID %s volatile executable: %s\n' "$pid" "$exe" >> "$hits"
        ;;
    esac
  done

  if [[ -s "$hits" ]]; then
    warn "Executable(s) running from volatile paths or deleted files; review manually:"
    sed -n '1,80p' "$hits" | sed 's/^/       /'
    [[ "$(wc -l < "$hits")" -gt 80 ]] && echo "       ... truncated ..."
  else
    ok "No suspicious volatile/deleted executable paths found in visible processes."
  fi
}

check_extended_shell_configs() {
  local hits="$TMPDIR_CREATED/extended-shell-configs.txt"
  : > "$hits"

  local pattern='curl[[:space:]][^|;]*[|]|wget[[:space:]][^|;]*[|]|bash[[:space:]]*<\(curl|eval[[:space:]]+\$\(|base64[[:space:]]+(-d|--decode)[^|;]*[|]|LD_PRELOAD='
  local home_dir file line_no rest
  while IFS= read -r home_dir; do
    [[ -d "$home_dir" ]] || continue
    local files=(
      "$home_dir/.bashrc"
      "$home_dir/.bash_profile"
      "$home_dir/.profile"
      "$home_dir/.zshrc"
      "$home_dir/.zprofile"
      "$home_dir/.config/fish/config.fish"
    )
    local fish_conf
    for fish_conf in "$home_dir/.config/fish/conf.d/"*.fish; do
      [[ -f "$fish_conf" ]] && files+=("$fish_conf")
    done
    for file in "${files[@]}"; do
      [[ -f "$file" && -r "$file" ]] || continue
      while IFS=: read -r line_no rest; do
        [[ -n "${line_no:-}" ]] || continue
        [[ "${rest:-}" =~ ^[[:space:]]*# ]] && continue
        printf '%s:%s\n' "$file" "$line_no" >> "$hits"
      done < <(grep -nE "$pattern" "$file" 2>/dev/null || true)
    done
  done < <(candidate_homes)

  if [[ -s "$hits" ]]; then
    warn "Shell startup files contain generic injection patterns; line contents suppressed:"
    sort -u "$hits" | sed -n '1,80p' | sed 's/^/       /'
  else
    ok "No generic shell startup injection patterns found."
  fi
}

check_extended_node_lifecycle_hooks() {
  local roots="$TMPDIR_CREATED/extended-node-roots.txt"
  local hits="$TMPDIR_CREATED/extended-node-hooks.txt"
  : > "$roots"
  : > "$hits"

  if have npm; then
    npm root -g 2>/dev/null >> "$roots" || true
  fi

  local home_dir
  while IFS= read -r home_dir; do
    [[ -d "$home_dir" ]] || continue
    printf '%s\n' \
      "$home_dir/.bun/install/global/node_modules" \
      "$home_dir/.local/share/pnpm/global" \
      "$home_dir/.local/share/pnpm/global/5/node_modules" \
      "$home_dir/.local/share/pnpm/global/6/node_modules" >> "$roots"
  done < <(candidate_homes)

  local root json result
  while IFS= read -r root; do
    [[ -d "$root" ]] || continue
    find "$root" -mindepth 1 -maxdepth 3 -type f -name package.json -print0 2>/dev/null |
      while IFS= read -r -d '' json; do
        while IFS= read -r result; do
          [[ -n "$result" ]] && printf '%s\n' "$result" >> "$hits"
        done < <(python3 - "$json" <<'PY' 2>/dev/null
import json
import pathlib
import re
import sys

path = pathlib.Path(sys.argv[1])
try:
    data = json.loads(path.read_text(errors="replace"))
except Exception:
    raise SystemExit(0)

name = data.get("name") or path.parent.name
scripts = data.get("scripts") or {}
if not isinstance(scripts, dict):
    raise SystemExit(0)

patterns = {
    "curl": re.compile(r"\bcurl\b", re.I),
    "wget": re.compile(r"\bwget\b", re.I),
    "eval": re.compile(r"\beval\b", re.I),
    "base64-decode": re.compile(r"\bbase64\b.*\b(-d|--decode)\b", re.I),
    "shell-c": re.compile(r"\b(ba|z|fi)?sh\b\s+-c\b", re.I),
    "inline-code": re.compile(r"\b(node|python|python3|perl|ruby)\b\s+-e\b", re.I),
    "exec-call": re.compile(r"\bexec\s*\(", re.I),
}

for hook in ("preinstall", "install", "postinstall"):
    value = scripts.get(hook)
    if not isinstance(value, str):
        continue
    matched = sorted(label for label, pattern in patterns.items() if pattern.search(value))
    if matched:
        print(f"{name} {hook} matched {','.join(matched)} ({path})")
PY
)
      done
  done < <(sort -u "$roots")

  if [[ -s "$hits" ]]; then
    warn "Global npm/Bun/pnpm package lifecycle hooks contain generic risky patterns; script contents suppressed:"
    sort -u "$hits" | sed -n '1,80p' | sed 's/^/       /'
  else
    ok "No generic risky lifecycle hooks found in checked global npm/Bun/pnpm package roots."
  fi
}

check_extended_persistence_snippets() {
  local hits="$TMPDIR_CREATED/extended-persistence.txt"
  : > "$hits"

  local pattern='curl[[:space:]]|wget[[:space:]]|base64[[:space:]]+(-d|--decode)|/dev/shm/|/tmp/[^[:space:]";]*(\.sh|\.py|\.pl|\.bin|\.elf)|/var/tmp/[^[:space:]";]*(\.sh|\.py|\.pl|\.bin|\.elf)|(^|[^[:alnum:]_.-])nc[[:space:]]|(^|[^[:alnum:]_.-])ncat[[:space:]]|(^|[^[:alnum:]_.-])socat[[:space:]]|bash[[:space:]]+-c.*(curl|wget|base64|/tmp/|/dev/shm/)|sh[[:space:]]+-c.*(curl|wget|base64|/tmp/|/dev/shm/)|python3?[[:space:]]+-c.*(socket|urllib|requests|base64|exec)'
  local dirs=(
    "/etc/systemd/system"
    "/run/systemd/system"
    "/etc/pacman.d/hooks"
  )
  if [[ "$(id -u)" -eq 0 ]]; then
    dirs+=("/usr/lib/systemd/system")
  fi
  local home_dir
  while IFS= read -r home_dir; do
    [[ -d "$home_dir" ]] || continue
    dirs+=(
      "$home_dir/.config/systemd/user"
      "$home_dir/.config/autostart"
      "$home_dir/.config/hypr/autostart.lua"
    )
  done < <(candidate_homes)

  local dir file candidates
  candidates="$TMPDIR_CREATED/extended-persistence-candidates.txt"
  : > "$candidates"
  for dir in "${dirs[@]}"; do
    if [[ -f "$dir" ]]; then
      printf '%s\0' "$dir" >> "$candidates"
    elif [[ -d "$dir" ]]; then
      find "$dir" -type f \
        \( -name '*.service' -o -name '*.timer' -o -name '*.desktop' -o -name '*.hook' -o -name '*.conf' -o -name 'autostart.lua' \) \
        -print0 2>/dev/null >> "$candidates"
    fi
  done

  while IFS= read -r -d '' file; do
    if grep -Iq . "$file" 2>/dev/null && grep -qE "$pattern" "$file" 2>/dev/null; then
      printf '%s\n' "$file" >> "$hits"
    fi
  done < "$candidates"

  if [[ -s "$hits" ]]; then
    warn "Persistence-related files contain generic risky command patterns; contents suppressed:"
    sort -u "$hits" | sed -n '1,80p' | sed 's/^/       /'
  else
    ok "No generic risky command patterns found in checked persistence locations."
  fi
}

check_extended_ssh_forced_commands() {
  local hits="$TMPDIR_CREATED/extended-ssh-authorized-keys.txt"
  : > "$hits"

  local home_dir file line_no rest
  while IFS= read -r home_dir; do
    [[ -d "$home_dir" ]] || continue
    file="$home_dir/.ssh/authorized_keys"
    [[ -f "$file" && -r "$file" ]] || continue
    while IFS=: read -r line_no rest; do
      [[ -n "${line_no:-}" ]] || continue
      [[ "${rest:-}" =~ ^[[:space:]]*# ]] && continue
      printf '%s:%s\n' "$file" "$line_no" >> "$hits"
    done < <(grep -nE '(^|[[:space:]])command=' "$file" 2>/dev/null || true)
  done < <(candidate_homes)

  if [[ -s "$hits" ]]; then
    warn "SSH authorized_keys forced-command entries found; line contents suppressed:"
    sort -u "$hits" | sed -n '1,80p' | sed 's/^/       /'
  else
    ok "No SSH authorized_keys forced-command entries found."
  fi
}

check_extended_generic() {
  section "Extended generic compromise checks"
  note "Extended checks are heuristic and may produce false positives; review WARN results manually."
  check_extended_ld_preload
  check_extended_volatile_executables
  check_extended_shell_configs
  check_extended_node_lifecycle_hooks
  check_extended_persistence_snippets
  check_extended_ssh_forced_commands
}

summary() {
  section "Summary"
  echo "BAD findings:  $BAD"
  echo "WARN findings: $WARN"
  echo "OK checks:     $OK"
  echo "Notes:         $NOTE"

  if [[ "$BAD" -gt 0 ]]; then
    cat <<'EOF'

RESULT: COMPROMISE/EXPOSURE EVIDENCE FOUND.
Immediate recommendations:
  1. Disconnect from untrusted networks.
  2. Preserve evidence if forensic review matters.
  3. Rotate SSH, GitHub, npm, Vault, Docker/Podman, browser/session, chat, VPN,
     and other developer credentials from a known-clean device.
  4. Because eBPF rootkit capability was reported, strongly consider reinstalling
     from clean media rather than attempting in-place cleanup.
EOF
    exit 2
  fi

  if [[ "$WARN" -gt 0 ]]; then
    cat <<'EOF'

RESULT: NO STRONG IoC FOUND, BUT WARNINGS REMAIN.
Review warnings above. For higher assurance, rerun with:
  sudo bash aur-sentinel.sh --fetch-list --deep-hash
EOF
    if [[ "$EXTENDED" -eq 0 ]]; then
      cat <<'EOF'
or add --extended for broader generic compromise heuristics:
  sudo bash aur-sentinel.sh --fetch-list --deep-hash --extended
EOF
    fi
    cat <<'EOF'
or boot trusted live media and inspect the installed system offline.
EOF
    exit 1
  fi

  cat <<'EOF'

RESULT: No evidence of this AUR malware campaign found by enabled checks.
Caveat: no live-system script can prove absence of a kernel/rootkit compromise.
For high assurance, inspect from trusted live media and rotate sensitive
credentials if you believe any affected AUR build ran.
EOF
  if [[ "$EXTENDED" -eq 0 ]]; then
    cat <<'EOF'
For broader generic checks, rerun with --extended.
EOF
  fi
}

main() {
  print_header
  build_affected_list

  check_packages "$AFFECTED_LIST_PATH"
  check_logs "$AFFECTED_LIST_PATH"
  check_aur_caches "$AFFECTED_LIST_PATH"
  check_npm_bun_artifacts
  check_systemd
  check_bpf
  check_processes_and_network
  check_files
  if [[ "$EXTENDED" -eq 1 ]]; then
    check_extended_generic
  fi
  summary
}

main "$@"
