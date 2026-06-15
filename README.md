# AUR Sentinel

Best-effort local triage for the June 2026 Arch User Repository (AUR) supply-chain campaign involving malicious `atomic-lockfile` / `js-digest` / `lockfile-js` npm/Bun package activity, community-reported follow-on package-name indicators such as `nextfile-js`, an ELF payload commonly discussed as `deps`, infostealer behavior, and optional root-only eBPF rootkit behavior.

This project is intentionally small: one auditable Bash script that helps Arch Linux users quickly answer:

- Did I currently have one of the known affected AUR package names installed?
- Does my pacman history show evidence that one of those package names was installed or upgraded?
- Do AUR helper caches contain campaign indicators?
- Do npm/Bun artifacts show the malicious packages?
- Are there obvious persistence, eBPF, process, socket, or payload hash indicators on this host?

> **Important:** this is a triage tool, not a forensic guarantee and not a cleaner. A live host with a kernel/rootkit-capable implant cannot prove itself clean. If you find strong indicators, preserve evidence, rotate credentials from a known-clean device, and consider reinstalling from trusted media.

## Quick start

Review the script first, then run it locally:

```bash
git clone https://github.com/BLTSEC/aur-sentinel.git
cd aur-sentinel
bash aur-sentinel.sh
```

Recommended higher-coverage run:

```bash
sudo bash aur-sentinel.sh --fetch-list --deep-hash
```

Optional extended heuristic review:

```bash
sudo bash aur-sentinel.sh --fetch-list --deep-hash --extended
```

Offline / manually reviewed affected-package list:

```bash
sudo bash aur-sentinel.sh --affected-list ./affected-packages.txt --deep-hash
```

## Safety model

The script is designed to be safer than piping unknown remote scripts into a shell:

- It does **not** execute downloaded code.
- Network access is **off by default**.
- `--fetch-list` downloads public package-name lists as data only and normalizes them before comparison. The primary source is the Arch Linux HedgeDoc list linked from aur-general.
- `--fetch-list` also includes a small supplemental package-name set from the 2026-06-12 Arch aur-general report for names that were absent from the public list URLs when originally verified.
- `--affected-list FILE` lets you use a local list you reviewed or obtained elsewhere.
- It does not upload data anywhere.
- It prints only findings and high-level status, not full package databases, shell histories, browser data, or secrets.
- `--extended` is opt-in because generic compromise heuristics are broader and may produce false positives.

## Indicators of Compromise covered

The script and this README intentionally include public indicators from incident research plus a small number of clearly labeled community-reported indicators. The affected AUR package list is **not embedded** because it changed during early response; use `--fetch-list` or `--affected-list FILE` for package-name matching.

| Type | Indicator |
| --- | --- |
| Malicious npm/Bun package name | `atomic-lockfile` |
| Malicious npm/Bun package name | `js-digest` |
| Malicious/associated npm package name | `lockfile-js` |
| Community-reported suspicious npm package name | `nextfile-js` |
| Payload/build path string | `src/hooks/deps` |
| Payload filename | `deps` |
| Masquerade/suspicious filename | `monero-wallet-gui` |
| Suspicious downloaded script name | `temp.sh` |
| Reported SHA256 | `6144d433f8a0316869877b5f834c801251bbb936e5f1577c5680878c7443c98b` |
| Reported SHA256 | `7883bda1ff15425f2dbe622c45a3ae105ddfa6175009bbf0b0cad9bf5c79b316` |
| Community-reported SHA256 | `47893d9badc38c54b71321263ce8178c1abb10396e0aadf9793e61ec8829e204` |
| Reported 32-character hash string | `42b59fdbe1b72895b2951412222ebf40` |
| Reported ELF payload size | `3,040,376` bytes |
| Reported Tor/onion host fragment | `olrh4mibs62l6kkuvvjyc5lrercqg5tz543r4lsw3o6mh5qb7g7sneid.onion` |
| Reported HTTP path/method | `POST /api/agent` |
| Reported HTTP path/method | `POST /upload` |
| Reported pinned BPF map | `/sys/fs/bpf/hidden_pids` |
| Reported pinned BPF map | `/sys/fs/bpf/hidden_names` |
| Reported pinned BPF map | `/sys/fs/bpf/hidden_inodes` |
| Persistence behavior checked | recent systemd services with `Restart=always` / `RestartSec=30` |

These IoCs are used for local text, metadata, process, persistence, BPF-map, filename, size, and hash checks. Treat matches as triage leads: review context, preserve evidence if needed, and do not assume the script can prove complete compromise scope.

## What it checks

### 1. Pacman / AUR exposure

- Lists current foreign packages with `pacman -Qqm`.
- Compares current foreign package names against an affected-package list when provided.
- Compares all installed package names as a fallback to catch packages that may have moved into third-party repos.
- Checks that `atomic-lockfile`, `js-digest`, `lockfile-js`, and `nextfile-js` are not installed as pacman packages.

### 2. Pacman history

- Reads `/var/log/pacman.log` and rotated compressed logs when available.
- Looks for campaign strings such as `atomic-lockfile`, `js-digest`, `src/hooks/deps`, known hashes, BPF map names, and C2/upload strings from public research.
- Flags `pacman -U` history, because many AUR helpers build packages and install the resulting package file via pacman.
- Compares historical installed/upgraded package names against the affected-package list when available.

### 3. AUR helper and build caches

Searches common per-user cache locations, including when run under `sudo`:

- `~/.cache/yay`
- `~/.cache/paru`
- `~/.cache/pikaur`
- `~/.cache/trizen`
- `~/.cache/aura`
- `~/.cache/pacaur`
- `~/.cache/makepkg`

It looks for campaign indicators in cached PKGBUILDs, install scripts, and related files without executing them.

### 4. npm and Bun artifacts

- Checks global npm packages when `npm` is installed.
- Checks global Bun packages when `bun` is installed.
- Searches user homes and `/tmp` for `node_modules/atomic-lockfile`, `node_modules/js-digest`, `node_modules/lockfile-js`, `node_modules/nextfile-js`, and lockfile/package metadata references.

### 5. Systemd persistence

The analyzed malware was reported to create persistent systemd units when able. The script checks system and user unit directories for campaign strings and flags recent services with persistent restart behavior such as `Restart=always` / `RestartSec=30`.

### 6. eBPF rootkit indicators

Public analysis reported pinned BPF map names:

- `/sys/fs/bpf/hidden_pids`
- `/sys/fs/bpf/hidden_names`
- `/sys/fs/bpf/hidden_inodes`

The script checks for those names directly. If `bpftool` is installed, it also scans `bpftool map list` output.

### 7. Process and socket indicators

- Scans visible process command lines and executable names for campaign IoCs.
- Scans `ss` output for obvious campaign strings when available.

A rootkit can hide process and socket artifacts, so this is useful but not definitive.

### 8. Payload file and hash candidates

By default the script looks for suspicious filenames and sizes, including:

- `deps`
- `monero-wallet-gui`
- paths containing `atomic-lockfile`, `js-digest`, `lockfile-js`, or `nextfile-js`
- files matching the reported 3,040,376-byte ELF payload size

With `--deep-hash`, it also hashes recently modified small files under common roots such as `/home`, `/var/lib`, `/opt`, `/usr/local`, `/tmp`, and `/etc/systemd`.

Known SHA256 indicators included in the script:

- `6144d433f8a0316869877b5f834c801251bbb936e5f1577c5680878c7443c98b`
- `7883bda1ff15425f2dbe622c45a3ae105ddfa6175009bbf0b0cad9bf5c79b316`
- `47893d9badc38c54b71321263ce8178c1abb10396e0aadf9793e61ec8829e204`

### 9. Extended generic compromise checks (`--extended`)

These checks are **off by default** because they are broader than this specific AUR campaign and may produce false positives. They are useful as a conservative first-pass review when you want more than campaign-specific IoCs. Line contents are suppressed for sensitive files where practical.

`--extended` currently checks for:

- non-empty `/etc/ld.so.preload`;
- visible processes running from `/tmp`, `/var/tmp`, `/dev/shm`, or suspicious deleted executables;
- generic shell startup injection patterns in Bash, Zsh, and Fish configs, such as `curl | ...`, `wget | ...`, `eval $(...)`, base64 decode pipes, and `LD_PRELOAD=`;
- risky lifecycle hook patterns in global npm/Bun/pnpm package `preinstall`, `install`, and `postinstall` scripts;
- risky command patterns in persistence-related files such as systemd units, desktop autostarts, pacman hooks, and Hyprland `autostart.lua`;
- SSH `authorized_keys` entries using forced `command=` options.

Treat `--extended` findings as triage leads, not automatic proof of this AUR campaign.

## Options

```text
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
      Show help.
```

## Exit codes

| Exit code | Meaning |
| --- | --- |
| `0` | No evidence found by enabled checks. |
| `1` | Warnings or incomplete checks; exposure could not be fully ruled out. |
| `2` | Strong IoC or affected-package evidence found. |

## Interpreting results

### `[OK]`

That specific check did not find evidence.

### `[WARN]`

Something needs review, or a check could not be completed. Examples:

- affected package name appears in history but provenance is unclear;
- package-list download failed;
- `pacman -U` history exists and should be reviewed;
- suspicious candidate file name exists but does not match a known hash;
- `--extended` heuristic finds generic persistence, shell config, npm hook, volatile executable, or SSH forced-command patterns.

### `[BAD]`

Treat this as meaningful evidence until proven otherwise. Examples:

- currently installed affected AUR package;
- known malicious payload hash match;
- campaign IoC in systemd persistence;
- suspicious pinned BPF map names.

## If indicators are found

1. Disconnect the host from untrusted networks.
2. Preserve evidence if incident response or forensics matter.
3. Rotate credentials from a known-clean device, especially SSH, GitHub, npm, Vault, Docker/Podman, browser/session, chat, and VPN credentials.
4. Consider reinstalling from clean media. Public analysis described optional eBPF rootkit behavior when the payload runs with sufficient privileges, so in-place cleanup may not be trustworthy.

## Research background

This tool is based on public reporting and analysis reviewed through June 15, 2026:

- **BleepingComputer** reported that hundreds of AUR packages were compromised to deliver a rootkit/infostealer and summarized affected credential targets and remediation advice: <https://www.bleepingcomputer.com/news/security/over-400-arch-linux-packages-compromised-to-push-rootkit-infostealer/>
- **IFIN** described the AUR maintainer spoofing/adoption activity, public affected-package list checking, `atomic-lockfile`, later `js-digest` activity, BPF map names, and response guidance: <https://discourse.ifin.network/t/400-aur-packages-compromised-with-infostealer-and-rootkit/577>
- **ioctl.fail** published static analysis of the `deps` ELF payload, including persistence behavior, targeted credential stores, C2/upload indicators, eBPF map names, and hashes: <https://ioctl.fail/preliminary-analysis-of-aur-malware/>
- **Sonatype** reported on a related AUR/npm delivery path where malicious PKGBUILD changes invoked npm to install `atomic-lockfile`: <https://www.sonatype.com/blog/atomic-arch-npm-campaign-adds-malicious-dependency>
- **Arch Linux aur-general thread** coordinated reports and maintainer response for malicious AUR commits: <https://lists.archlinux.org/archives/list/aur-general%40lists.archlinux.org/thread/FGXPCB3ZVCJIV7FX323SBAX2JHYB7ZS4/>
- **lenucksi/aur-malware-check** aggregates community detection scripts and supplemental package-name/npm/hash indicators. Indicators adopted from this source are treated as community-reported unless independently covered above: <https://github.com/lenucksi/aur-malware-check>

The package-name list was changing during early response. This script therefore treats package lists as external data and supports both `--fetch-list` and manually reviewed `--affected-list FILE` workflows.

## Limitations

- A live system with a rootkit can lie to live response tools.
- The affected-package list may be incomplete, stale, or unavailable.
- Renamed, modified, or second-stage payloads may not match current indicators.
- `bpftool` is optional; without it, BPF checking is limited to visible pinned map names.
- `--extended` findings can be noisy and may identify legitimate administrator customizations.
- This tool does not clean malware and does not rotate credentials.

## Development / review

Basic syntax check:

```bash
bash -n aur-sentinel.sh
```

Local dry run without network:

```bash
bash aur-sentinel.sh
```

High-coverage local run:

```bash
sudo bash aur-sentinel.sh --fetch-list --deep-hash
```

Extended heuristic run:

```bash
sudo bash aur-sentinel.sh --fetch-list --deep-hash --extended
```

Contributions should keep the script auditable, avoid executing remote content, and avoid collecting or printing secrets.

## License

MIT License. See [LICENSE](LICENSE).
