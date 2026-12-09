# Tests and evidence

Everything here is runnable and its output is saved in `results/`. See `../docs/CHANGES-AND-EVIDENCE.md` for what each result means.

| Script | What it shows | Needs |
|---|---|---|
| `macos/run_tests.sh` | 72 checks of the macOS tool (fake keychains via a stubbed `security`) | zsh, openssl, python3, git, keytool; creates empty placeholder files under `/System/Library/Keychains` and `/Library/Keychains` (run in a container or VM, as root) |
| `linux/run_tests.sh` | 54 checks of the Linux tool | python3, openssl, git, keytool |
| `windows/run_tests.sh` | 45 checks of the Windows tool, run under PowerShell 7 on Linux/macOS (certificate sources replaced by `-TrustSource`) | `PWSH=/path/to/pwsh`, python3, openssl, git, keytool |
| `experiments/legacy_vs_v2.sh` | The **original** tools vs v2 on the same files: what each modifies | zsh, python3, openssl, git; `PWSH=` for the Windows part |
| `experiments/trust_override.sh` | Why the environment-variable policy changed: curl, git, pip, requests and urllib against an "internal-CA" site and a "Zscaler-inspected" site | openssl, curl, git, pip3, python3 + requests |
| `legacy/` | The original scripts, for the comparison only. Do not deploy | |
| `lib/make_fixtures.sh` | Creates throw-away test CAs | openssl |

Run, for example: `bash tests/linux/run_tests.sh` (set `TEST_WORK=/some/dir` to keep the fixtures).

Not covered by any of these: real macOS (Keychain output, `launchctl`), real Windows (certificate stores, registry
environment variables, scheduled tasks, Windows PowerShell 5.1), Jamf, Docker itself, a real Zscaler Client Connector.
