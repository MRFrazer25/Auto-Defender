# AutoDefender Threat Model

A short summary of what AutoDefender protects, what could go wrong, and how the code handles it.

## What it stores

| Data | Where | Notes |
| --- | --- | --- |
| Threats and recommended actions | SQLite database (`autodefender.db` by default) | IP addresses, ports, alert signatures, AI explanations. Only the event fields AutoDefender uses are kept (no URLs, DNS names, TLS details, or payloads). Optional retention purge. |
| Audit log | `audit.db` | Sign-ins and changes, hash-chained so edits are detectable. |
| IP lists | `ip_lists.json` | Whitelist and blacklist. |
| Drop rules | `suricata_rules/autodefender_custom.rules` + `autodefender_blocks.json` | Rules AutoDefender wrote and when they expire. |

On Linux/macOS the databases and CLI exports are created readable by the current user only. Nothing above is committed to git (see `.gitignore`).

## Who can do what

- **Web console**: anyone who can open the page when no password is set (the public demo). In that mode uploads, playbook and IP list edits, data deletion, webhooks, custom Ollama endpoints, and Suricata reloads are turned off, and rule changes are dry runs, so a visitor can't block anything or aim the server at other hosts. The console then only opens the built-in demo log and its own demo copies of the database, rules, IP lists, and audit log, which all visitors share. The demo configuration loaded after signing in uses a separate copy, so threats added there never reach visitors. Visitors can read the built-in playbooks but not change them, and don't see the ones saved at `AUTODEFENDER_PLAYBOOKS`. Without that setting the Playbook Editor changes the built-in file itself, which visitors can then read. Set a password to use your own files. When `AUTODEFENDER_UI_PASSWORD` is set, only someone who knows it. There are no user accounts or sign-up pages. A local install listens on localhost only.
- **CLI**: anyone who can run commands on the machine (same trust as the files themselves).
- **Log authors**: anyone who can send network traffic can influence log fields (signatures, IPs, HTTP data). Treated as untrusted input.

## Secrets it needs

- `AUTODEFENDER_UI_PASSWORD` (optional; environment variable or Streamlit secrets, never in the repo).
- Optional webhook URL (Slack/Teams URLs are secrets; never logged).

## Outside services

| Service | When | What is sent |
| --- | --- | --- |
| Ollama | AI explanations and rule suggestions | Threat details. Runs locally by default. |
| Webhook (Slack/Teams) | Only when you approve a `WEBHOOK_NOTIFY` step | Threat summary. https and public hosts only. |
| GeoIP | Never over the network | Uses local GeoLite2 files. |

## Main risks and controls

| Risk | Control |
| --- | --- |
| Someone else opens the console and approves rules | Optional password; set it whenever others can reach the console (12+ characters, no example values). Localhost binding, per-client lockout after 5 failures per 5 minutes (survives restarts) plus a global backoff that never hard-locks the operator, 30-minute idle sign-out, sign-out when the password changes |
| Malicious log data tricks the AI into a harmful rule (prompt injection) | Log data is fenced off as untrusted in prompts; AI rules must be exactly one `drop` rule for the threat's own source IP; `any`, loopback, and whitelisted IPs are refused |
| Rule file corruption or injected extra rules | Rules are rebuilt from validated parts on one line, SIDs assigned by AutoDefender, backups before every change |
| Log data or AI output rendered as links/HTML in the console | All untrusted text is escaped before display; terminal output escapes Rich markup |
| Spreadsheet formula injection in exports | CSV cells starting with `=`, `+`, `-`, `@` are neutralized |
| Path tricks to read or write other files | Paths must stay inside the project, Suricata's log folders, or `AUTODEFENDER_ALLOWED_DIRS`; symlinks are resolved first |
| Alert floods exhausting the machine | Bounded AI worker pool, a per-minute AI call budget, repeat-alert cooldowns, capped per-IP tracking |
| Blocking the victim or an ordinary server instead of the attacker | A drop rule is only proposed if the alert shows that its source opened the connection (Suricata's `direction` field) or names it as the attacker (the rule's `target` keyword), and never for your own address in outgoing traffic; otherwise a person is asked to check |
| Two people approving the same action at once | Actions are claimed atomically in the database before anything is written |
| Real people or companies named in demo data | `tools/check_demo_data.py` fails on real IPs, AS numbers, or organization names (runs in CI) |
| Vulnerable or fake dependencies | Only well-known packages; pip-audit in CI plus GitHub's Dependabot alerts (a repo setting); GitHub Actions pinned to commit SHAs |

## Out of scope

- Protecting against someone who already has shell access to the machine.
- Blocking traffic by itself: drop rules only take effect when Suricata runs inline (IPS mode).
- Hosting the console on the public internet without a reverse proxy that adds HTTPS.
