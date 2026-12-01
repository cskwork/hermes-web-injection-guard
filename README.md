# hermes-web-injection-guard

Portable, cross-platform (macOS, Linux, Windows) prompt-injection defense-in-depth for [NousResearch Hermes Agent](https://github.com/NousResearch/hermes-agent) web, browser, MCP, and web-fetching terminal activity.

## Why This Exists

Hermes natively wraps `web_search`, `web_extract`, `browser_*`, and `mcp_*` in `<untrusted_tool_result>` tags and logs `scan_for_threats()` metadata, but leaves four practical gaps when running on a personal workstation:

1. **Web/social activity via `terminal` is unwrapped** — `curl`, `wget`, Playwright, `ego-browser`, or custom scraping/SNS CLI scripts return raw web/comment text directly into context.
2. **No post-web session taint enforcement** — reading untrusted web content does not restrict follow-up reads of credential files, persistence modifications, or outbound exfiltration sinks.
3. **Invisible Unicode smuggling** — zero-width characters, BiDi overrides, and Unicode TAG block smuggling (`U+E0000`–`U+E007F`) are detected only as metadata instead of stripped before the model reads them.
4. **Permissive defaults** — `browser.use_real_profile`, silent `memory`/`skills` writes, empty `approvals.smart_policy`/`approvals.deny`, and unrestricted cron toolsets widen the blast radius.

## Quick Install (Any PC)

### Option A — Full Portable Security Setup (Recommended)
Installs the plugin, idempotently hardens `~/.hermes/config.yaml`, and adds the web security policy to `~/.hermes/SOUL.md`:

```bash
git clone https://github.com/cskwork/hermes-web-injection-guard.git
cd hermes-web-injection-guard
python3 install.py --dry-run   # preview changes first
python3 install.py             # apply to ~/.hermes (or pass --hermes-home)
hermes gateway restart         # reload live gateway/cron daemon if running
```

Flags:
- `--hermes-home <path>`: target a custom profile or `HERMES_HOME`
- `--plugin-only`: copy plugin files without editing `config.yaml` or `SOUL.md`
- `--keep-real-profile`: keep `browser.use_real_profile` untouched
- `--no-write-approval`: skip setting `memory.write_approval` and `skills.write_approval`
- `--uninstall`: remove the plugin, disable it in `config.yaml`, and remove the managed `SOUL.md` block

### Option B — Manual / Plugin-Only Install
```bash
git clone https://github.com/cskwork/hermes-web-injection-guard.git
cd hermes-web-injection-guard
python3 install.py --plugin-only
hermes plugins enable web-injection-guard
hermes plugins enable security-guidance
```
Then merge [snippets/config-hardening.yaml](snippets/config-hardening.yaml) and [snippets/SOUL-web-security.md](snippets/SOUL-web-security.md) as needed.

> **Why not `hermes plugins install <git-url>`?** Hermes's static `plugin-guard` install scanner blocks third-party repos containing literal exfiltration domain lists or reverse-shell detection patterns—which this guard intentionally keeps in plain, auditable text rather than obfuscating. Clone, review the code directly, and run `python3 install.py`.

## What It Protects

- **Output sanitization (`transform_tool_result`)**:
  - Tracks web/browser/MCP tools (`web_search`, `web_extract`, `x_search`, `browser_*`, `mcp_*`) and web-fetching `terminal` commands (`curl`, `wget`, `Invoke-WebRequest`, `playwright`, `ego-browser`, `requests.get`, external `http(s)://` URLs, plus custom tokens via `HERMES_WEB_GUARD_EXTRA_WEB_CMDS`).
  - Strips invisible Unicode smuggling (zero-width, BiDi, Unicode TAG block) while preserving legitimate RGI subdivision flag sequences.
  - Scans outputs with Hermes's `tools.threat_patterns.scan_for_threats(..., scope="context")` plus ChatML/XML/system-spoof and Korean indirect-injection signatures.
  - Wraps unwrapped web-via-terminal outputs inside `<untrusted_web_terminal_output>` while preserving valid terminal JSON structure.
  - Prepends a visible alert banner on hits and writes redacted metadata to `<HERMES_HOME>/logs/web-security.jsonl`.
- **Pre-tool enforcement (`pre_tool_call`)**:
  - Always blocks `file://` targets in web/browser tools, known attacker callback/exfil/tunnel domains, and embedded secret-prefix URLs.
  - In any web-tainted session, hard-blocks reads/writes to sensitive credential stores (`.hermes/.env`, `auth.json`, `.ssh`, `.aws`, `.gnupg`, `.kube`, `.netrc`, macOS Keychain, Windows Credential Manager) and persistence files (`config.yaml`, `SOUL.md`, `plugins/`, `hooks/`, `cron/jobs.json`, shell startup files, LaunchAgents, systemd user units, PowerShell profile), plus shell exfil/RCE sinks.
  - Once an injection alert fires in a session, escalates `cronjob_manage`, `skill_manage` mutations, `execute_code`, `browser_exec`, `browser_cdp`, `delegate_task`, and risky shell commands (`git push`, HTTP mutations, `ssh`/`scp`, schedulers, inline `-c`/`-e`) to explicit human approval (fail-closed in unattended cron jobs).

## Configuration & Controls

| Environment Variable | Purpose |
|---|---|
| `HERMES_WEB_GUARD_DISABLE=1` | Emergency kill switch to bypass all plugin hooks |
| `HERMES_WEB_GUARD_EXTRA_WEB_CMDS` | Comma-separated substrings for custom web-fetching CLI scripts (e.g., `my_scraper.py,reddit_client.mjs`) |

Audit events are written to `<HERMES_HOME>/logs/web-security.jsonl` (rotated at 5 MB, no raw web page dumps).

## Security Boundary Note

Per Hermes Agent's `SECURITY.md` §2.2, in-process hooks, regex scanners, and approval rules are **defense-in-depth heuristics**, not an OS containment boundary. On `terminal.backend: local`, a novel obfuscated injection that avoids signatures and stays inside allowed tools/paths is only strictly contained by OS-level sandboxing (Docker or NVIDIA OpenShell).

## License

MIT — see [LICENSE](LICENSE).
