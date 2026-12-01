# Changelog

## v0.1.0 (2026-12-02)

Initial portable release of `hermes-web-injection-guard`:

- **Hermes plugin (`web-injection-guard`)**:
  - `transform_tool_result` sanitization for `web_search`, `web_extract`, `x_search`, `browser_*`, `mcp_*`, and web-fetching `terminal` commands.
  - Invisible Unicode smuggling stripping (zero-width, BiDi overrides, Unicode TAG block `U+E0000`–`U+E007F`, preserving RGI subdivision flags).
  - Prompt-injection scanning combining Hermes `tools.threat_patterns.scan_for_threats` with ChatML/XML/bracket role-spoof and Korean indirect-injection rules.
  - `<untrusted_web_terminal_output>` wrapping for unwrapped web-fetching terminal commands while preserving valid terminal JSON output.
  - Per-session web-taint tracking with cross-platform (macOS, Linux, Windows) credential/persistence/exfil hard blocks in `pre_tool_call`.
  - Automatic escalation to human approval (fail-closed in cron) for high-impact tools after an injection alert.
  - Compact JSONL audit logging to `<HERMES_HOME>/logs/web-security.jsonl`.
- **Portable installer (`install.py`) & reference snippets**:
  - Idempotent cross-platform installer supporting `--dry-run`, `--plugin-only`, `--hermes-home`, `--keep-real-profile`, `--no-write-approval`, and `--uninstall`.
  - Ready-to-merge `snippets/config-hardening.yaml` and `snippets/SOUL-web-security.md`.
