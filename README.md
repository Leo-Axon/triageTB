# Nomad Portal

Web portal version of Nomad (Ops UC call-triage assistant). Python / FastAPI backend, plain-JS frontend (no build step).

**Status: working prototype in DEMO mode.** It runs end to end on synthetic data. Real connectors are off by default and
must not be enabled until InfoSec / IT approve the data flow (see `docs/ARCHITECTURE.md`).

## Run (demo mode)

```bash
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt      # Windows; use .venv/bin/python on Linux/macOS
.venv/Scripts/python -m nomad_portal.server                  # http://127.0.0.1:8000
.venv/Scripts/python -m pytest -q                            # 56 tests
```

In the portal: click **Start investigation**. When a system needs a login, a dialog pops up. In demo mode the credentials
are `demo` / `demo` for every system. You can also **Skip** a system; it is then recorded as *not checked* and the
validator lowers confidence automatically.

## What is real and what is demo

| Part | State |
|---|---|
| Login dialog, per-session in-memory credential vault, pause/resume of a run | real |
| Evidence numbering, confidence validator, approval gate, audit log, redaction | real, tested |
| Ported logic: SQL guard, DID normalization, INI parser, dialplan comparison | real, ported from the original MCPs, 2 bugs fixed |
| Homer live connector | written, **not verified** against a real server |
| Demo connectors (Homer / CCS DB / SBC) | synthetic data, but they run the real parsers |
| Agent | `scripted` = fixed replay of the demo ticket (NOT an AI). `anthropic` = real model, needs `ANTHROPIC_API_KEY` |
| VoIPMonitor, CloudWatch, live CCS DB, live SBC, Jira/Confluence, Slack, Drive, OVOC | not ported yet |

## Configuration (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `NOMAD_MODE` | `demo` | `live` refuses to start unless `NOMAD_LIVE_APPROVED=yes` **and** `NOMAD_LLM=anthropic` |
| `NOMAD_LLM` | `scripted` | `anthropic` sends tool results to the model; only after approval |
| `NOMAD_MASK_NUMBERS` | off | `1` masks phone numbers (keeps last 4 digits) before they reach the model |
| `NOMAD_DATA_DIR` | `./data` | cases + `audit.jsonl` (git-ignored) |
| `NOMAD_HOSTS_FILE` | `./config/hosts.json` | inventory for live connectors (git-ignored; see `config/hosts.example.json`) |

## Local MCP server for Claude Code (`nomad_mcp/`)

One Python MCP server replaces the original Cursor-only Node MCPs and PowerShell scripts. Claude Code (or any MCP
client) is the model; Nomad supplies read-only tools.

```bash
.venv/Scripts/python -m pip install -r requirements.txt
cp .mcp.json.example .mcp.json        # fill in the absolute path; .mcp.json is git-ignored
# host inventory: config/inventory/*.json (git-ignored; copied from the original tools/*/hosts.json)
```

Open Claude Code in this folder and approve the `nomad` server. When a tool needs a login, a browser tab opens on
`127.0.0.1` for you to type it (or Skip, which records the system as *not checked*). Credentials stay in the MCP
process memory only. CloudWatch uses your own `saml2aws` session; Jira, Slack and Drive use Claude's own connectors.

| Tool | Replaces (original) |
|---|---|
| `resolve_host` | `resolve_*_host` in every MCP + `tools/*/hosts.json` |
| `homer_search_call`, `homer_export_pcap` | `homer-mcp`, `homer-login/search/export-pcap.ps1` |
| `voipmonitor_search_cdr`, `voipmonitor_export_pcap` | `voipmonitor-mcp`, `voipmonitor-*.ps1` |
| `ccs_db_list_schemas`, `ccs_db_show_columns`, `ccs_db_lookup_cnc/did/dialplan` | `ccs-db-mcp`, `ccs-db-*.ps1` |
| `sbc_download_ini`, `sbc_extract_ini` | `axon-sbc-mcp`, `sbc-*.ps1`, `axon-sbc-http.ps1` |
| `cloudwatch_lookup`, `cloudwatch_whoami` | `cloudwatch-mcp`, `cloudwatch-*.ps1` |
| `audio_measure` | `ffmpeg/Measure-AudioQuality.ps1` |
| case folders `cases/REP-<id>/<Platform>/` | `case-artifacts/Resolve-CaseArtifact.ps1` |
| `validate_report` | confidence caps that lived only in prompts |
| Claude's Slack / Google Drive / Atlassian connectors | `slack-mcp`, `gdrive-mcp`, `slack-*.ps1`, `gdrive-*.ps1`, Cursor plugins |

Not ported on purpose: one-off scripts under the original `cases/` folders, and the `chuacuz.ps1` easter egg.

Differences from the original: TLS is always verified (SBC private CA via `NOMAD_CA_BUNDLE` instead of
`AXON_SBC_TLS_INSECURE`); no session tokens are cached on disk (the original kept them in `tools/*/.secrets/`);
CCS DB passwords are typed per cluster instead of stored in Windows environment variables.

## UC Intelligence Platform (`uc_platform/`)

One local dashboard for Ops UC tools and AI agents. Nomad ("Incident Investigation") is the first module.

```bash
.venv/Scripts/python -m uc_platform          # open http://localhost:8100 (use localhost, see Dialplan below)
```

Type a Jira key (`REP-12345`, or just `12345`) and click **Investigate**. The server starts headless Claude Code
(`claude -p --output-format stream-json`) with the nomad MCP from `.mcp.json`; every tool call becomes a step on the
page, and the findings come from `validate_report`. It uses your own Claude Code login, no API key.

- Allowed tools: `mcp__nomad` plus the read-only tools of the claude.ai Atlassian connector. Bash, Write, Edit, Web
  are denied, and anything else not allowed is denied by headless Claude Code.
- Jira: sign the Atlassian connector in once (`claude` in a terminal, `/mcp`, Atlassian), or paste the ticket text.
- One run at a time (logins pop up in your browser). Each run is a fresh MCP process, so logins are asked again per run.
- Settings (gear): runner `claude` (real) or `demo` (synthetic replay, clearly labelled), and the model.
- Env: `UC_PORT`, `UC_DATA_DIR`, `UC_NOMAD_RUNNER`, `UC_NOMAD_MODEL`, `UC_NOMAD_MCP_CONFIG`, `UC_NOMAD_JIRA_TOOLS`.
- Run history: `data/uc_runs/*.json`; audit: `data/uc_audit.jsonl` (both git-ignored).

Adding a module: register it in `uc_platform/modules/__init__.py`, add its API routes in `uc_platform/server.py`
and its panel in `uc_platform/static/`.

### Dialplan Manager (`uc_platform/modules/dialplan/`)

Python port of the PowerShell Dialplan Manager (preview, apply, verify and roll back AudioCodes dial-plan rules,
paired replication, audit). Same HTTP API, same browser page, same `dialplan_users.json` and `dialplan_audit.jsonl`
formats, so files from the PowerShell tool keep working.

- `python -m uc_platform` starts it on `localhost:8091` and shows it in the platform (set `UC_DIALPLAN_AUTOSTART=0`
  to run it yourself). Open the platform as `http://localhost:8100`: the manager's session cookie is
  SameSite=Strict, so the frame only works when both are on `localhost`.
- Alone: `python -m uc_platform.modules.dialplan [--allow-frame-from http://localhost:8100]`. Options mirror the
  PowerShell ones (`--port --use-https --validate-certificate --users-file --audit-file --listen-prefix
  --public-origin --no-listen --no-browser`, plus `--tls-cert/--tls-key` for an `https://` listener).
- Users: `python -m uc_platform.modules.dialplan.admin add-user --username <name> --role admin` (prompts for the
  password). Default files are `data/dialplan/`; `UC_DIALPLAN_USERS` / `UC_DIALPLAN_AUDIT` point elsewhere, for
  example at the existing PowerShell `dialplan_users.json`.
- Devices: `config/dialplan_devices.json` (git-ignored, internal host names); format in
  `config/dialplan_devices.example.json`. `UC_DIALPLAN_DEVICES` points elsewhere.
- Tests never contact an SBC: `tests/test_dialplan.py` runs against `tests/dialplan_mock_sbc.py` (a port of
  `mock_sbc.ps1`) and checks the pure logic against outputs recorded from the PowerShell `lib_dialplan.ps1`
  (`tests/fixtures/dialplan_parity_*.json`).

## Layout

```
nomad_portal/
  core/         pure logic: sql_guard, did_normalize, ini_parser, dialplan
  connectors/   base contract, demo connectors, live Homer connector, registry
  agent/        playbook (prompt), orchestrator, validator (guardrails in code), model adapters
  server.py     FastAPI app (sessions, login, cases, SSE progress, approve/publish)
  static/       index.html, app.js, style.css
tests/          unit + end-to-end (API) tests
docs/           ARCHITECTURE.md
```
