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
