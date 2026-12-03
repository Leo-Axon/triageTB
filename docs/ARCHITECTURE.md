# Nomad Portal: architecture and data flow

Purpose of this document: describe what the portal does, where data goes, and which safety rules are enforced by code
versus by prompt, so InfoSec / IT can review it. It describes the prototype as built; it does not claim approval.

## 1. Components

```
Browser (login dialog, progress, evidence, report, approve)
   |  HTTPS in a real deployment (prototype: http://127.0.0.1 only)
FastAPI server
   |-- Session store ........ in-memory credential vault, per browser session
   |-- Orchestrator ......... model <-> tools loop, evidence capture, login pause/resume
   |      |-- Model adapter . scripted (offline) | anthropic (remote model)
   |      '-- Validator ..... deterministic confidence caps and citation checks
   |-- Connectors ........... read-only tools per source system (demo | live)
   |-- Case store ........... data/cases/*.json (no credentials)
   |-- Audit log ............ data/audit.jsonl (append-only, redacted)
   '-- Publisher ............ only write path; refuses without a matching human approval
```

## 2. Data flow (what leaves the process)

| From | To | What | Gated by |
|---|---|---|---|
| Browser | Server | typed credentials (once, at login) | session cookie (HttpOnly, SameSite=Strict), CSRF header |
| Server | Source system | the connector's own auth call, then read-only queries | connector allowlist, inventory file, TLS verification always on |
| Server | Model (remote) | ticket text + tool results (redacted, optional number masking) | `NOMAD_LLM=anthropic`; live mode needs `NOMAD_LIVE_APPROVED=yes` |
| Server | Disk | cases, evidence, audit events | credentials are never written (tested) |
| Server | Jira / Slack / Drive | **nothing** in this prototype | no publisher for them exists |

Open question for InfoSec: tool results (SIP traces, phone numbers, call data) go to the model in live mode. Which
model/environment is approved, and does `NOMAD_MASK_NUMBERS` need to be mandatory?

## 3. Credentials

- Entered by the user in the browser dialog. The AI model never sees them and never asks for them.
- Each connector's `login()` returns only session material (for example a token). The password is discarded.
- Kept in process memory, keyed by browser session, expiring after 1 hour idle / 8 hours. Lost on restart (verified).
- Never in the case files, audit log, repr/logs, or model input (`redact.py`, tests in `tests/test_security.py`).
- Failed logins are rate limited (5 per minute per session) and error messages never echo input.

## 4. Guardrails: code versus prompt

| Rule | Enforced by |
|---|---|
| SQL must be a single SELECT/SHOW | **code** (`core/sql_guard.py`), tested |
| Model can only call registered read-only tools; unknown tool names refused | **code** (`orchestrator.py`) |
| Model supplies parameters, not URLs or queries; hosts only from inventory | **code** (connector contracts, tested for Homer) |
| TLS verification | **code**: always on, no insecure option |
| Every claim must cite existing evidence; uncited claim capped at 49% | **code** (`agent/validator.py`) |
| RTP claim needs media + SIP/SDP evidence; SBC-fault claim needs INI or OVOC; normalized-DID claim needs SIP evidence; CCS claim cannot rely on unchecked evidence (cap 79%) | **code** (`agent/validator.py`) |
| Missing/unauthenticated source = `not_checked`, never "clean" | **code** (orchestrator), shown in UI and comment |
| Overall confidence limited by the primary claim | **code** |
| Nothing is published without a human approval that matches the exact report hash | **code** (`publish.py`), tested incl. tamper case |
| Live mode cannot start without explicit approval flag and a real model | **code** (`config.py`), tested |
| Investigation method (trace to the first emitting hop, do not conclude from one capture point) | **prompt only** |
| Quality of the model's judgement | **prompt only** (this is why the evaluation set below matters) |

## 5. Differences from the original Nomad worth knowing

- Two logic bugs from the original adapters are fixed and have regression tests: the SBC manipulation-set filter matched
  the row's own Index column; the dialplan comparison ignored regex expressions whenever any 10-15 digit number appeared
  in the XML. (Dest expressions are matched unanchored on purpose: that is how FreeSWITCH/PCRE evaluates them.)
- The original "write only after approval" rule lived in prompts and Cursor's confirmation dialog. Here it is code.
- Original confidence caps lived in prompts. Here the validator applies them.

## 6. Known gaps (not done)

- No SSO / per-user authorization / multi-user isolation beyond browser sessions. Binds to 127.0.0.1 only.
- Live connectors: only Homer, and unverified. VoIPMonitor, CloudWatch, live CCS DB, live SBC, Jira/Confluence,
  Slack, Drive, OVOC are not ported (reported as "not checked: integration pending").
- No Jira publisher (needs a service account and the InfoSec decision). Publishing writes a local markdown file.
- No evaluation harness yet. The model's accuracy is unmeasured; the next step is a truth set of past tickets.
- Reports below 80% can still be approved; consider requiring an explicit acknowledgement.
- Case data is stored unencrypted under `data/`. A real deployment needs encryption at rest, retention and access control.
- Cases are held in one process; a restart marks running cases as failed (no job queue).
