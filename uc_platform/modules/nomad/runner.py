"""Starts and supervises the headless Claude Code process for one Nomad run."""
from __future__ import annotations

import os
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from .agent import Run, StreamParser, build_prompt, now, replay_demo

# Jira read tools of the claude.ai connectors (Atlassian, and Axon Jira, which is the one signed in for headless
# runs). Write tools (comment, create, update, transition, delete) are not listed, so headless Claude Code denies them.
DEFAULT_JIRA_TOOLS = ",".join([f"mcp__claude_ai_Atlassian__{t}" for t in (
    "getAccessibleAtlassianResources", "atlassianUserInfo", "getJiraIssue", "searchJiraIssuesUsingJql",
    "getJiraIssueRemoteIssueLinks", "search", "fetch")] + [f"mcp__claude_ai_Axon_Jira__{t}" for t in (
    "get_jira_issue", "search_jira_issues", "get_jira_issue_fields", "get_jira_projects", "get_single_project",
    "get_jira_link_types")])
DENIED_TOOLS = "Bash,Write,Edit,MultiEdit,NotebookEdit,WebFetch,WebSearch"
MAX_RUN_S = 30 * 60


@dataclass
class RunnerConfig:
    repo_root: Path
    mcp_config: Path
    work_dir: Path
    model: str = ""
    jira_tools: str = DEFAULT_JIRA_TOOLS

    @classmethod
    def from_env(cls, repo_root: Path, data_dir: Path) -> "RunnerConfig":
        return cls(repo_root=repo_root,
                   mcp_config=Path(os.environ.get("UC_NOMAD_MCP_CONFIG", repo_root / ".mcp.json")),
                   work_dir=data_dir / "nomad_work",
                   model=os.environ.get("UC_NOMAD_MODEL", ""),
                   jira_tools=os.environ.get("UC_NOMAD_JIRA_TOOLS", DEFAULT_JIRA_TOOLS))


def claude_executable() -> str | None:
    return shutil.which("claude")


def readiness(cfg: RunnerConfig) -> dict[str, object]:
    exe = claude_executable()
    checks = {
        "claude_cli": bool(exe),
        "mcp_config": cfg.mcp_config.is_file(),
        "inventory": (cfg.repo_root / "config" / "inventory").is_dir(),
    }
    return {"ready": all(checks.values()), "checks": checks}


def command(cfg: RunnerConfig) -> list[str]:
    exe = claude_executable()
    if not exe:
        raise RuntimeError("Claude Code CLI (claude) not found on PATH.")
    cmd = [exe, "-p", "--output-format", "stream-json", "--verbose",
           "--mcp-config", str(cfg.mcp_config.resolve()),
           "--allowedTools", "mcp__nomad," + cfg.jira_tools,
           "--disallowedTools", DENIED_TOOLS]
    if cfg.model:
        cmd += ["--model", cfg.model]
    return cmd


def with_extra_tools(cmd: list[str], extra: list[str]) -> list[str]:
    """Add the read-only tools the user allowed for one run to --allowedTools."""
    if extra and "--allowedTools" in cmd:
        i = cmd.index("--allowedTools") + 1
        cmd = [*cmd[:i], cmd[i] + "," + ",".join(extra), *cmd[i + 1:]]
    return cmd


class Handle:
    def __init__(self) -> None:
        self.cancelled = threading.Event()
        self.proc: subprocess.Popen[str] | None = None
        self.thread: threading.Thread | None = None

    def cancel(self) -> None:
        self.cancelled.set()
        p = self.proc
        if p and p.poll() is None:
            if os.name == "nt":  # claude.cmd -> node: kill the whole tree
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(p.pid)], capture_output=True, check=False)
            else:
                p.terminate()


def _finish(run: Run, parser: StreamParser, handle: Handle, error: str | None) -> None:
    with parser.lock:
        for c in run.calls:
            if c.status == "running":
                c.status, c.ended_at = "error", now()
                c.summary = c.summary or "No result (run ended)."
        if handle.cancelled.is_set():
            run.status = "cancelled"
        elif error or run.error:
            run.status, run.error = "failed", run.error or error
        else:
            run.status = "done"
        run.finished_at = now()
        run.version += 1


def start(run: Run, cfg: RunnerConfig, ticket_text: str, on_done) -> Handle:  # type: ignore[no-untyped-def]
    handle = Handle()
    parser = StreamParser(run)

    def work() -> None:
        error: str | None = None
        try:
            if run.runner == "demo":
                replay_demo(parser, run.key, handle.cancelled)
            else:
                cfg.work_dir.mkdir(parents=True, exist_ok=True)
                env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
                handle.proc = subprocess.Popen(
                    with_extra_tools(command(cfg), run.extra_tools), cwd=cfg.work_dir, env=env, text=True, encoding="utf-8", errors="replace",
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                p = handle.proc
                assert p.stdin and p.stdout and p.stderr
                p.stdin.write(build_prompt(run.key, ticket_text))  # prompt goes over stdin, never on a command line
                p.stdin.close()
                stderr: list[str] = []
                threading.Thread(target=lambda: stderr.extend(p.stderr), daemon=True).start()  # type: ignore[arg-type]
                timer = threading.Timer(MAX_RUN_S, handle.cancel)
                timer.start()
                started = time.time()
                for line in p.stdout:
                    parser.feed_line(line)
                code = p.wait()
                timer.cancel()
                if code != 0 and not handle.cancelled.is_set():
                    tail = "".join(stderr)[-400:].strip()
                    error = f"claude exited with code {code}" + (f": {tail}" if tail else "")
                if time.time() - started >= MAX_RUN_S:
                    error = "Run stopped after 30 minutes."
        except Exception as ex:  # noqa: BLE001
            error = f"{type(ex).__name__}: {ex}"
        _finish(run, parser, handle, error)
        on_done(run)

    handle.thread = threading.Thread(target=work, name=f"nomad-run-{run.id}", daemon=True)
    handle.thread.start()
    return handle
