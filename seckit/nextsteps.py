"""Suggested next actions an agent can offer the user after init, scan or doctor.

Each step says what it does, why it fits this project, the exact command and
which project files it would write, so the agent can tell at a glance whether
the step needs the user's go-ahead. Steps are ordered; agents show the first few.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

_WEB = {"FastAPI", "Next.js", "Node.js", "Vite"}
LIMIT = 4


def _step(step_id: str, title: str, why: str, command: str, writes: list[str] | None = None) -> dict[str, Any]:
    return {"id": step_id, "title": title, "why": why, "command": command, "writes": writes or []}


def _audit(stack: list[str]) -> dict[str, Any]:
    web = sorted(_WEB.intersection(stack))
    why = (f"{', '.join(web)} detected: a static scan does not check authorization, input handling or business logic."
           if web else "A static scan only matches known patterns; an audit reads the code that handles untrusted input.")
    return _step("audit", "Full security audit (read-only)", why,
                 "Use the seckit-audit skill (starts with `seckit surface --json`).")


def _supply_chain(root: Path) -> dict[str, Any] | None:
    if not (root / ".github" / "workflows").is_dir():
        return None
    return _step("supply-chain", "Check CI and dependencies for supply-chain risks",
                 "GitHub Actions workflows found: unpinned actions, broad permissions and script injection are common.",
                 "seckit supply-chain --json")


def _ordered(steps: list[dict[str, Any] | None]) -> list[dict[str, Any]]:
    return [step for step in steps if step][:LIMIT]


def after_scan(root: Path, report: dict[str, Any]) -> list[dict[str, Any]]:
    findings = report.get("findings", [])
    stack = report.get("stack", [])
    steps: list[dict[str, Any] | None] = []
    if report.get("errors"):
        steps.append(_step("doctor", "Find out why some checks did not run",
                           "The scan is incomplete, so a missing finding does not mean the code is clean.",
                           "seckit doctor --json"))
    fixable = [f for f in findings if f.get("fix_available")]
    if fixable:
        steps.append(_step("fix", f"Review proposed fixes for {len(fixable)} finding(s)",
                           "Seckit has exact diffs for these; reviewing them changes nothing.",
                           "seckit fix --check --json",
                           []))
    stale = sum(1 for f in findings if (f.get("triage") or {}).get("stale"))
    dropped = len(report.get("suppressed", [])) + sum(1 for f in findings if (f.get("triage") or {}).get("verdict") == "false_positive")
    if stale or dropped:
        steps.append(_step("residue", "Check what the sieve dropped",
                           (f"{stale} verdict(s) are stale: the code changed since they were recorded. " if stale else "")
                           + f"{dropped} finding(s) are suppressed or marked false positive; residue checks those decisions "
                           "still hold and picks files for a spot check.",
                           "seckit residue --json"))
    manual = len(findings) - len(fixable)
    if manual:
        steps.append(_step("review", f"Review {manual} finding(s) without an automatic fix",
                           "Each needs a verdict in context: real issue to fix, or a false positive to record.",
                           "seckit triage FINDING_ID --verdict ... --reason '...'", [".seckit/triage.json"]))
    steps.append(_audit(stack))
    steps.append(_supply_chain(root))
    return _ordered(steps)


def after_init(root: Path, stack: list[str], created: list[str], mcp_registered: bool, on_path: bool) -> list[dict[str, Any]]:
    steps: list[dict[str, Any] | None] = [
        _step("scan", "Run the first scan", "Code, dependencies, configuration and leaked secrets in one pass.",
              "seckit scan --json"),
        _audit(stack),
    ]
    agent_files = [path for path in created if not path.startswith(".seckit") and path != ".mcp.json"]
    if agent_files and (root / ".git").exists():
        steps.append(_step("commit-agent-files", "Decide whether to commit the agent files",
                           "They contain no machine-specific paths, so committing them gives teammates' agents the same setup."
                           if on_path else
                           "They contain this machine's install path; install Seckit with pipx or uv first if you want to commit them.",
                           "git add " + " ".join(sorted({path.split("/", 1)[0] for path in agent_files}))))
    if not mcp_registered:
        steps.append(_step("mcp", "Optional: register the MCP server",
                           "Only needed if you want Seckit as MCP tools; the CLI is enough for agents with a shell.",
                           "seckit init --mcp", [".mcp.json"]))
    return _ordered(steps)


def after_doctor(report: dict[str, Any]) -> list[dict[str, Any]]:
    steps: list[dict[str, Any] | None] = []
    command = report.get("command", {})
    if command.get("path") and not command.get("ours"):
        steps.append(_step("fix-path", "`seckit` on PATH is a different installation",
                           f"{command['path']} does not run this Seckit; agent instructions would call the wrong program.",
                           "pipx install --force seckit"))
    if set(report.get("expected_versions", {})) - set(report.get("tools", {})):
        steps.append(_step("init", "Install the scanners", "Trivy or Semgrep is missing, so scans would be incomplete.",
                           "seckit init --json"))
    else:
        steps.append(_step("scan", "Scan the project", "Scanners are ready.", "seckit scan --json"))
    return _ordered(steps)
