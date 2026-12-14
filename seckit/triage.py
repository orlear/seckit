"""Reviewer verdicts kept in `.seckit/triage.json`.

Triage annotates findings; it never hides them. Suppression stays the job of
`.seckit/ignore.json`. Verdicts in a file this machine did not write or accept
(`seckit trust`), such as one shipped with an untrusted repository, are not
applied: they would otherwise become SARIF suppressions and agent-visible text.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

from . import ledger, trust

FILE = Path(".seckit") / "triage.json"
VERDICTS = ("true_positive", "false_positive", "needs_info", "fixed")
# Where the finding pointed when the verdict was recorded (see `scanning.locate`).
_BINDING = ("fingerprint", "context", "file", "line", "rule_id")


def _existing(root: Path) -> Path:
    """Prefer `.seckit/`, fall back to a not yet migrated `.guardkit/` (the former name)."""
    target = Path(root) / FILE
    old = Path(root) / ".guardkit" / FILE.name
    return old if not target.exists() and not (Path(root) / FILE.parent).exists() and old.is_file() else target


def _relative(root: Path) -> str:
    return _existing(root).relative_to(Path(root)).as_posix()


def _read(root: Path) -> dict[str, dict[str, Any]]:
    target = _existing(root)
    if target.is_symlink() or not target.is_file():
        return {}
    try:
        if target.stat().st_size > 2_000_000:
            return {}
        data = json.loads(target.read_text(encoding="utf-8")).get("triage", {})
        if not isinstance(data, dict):
            return {}
    except (OSError, ValueError, AttributeError, RecursionError):
        return {}
    return {k: v for k, v in data.items() if isinstance(k, str) and isinstance(v, dict) and v.get("verdict") in VERDICTS}


def accepted(root: Path) -> bool:
    """True when there is no triage file or its exact bytes were written or accepted here."""
    target = _existing(root)
    return not (target.exists() or target.is_symlink()) or trust.is_trusted(root, _relative(root))


def load(root: Path) -> dict[str, dict[str, Any]]:
    """Verdicts that may annotate reports: only from an accepted file."""
    return _read(root) if accepted(root) else {}


def record(root: Path, finding_id: str, verdict: str, reason: str, evidence: str = "") -> dict[str, Any]:
    root = Path(root).resolve()
    if not isinstance(finding_id, str) or not finding_id.strip() or len(finding_id) > 200:
        raise ValueError("finding id is required")
    if verdict not in VERDICTS:
        raise ValueError("verdict must be one of " + ", ".join(VERDICTS))
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 4000:
        raise ValueError("a non-empty reason (max 4000 characters) is required")
    folder = root / FILE.parent
    if folder.is_symlink() or (root / FILE).is_symlink():
        raise ValueError(".seckit/triage.json must not be a symlink")
    folder.mkdir(exist_ok=True)
    was_accepted = accepted(root)
    # Keep every existing verdict; an unaccepted file stays unaccepted after this write.
    entries = _read(root)
    entry = {"verdict": verdict, "reason": reason.strip(), "updated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    if evidence:
        entry["evidence"] = str(evidence)[:4000]
    # Bind the verdict to the code it was given for, from the latest scan on this machine:
    # it then follows the finding when lines move and turns stale when that code changes.
    located = ledger.lookup(root, finding_id.strip())
    if located:
        entry.update({key: located[key] for key in _BINDING if key in located})
    entries[finding_id.strip()] = entry
    temp = folder / f".triage.{os.getpid()}.tmp"
    temp.write_text(json.dumps({"triage": dict(sorted(entries.items()))}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(temp, root / FILE)
    if was_accepted:
        try:
            trust.remember(root, [FILE.as_posix()])
        except OSError:
            was_accepted = False
    return {"id": finding_id.strip(), **entry, "applied": was_accepted}


def match(entries: dict[str, dict[str, Any]], finding: dict[str, Any],
          by_fingerprint: dict[str, dict[str, Any]] | None = None) -> dict[str, Any] | None:
    """The verdict for a finding: by id, else by content fingerprint (the lines moved).

    A verdict whose surrounding code changed since it was recorded is returned
    with `stale: true`: the reason may no longer hold, so it needs a new look.
    """
    if by_fingerprint is None:
        by_fingerprint = fingerprints(entries)
    entry, matched = entries.get(str(finding.get("id"))), "id"
    if entry is None and finding.get("fingerprint"):
        entry, matched = by_fingerprint.get(str(finding["fingerprint"])), "fingerprint"
    if entry is None:
        return None
    result = dict(entry)
    if matched == "fingerprint":
        result["matched_by"] = "fingerprint"
    if entry.get("context") and finding.get("context") and entry["context"] != finding["context"]:
        result["stale"] = True
    elif entry.get("fingerprint") and finding.get("fingerprint") and entry["fingerprint"] != finding["fingerprint"]:
        result["stale"] = True
    return result


def fingerprints(entries: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {str(e["fingerprint"]): e for e in entries.values() if isinstance(e.get("fingerprint"), str)}


def annotate(root: Path, report: dict[str, Any]) -> dict[str, Any]:
    if not accepted(root) and _read(root):
        notice = trust.untrusted_notice(_relative(root), "its verdicts were not applied")
        if notice not in report.setdefault("warnings", []):
            report["warnings"].append(notice)
    entries = load(root)
    if entries:
        index = fingerprints(entries)
        for key in ("findings", "suppressed"):
            for finding in report.get(key, []):
                if isinstance(finding, dict):
                    verdict = match(entries, finding, index)
                    if verdict is not None:
                        finding["triage"] = verdict
    return report
