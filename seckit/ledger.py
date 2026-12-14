"""Per-project review state kept in the private user cache, outside the project.

Two records make the sieve incremental and auditable:

- `reviewed`: files an agent has read for this project, with the SHA-256 of
  the bytes it read. A file that changed since is due again. Kept outside the
  repository on purpose: a cloned project must not be able to tell the agent
  that its files were already reviewed.
- `last_scan`: where each finding of the latest scan pointed (id, fingerprint,
  file, line, context hash), so `triage` can bind a verdict to the code it was
  given for and later notice when that code changed.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
import time
from pathlib import Path
from typing import Any

from . import provision

KINDS = ("read", "spot-check")
_MAX_REVIEWED = 50_000


def _base() -> Path:
    return provision.cache_dir() / "projects"


def _path(root: Path) -> Path:
    key = hashlib.sha256(str(Path(root).resolve()).encode()).hexdigest()[:32]
    return _base() / f"{key}.json"


def load(root: Path) -> dict[str, Any]:
    path = _path(root)
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > 20_000_000:
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return {}
    if not isinstance(data, dict) or data.get("root") != str(Path(root).resolve()):
        return {}
    return data


def _save(root: Path, data: dict[str, Any]) -> None:
    base = _base()
    provision.ensure_private_dir(base.parent)
    provision.ensure_private_dir(base)
    data["root"] = str(Path(root).resolve())
    descriptor, temporary = tempfile.mkstemp(dir=base, prefix=".state-", suffix=".tmp")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(data, stream, separators=(",", ":"), sort_keys=True)
        os.chmod(temporary, 0o600)
        os.replace(temporary, _path(root))
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def file_digest(path: Path) -> str | None:
    try:
        if path.is_symlink() or not path.is_file():
            return None
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


# --- Reviewed files ------------------------------------------------------

def mark(root: Path, relatives: list[str], kind: str = "read") -> dict[str, Any]:
    """Record that these files were read now; returns recorded and rejected paths."""
    from .audit import AuditError, safe_path  # local import: audit imports scanning, not ledger
    if kind not in KINDS:
        raise ValueError("kind must be one of " + ", ".join(KINDS))
    root = Path(root).resolve()
    data = load(root)
    reviewed = data.get("reviewed") if isinstance(data.get("reviewed"), dict) else {}
    recorded, rejected = [], []
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    for relative in relatives[:1000]:
        try:
            target = safe_path(root, relative, must_exist=True)
        except AuditError as exc:
            rejected.append({"file": str(relative)[:300], "error": str(exc)})
            continue
        digest = file_digest(target) if target.is_file() else None
        if digest is None:
            rejected.append({"file": str(relative)[:300], "error": "not a regular file"})
            continue
        rel = target.relative_to(root).as_posix()
        reviewed[rel] = {"sha256": digest, "kind": kind, "at": stamp}
        recorded.append(rel)
    if len(reviewed) > _MAX_REVIEWED:
        keep = sorted(reviewed.items(), key=lambda item: str(item[1].get("at", "")), reverse=True)[:_MAX_REVIEWED]
        reviewed = dict(keep)
    data["reviewed"] = reviewed
    _save(root, data)
    return {"recorded": recorded, "rejected": rejected, "kind": kind}


def review_state(root: Path, relative: str, entries: dict[str, Any] | None = None) -> str | None:
    """'current' when the file is unchanged since it was read, 'changed' after an edit, None if never read."""
    if entries is None:
        entries = reviewed(root)
    entry = entries.get(relative)
    if not isinstance(entry, dict):
        return None
    return "current" if file_digest(Path(root) / relative) == entry.get("sha256") else "changed"


def reviewed(root: Path) -> dict[str, Any]:
    entries = load(root).get("reviewed")
    return entries if isinstance(entries, dict) else {}


# --- Latest scan snapshot ------------------------------------------------

_SNAPSHOT_KEYS = ("id", "fingerprint", "context", "file", "line", "rule_id", "priority", "category")


def remember_scan(root: Path, report: dict[str, Any]) -> None:
    """Keep where each finding pointed; never the finding texts. Best effort."""
    items = [{key: f.get(key) for key in _SNAPSHOT_KEYS if f.get(key) is not None}
             for key in ("findings", "suppressed") for f in report.get(key, []) if isinstance(f, dict)]
    try:
        data = load(root)
        data["last_scan"] = {"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                             "complete": not report.get("errors"), "findings": items[:20_000]}
        _save(root, data)
    except (OSError, ValueError):
        pass


def lookup(root: Path, finding_id: str) -> dict[str, Any] | None:
    scan = load(root).get("last_scan")
    if not isinstance(scan, dict):
        return None
    for item in scan.get("findings", []):
        if isinstance(item, dict) and item.get("id") == finding_id:
            return item
    return None
