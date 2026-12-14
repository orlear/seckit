"""Review of what the sieve dropped.

Scanners, `.seckit/ignore.json`, triage verdicts, path zones and the review
order all narrow what an agent reads. That is where the token savings come
from, and also where a real issue can fall through. `residue` lists everything
the narrowing removed and checks that each removal still holds:

- suppressions: rules that match nothing, hide P0/P1 or credential findings, or
  cover production files with entry points and sinks;
- verdicts: false positives whose code changed since the verdict, `fixed`
  findings still reported, verdicts that no longer match any finding;
- blind spots: excluded folders that hold source, oversized files, languages
  without Semgrep rules, files with no signal at all, tests and examples that
  expose entry points;
- the review queue: ranked files not read since their last change;
- a rotating spot-check sample drawn from all of the above, so over time every
  part of the residue gets a human-style look.
"""
from __future__ import annotations

import datetime
import hashlib
import os
from pathlib import Path
from typing import Any

from . import audit, ignores, ledger, triage, trust
from .scanning import SKIP_AT_ROOT, UNTRUSTED

_SEMGREP_SUFFIXES = {".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".java"}
_HIGH = {"P0", "P1"}
_LIST = 20
_BROAD_FINDINGS = 10
_BROAD_FILES = 25
_EXCLUDED_WALK = 20_000
# Spot-check pools in draw order: production code the sieve passed over first.
_POOLS = ("suppressed", "no_rules", "silent", "zone_entry", "zone_sink")


def _week() -> str:
    year, week, _ = datetime.date.today().isocalendar()
    return f"{year}-W{week:02d}"


def _excluded(root: Path) -> list[dict[str, Any]]:
    """Folders at the root that `scan` and `surface` skip, with the source files they hold."""
    out = []
    for name in sorted(set(SKIP_AT_ROOT) | audit.ROOT_ONLY_DIRS):
        folder = root / name
        if folder.is_symlink() or not folder.is_dir():
            continue
        count, seen, complete = 0, 0, True
        for current, dirs, files in os.walk(folder, followlinks=False):
            dirs[:] = [d for d in dirs if d not in audit.SKIP_DIRS - audit.ROOT_ONLY_DIRS]
            seen += len(files)
            count += sum(os.path.splitext(f)[1].lower() in audit.SOURCE_SUFFIXES for f in files)
            if seen > _EXCLUDED_WALK:
                complete = False
                break
        if count:
            note = ("Vendored third-party source: no Semgrep rules or surface signals run here; Trivy sees it only through a manifest."
                    if name == "vendor" else "Build output is skipped; if it is committed source rather than generated output, review it.")
            out.append({"folder": name + "/", "source_files": count, "complete_count": complete, "note": note})
    return out


def _suppressions(root: Path, candidates: list[dict[str, Any]], production: dict[str, dict[str, int]]) -> dict[str, Any]:
    rules, problems = ignores.load(root)
    relative = ignores.relative(root)
    applied = bool(rules) and trust.is_trusted(root, relative)
    audited = []
    for rule in rules:
        matched = [f for f in candidates if ignores._matches(rule, f)]
        flags: list[str] = []
        if not matched:
            flags.append("matches_nothing")
        # Tests and fixtures are often vulnerable on purpose; hiding them is a note, not an alarm.
        live = [f for f in matched if not f.get("zone")]
        if any(f.get("priority") in _HIGH for f in live):
            flags.append("hides_p0_p1")
        if any(f.get("category") == "credential" for f in live):
            flags.append("hides_credential")
        if matched and not live:
            flags.append("zones_only")
        covered = []
        if "path" in rule:
            covered = sorted(rel for rel, counts in production.items()
                             if ignores._glob(rel, rule["path"]) and (counts["entry"] or counts["sink"]))
            if covered:
                flags.append("covers_production_code")
            if "id" not in rule and "rule_id" not in rule and (
                    len(matched) >= _BROAD_FINDINGS or sum(ignores._glob(rel, rule["path"]) for rel in production) >= _BROAD_FILES):
                flags.append("broad")
        by_priority: dict[str, int] = {}
        for f in matched:
            by_priority[str(f.get("priority"))] = by_priority.get(str(f.get("priority")), 0) + 1
        audited.append({"rule": {k: rule[k] for k in ("path", "id", "rule_id") if k in rule}, "reason": rule["reason"],
                        "matched": len(matched), "by_priority": dict(sorted(by_priority.items())), "flags": flags,
                        "files": sorted({str(f.get("file")) for f in matched})[:5],
                        "production_files_with_signals": covered[:5]})
    return {"file": relative if rules or problems else None, "applied": applied, "rules": audited, "problems": problems}


def _verdicts(root: Path, candidates: list[dict[str, Any]]) -> dict[str, Any]:
    entries = triage.load(root)
    stale, contradicted, unbound = [], [], 0
    matched_keys: set[str] = set()
    index = triage.fingerprints(entries)
    by_fingerprint = {str(e["fingerprint"]): key for key, e in entries.items() if isinstance(e.get("fingerprint"), str)}
    for f in candidates:
        verdict = triage.match(entries, f, index)
        if verdict is None:
            continue
        key = str(f.get("id")) if str(f.get("id")) in entries else by_fingerprint.get(str(f.get("fingerprint")), "")
        matched_keys.add(key)
        item = {"id": f.get("id"), "verdict": verdict["verdict"], "file": f.get("file"), "line": f.get("line"),
                "priority": f.get("priority"), "reason": str(verdict.get("reason", ""))[:300]}
        if verdict.get("stale"):
            stale.append({**item, "problem": "code around the finding changed since the verdict"})
        elif verdict["verdict"] == "fixed":
            contradicted.append({**item, "problem": "marked fixed but still reported"})
        if verdict["verdict"] in ("false_positive", "needs_info") and not entries.get(key, {}).get("context"):
            unbound += 1
    orphaned = sorted(set(entries) - matched_keys)
    return {"stale": stale[:_LIST], "stale_count": len(stale), "fixed_but_reported": contradicted[:_LIST],
            "orphaned": orphaned[:_LIST], "orphaned_count": len(orphaned), "unbound_count": unbound,
            "accepted": triage.accepted(root)}


def residue(root: Path, report: dict[str, Any], sample: int = 5, week: str | None = None) -> dict[str, Any]:
    root = Path(root).resolve()
    candidates = [f for key in ("findings", "suppressed") for f in report.get(key, []) if isinstance(f, dict)]
    with_findings = {str(f.get("file")) for f in candidates}
    reviewed = ledger.reviewed(root)
    production: dict[str, dict[str, int]] = {}
    zones: dict[str, dict[str, int]] = {}
    zone_entries, silent, unruled = [], [], []
    languages: dict[str, int] = {}
    pool: list[tuple[str, str]] = []
    walk: dict[str, Any] = {}
    imports: dict[str, list[str]] = {}
    for rel, file, area, hits, specs in audit.profiles(root, "", walk):
        counts = {"entry": 0, "sink": 0, "auth": 0, "default": 0}
        for hit in hits:
            counts[hit[1]] += 1
        if area is not None:
            bucket = zones.setdefault(area, {"files": 0, "with_entry_points": 0, "with_sinks": 0})
            bucket["files"] += 1
            bucket["with_entry_points"] += bool(counts["entry"])
            bucket["with_sinks"] += bool(counts["sink"])
            if counts["entry"]:
                zone_entries.append({"file": rel, "zone": area, "entry_points": counts["entry"]})
            if counts["entry"] or counts["default"]:
                pool.append((rel, "zone_entry", f"{area} file with entry points or insecure defaults"))
            elif counts["sink"]:
                pool.append((rel, "zone_sink", f"{area} file with sinks"))
            continue
        production[rel] = counts
        imports[rel] = specs
        suffix = file.suffix.lower()
        if suffix not in _SEMGREP_SUFFIXES:
            languages[suffix] = languages.get(suffix, 0) + 1
            unruled.append(rel)
            pool.append((rel, "no_rules", f"no Semgrep rules for {suffix}; regex signals only"))
        if not any(counts[k] for k in ("entry", "sink", "default")) and rel not in with_findings:
            silent.append(rel)
            pool.append((rel, "silent", "production source with no signal and no finding"))

    suppressions = _suppressions(root, candidates, production)
    for rule in suppressions["rules"]:
        if "path" in rule["rule"]:
            pool.extend((rel, "suppressed", "production file under a path suppression")
                        for rel in production if ignores._glob(rel, rule["rule"]["path"]))
    verdicts = _verdicts(root, candidates)

    queue, current = [], 0
    scores = audit.ranked(root, {rel: c for rel, c in production.items() if any(c.values())}, imports)
    for rel, counts in production.items():
        if not (counts["entry"] or counts["sink"] or counts["default"]):
            continue
        state = ledger.review_state(root, rel, reviewed)
        if state == "current":
            current += 1
        else:
            queue.append({"file": rel, "score": scores[rel][0], "reviewed": state or "never",
                          "unguarded_entry": bool(counts["entry"] and not counts["auth"])})
    queue.sort(key=lambda r: (-r["score"], r["file"]))

    # Spot checks rotate weekly; files read since their last change drop out of the pool.
    # Each round takes one file per pool, production pools first.
    seed = week or _week()
    pools: dict[str, list[tuple[str, str]]] = {name: [] for name in _POOLS}
    listed: set[tuple[str, str]] = set()
    for rel, name, why in pool:
        if (name, rel) not in listed and ledger.review_state(root, rel, reviewed) != "current":
            listed.add((name, rel))
            pools[name].append((rel, why))
    for files in pools.values():
        files.sort(key=lambda item: hashlib.sha256(f"{seed}\0{item[0]}".encode()).hexdigest())
    picked: list[dict[str, Any]] = []
    chosen: set[str] = set()
    while len(picked) < max(0, sample) and any(pools.values()):
        for name in _POOLS:
            files = pools[name]
            while files and files[0][0] in chosen:
                files.pop(0)
            if files and len(picked) < sample:
                rel, why = files.pop(0)
                chosen.add(rel)
                picked.append({"file": rel, "pool": name, "why": why})
    pool_size = len({rel for _, rel in listed})

    excluded = _excluded(root)
    blind_spots = {
        "excluded_folders": excluded,
        "oversized_source_files": (report.get("coverage") or {}).get("oversized_source_files", []),
        "languages_without_semgrep_rules": dict(sorted(languages.items())),
        "silent_production_files": len(silent),
        "zones": dict(sorted(zones.items())),
        "zone_files_with_entry_points": sorted(zone_entries, key=lambda r: (-r["entry_points"], r["file"]))[:_LIST],
        "files_truncated": walk.get("truncated", False),
    }
    attention = []
    for rule in suppressions["rules"]:
        risky = [flag for flag in rule["flags"] if flag in ("hides_p0_p1", "hides_credential", "covers_production_code")]
        if risky:
            attention.append({"kind": "suppression", "rule": rule["rule"], "flags": risky})
    if verdicts["stale_count"]:
        attention.append({"kind": "stale_verdicts", "count": verdicts["stale_count"]})
    if verdicts["fixed_but_reported"]:
        attention.append({"kind": "fixed_but_reported", "count": len(verdicts["fixed_but_reported"])})
    for folder in excluded:
        if folder["folder"] == "vendor/":
            attention.append({"kind": "vendored_source_not_analysed", "folder": folder["folder"], "source_files": folder["source_files"]})
    status = "incomplete" if report.get("errors") else "attention" if attention else "ok"
    ranked_total = current + len(queue)
    return {
        "schema_version": 1, "status": status, "attention": attention,
        "suppressions": suppressions, "verdicts": verdicts, "blind_spots": blind_spots,
        "review_queue": {"reviewed_current": current, "ranked_files": ranked_total,
                         "coverage": round(current / ranked_total, 3) if ranked_total else None, "next": queue[:_LIST]},
        "spot_check": {"week": seed, "pool": pool_size, "files": picked},
        "errors": list(report.get("errors", [])), "warnings": list(report.get("warnings", [])),
        "untrusted_data": {**UNTRUSTED, "fields": [*UNTRUSTED["fields"], "suppressions.rules.reason", "verdicts.*.reason"]},
        "next_action": ("Re-triage every stale verdict and every `fixed` finding still reported. Report each flagged "
                        "suppression to the user; never edit .seckit/ignore.json. Read each spot_check file in full, triage "
                        "anything real, then record it with `seckit reviewed --spot-check FILE`. Read the review_queue "
                        "files that matter for this task and record them with `seckit reviewed FILE`."),
    }
