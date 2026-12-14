"""Measure findings on labeled clean and vulnerable fixtures (not a general quality claim)."""
import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from seckit import audit, provision  # noqa: E402
from seckit.report import brief  # noqa: E402
from seckit.scanning import scan  # noqa: E402

HERE = Path(__file__).parent
LABELS = json.loads((HERE / "labels.json").read_text(encoding="utf-8"))


def positive_copy(target: Path) -> Path:
    """The positive fixture with a token-shaped credential in place of its placeholder.

    Trivy allowlists values containing "example", and a committed token-shaped
    literal trips push protection, so the fake token is built here, as in
    acceptance.py. Labels use paths relative to the fixture, so the copy scores the same.
    """
    project = target / "positive"
    shutil.copytree(HERE / LABELS["positive_fixture"], project)
    dockerfile = project / "Dockerfile"
    fake_token = "ghp_" + hashlib.sha256(b"seckit-acceptance-fixture").hexdigest()[:36]
    dockerfile.write_text(dockerfile.read_text().replace("__FAKE_GITHUB_TOKEN__", fake_token))
    return project


def ratio(numerator: int, denominator: int):
    return numerator / denominator if denominator else None


def _size(full: str, short: str) -> dict:
    """Bytes and approximate tokens (bytes / 4) of the full and the reduced output."""
    a, b = len(full.encode()), len(short.encode())
    return {"full_bytes": a, "reduced_bytes": b, "full_tokens_approx": a // 4, "reduced_tokens_approx": b // 4,
            "saved_percent": round(100 * (a - b) / a, 1) if a else None}


def output_size(positive: dict) -> dict:
    """What an agent reads: `scan --json` against `scan --json --brief`, and `surface`
    with every zone against the default (production code only), on this repository."""
    surface_all = json.dumps(audit.attack_surface(ROOT, include_zones=True), indent=2, ensure_ascii=False)
    surface = json.dumps(audit.attack_surface(ROOT), indent=2, ensure_ascii=False)
    return {"scan_positive_fixture": _size(json.dumps(positive, indent=2), json.dumps(brief(positive), separators=(",", ":"), ensure_ascii=False)),
            "surface_repository": _size(surface_all, surface),
            "note": "Tokens are estimated as bytes / 4. Reduced: scan --brief; surface without tests, fixtures, examples and docs."}


def _summary(result: dict) -> None:
    """A Markdown table for the GitHub Actions job summary, when running there."""
    target = os.environ.get("GITHUB_STEP_SUMMARY")
    if not target:
        return
    code, sizes = result["static_rule_precision_recall"], result["output_size"]
    lines = ["## Seckit benchmark", "",
             f"Rules: precision {code['precision']}, recall {code['recall']} "
             f"({code['true_positive']}/{code['expected']} expected matches, {code['false_positive']} false positives). "
             f"P0: {result['p0_precision_recall']['true_positive']}/{result['p0_precision_recall']['expected']}, "
             f"{result['p0_precision_recall']['false_positive']} false positives.", "",
             "| Output | Full, ~tokens | Reduced, ~tokens | Saved |", "|---|---|---|---|"]
    for name in ("scan_positive_fixture", "surface_repository"):
        row = sizes[name]
        lines.append(f"| {name} | {row['full_tokens_approx']} | {row['reduced_tokens_approx']} | {row['saved_percent']}% |")
    with open(target, "a", encoding="utf-8") as stream:
        stream.write("\n".join(lines) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trivy", help="Trivy executable (default: the one `seckit init` installed)")
    parser.add_argument("--semgrep", help="Semgrep executable (default: the one `seckit init` installed)")
    args = parser.parse_args()
    if not (args.trivy and args.semgrep):
        installed = provision.tools(install=False)
        args.trivy, args.semgrep = args.trivy or installed.get("trivy"), args.semgrep or installed.get("semgrep")
        if not (args.trivy and args.semgrep):
            print(json.dumps({"status": "blocked", "reason": "Scanners missing; run `seckit init` or pass --trivy and --semgrep"}))
            return 2

    positive_root = HERE / LABELS["positive_fixture"]
    clean_root = HERE / LABELS["clean_fixture"]
    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="seckit-benchmark-") as tmp:
        positive = scan(positive_copy(Path(tmp)), args.trivy, args.semgrep)
    clean = scan(clean_root, args.trivy, args.semgrep)
    hard_negative = scan(HERE / LABELS["hard_negative_fixture"], args.trivy, args.semgrep)
    elapsed = time.perf_counter() - started
    if positive["errors"] or clean["errors"] or hard_negative["errors"]:
        print(json.dumps({"status": "incomplete", "precision": None, "recall": None,
                          "errors": {"positive": positive["errors"], "clean": clean["errors"], "hard_negative": hard_negative["errors"]}}, indent=2))
        return 2

    expected = {(item["rule_id"], item["file"], item["line"]) for item in LABELS["expected_rule_matches"]}
    code = [finding for finding in positive["findings"] if finding["category"] == "code"]
    observed = {(finding["rule_id"], finding["file"], finding["line"]) for finding in code}
    true_positive = len(expected & observed)
    clean_code_count = sum(f["category"] == "code" for f in clean["findings"])
    hard_negative_count = sum(f["category"] == "code" for f in hard_negative["findings"])
    false_positive = len(observed - expected) + clean_code_count + hard_negative_count
    false_negative = len(expected - observed)
    code_metrics = {
        "expected": len(expected), "true_positive": true_positive,
        "false_positive": false_positive, "false_negative": false_negative,
        "precision": ratio(true_positive, true_positive + false_positive),
        "recall": ratio(true_positive, true_positive + false_negative),
    }

    p0_expected = {(f["rule_id"], f["file"], f["line"]) for f in LABELS["expected_p0_matches"]}
    p0_actual = {(f["rule_id"], f["file"], f["line"]) for f in positive["findings"] if f["priority"] == "P0"}
    p0_tp = len(p0_expected & p0_actual)
    p0_fp = len(p0_actual - p0_expected) + sum(f["priority"] == "P0" for f in clean["findings"] + hard_negative["findings"])
    p0_metrics = {"expected": len(p0_expected), "true_positive": p0_tp, "false_positive": p0_fp,
                  "false_negative": len(p0_expected - p0_actual),
                  "precision": ratio(p0_tp, p0_tp + p0_fp), "recall": ratio(p0_tp, len(p0_expected))}
    expected_categories = LABELS["expected_scanner_categories"]
    positive_categories = {finding["category"] for finding in positive["findings"]}
    clean_categories = {finding["category"] for finding in clean["findings"]}
    category_metrics = {
        category: {"expected": 1, "detected": int(category in positive_categories),
                   "missed": int(category not in positive_categories),
                   "clean_fixture_findings": sum(f["category"] == category for f in clean["findings"])}
        for category in expected_categories
    }
    category_recall = ratio(sum(row["detected"] for row in category_metrics.values()), len(category_metrics))
    result = {
        "fixture_pair": [str(positive_root.relative_to(ROOT)), str(clean_root.relative_to(ROOT))],
        "static_rule_precision_recall": code_metrics,
        "clean_code_findings": clean_code_count,
        "p0_precision_recall": p0_metrics,
        "hard_negative_code_findings": hard_negative_count,
        "hard_negative_note": "Safe Set-allowlisted redirect; reports here count as false positives, not hidden exclusions.",
        "scanner_category_recall": {"categories": category_metrics, "recall": category_recall},
        "elapsed_seconds": round(elapsed, 3), "setup_seconds": None,
        "setup_note": "Tool installation and Trivy database provisioning are external and unmeasured.",
        "errors": {"positive": positive["errors"], "clean": clean["errors"], "hard_negative": hard_negative["errors"]},
        "output_size": output_size(positive),
    }
    print(json.dumps(result, indent=2))
    _summary(result)
    failed = code_metrics["false_negative"] or code_metrics["false_positive"] or p0_metrics["false_negative"] or p0_metrics["false_positive"]
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
