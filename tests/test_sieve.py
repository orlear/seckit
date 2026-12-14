import _isolate  # noqa: F401
import json
import tempfile
import unittest
from pathlib import Path

from seckit import agents, audit, graph, ledger, report, residue, scanning, triage, trust, zones


def write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def finding(rel: str, line: int, rule: str = "seckit.python.subprocess-shell-true", priority: str = "P2",
            category: str = "code", scanner: str = "Semgrep") -> dict:
    return {"id": f"{scanner.lower()}-{rel}-{line}", "rule_id": rule, "title": "t", "file": rel, "line": line,
            "priority": priority, "severity": "MEDIUM", "category": category, "scanner": scanner,
            "explanation": "e" * 400, "impact": "i", "remediation": "r"}


def scanned(root: Path, *items: dict) -> dict:
    """A scan report as `cli._scan` builds it, without scanners."""
    result = {"findings": scanning.locate(root, list(items)), "errors": []}
    ledger.remember_scan(root, result)
    return triage.annotate(root, result)


class ZoneTests(unittest.TestCase):
    def test_zones_by_folder_and_name(self):
        self.assertEqual(zones.zone("benchmarks/fixtures/app.py"), "fixture")
        self.assertEqual(zones.zone("tests/test_x.py"), "test")
        self.assertEqual(zones.zone("src/user.test.ts"), "test")
        self.assertEqual(zones.zone("pkg/handler_test.go"), "test")
        self.assertEqual(zones.zone("examples/server.js"), "example")
        self.assertEqual(zones.zone("static/app.min.js"), "generated")
        self.assertIsNone(zones.zone("src/app.py"))
        self.assertIsNone(zones.zone("src/testimony.py"))


class LocateTests(unittest.TestCase):
    def test_fingerprint_follows_moved_lines_and_context_ignores_comments(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "app.py", "import os\n\ndef run(c):\n    os.system(c)\n")
            first = scanning.locate(root, [finding("app.py", 4)])[0]
            write(root, "app.py", "# new comment\n\nimport os\n\ndef run(c):\n    os.system(c)\n")
            moved = scanning.locate(root, [finding("app.py", 6)])[0]
            self.assertEqual(first["fingerprint"], moved["fingerprint"])
            self.assertEqual(first["context"], moved["context"])
            write(root, "app.py", "import os\n\ndef run(c):\n    c = input()\n    os.system(c)\n")
            changed = scanning.locate(root, [finding("app.py", 5)])[0]
            self.assertEqual(first["fingerprint"], changed["fingerprint"])
            self.assertNotEqual(first["context"], changed["context"])
            self.assertEqual(first["snippet"], "os.system(c)")

    def test_hashes_and_snippets_never_depend_on_secret_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "settings.py", "API_KEY = 'aaaaaaaaaaaaaaaa1'\n")
            a = scanning.locate(root, [finding("settings.py", 1)])[0]
            secret = scanning.locate(root, [finding("settings.py", 1, category="credential")])[0]
            write(root, "settings.py", "API_KEY = 'bbbbbbbbbbbbbbbb2'\n")
            b = scanning.locate(root, [finding("settings.py", 1)])[0]
            self.assertEqual(a["fingerprint"], b["fingerprint"])
            self.assertNotIn("aaaa", a["snippet"])
            self.assertNotIn("snippet", secret)

    def test_zone_is_attached(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(Path(tmp), "tests/test_a.py", "x\n")
            self.assertEqual(scanning.locate(Path(tmp), [finding("tests/test_a.py", 1)])[0]["zone"], "test")


class VerdictBindingTests(unittest.TestCase):
    def test_verdict_follows_moved_finding_and_goes_stale_on_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "app.py", "import os\n\ndef run(c):\n    os.system(c)\n")
            first = scanned(root, finding("app.py", 4))["findings"][0]
            recorded = triage.record(root, first["id"], "false_positive", "c is a constant")
            self.assertEqual(recorded["fingerprint"], first["fingerprint"])

            write(root, "app.py", "import os\n\n\ndef run(c):\n    os.system(c)\n")
            moved = scanned(root, finding("app.py", 5))["findings"][0]
            self.assertEqual(moved["triage"]["verdict"], "false_positive")
            self.assertEqual(moved["triage"]["matched_by"], "fingerprint")
            self.assertNotIn("stale", moved["triage"])

            write(root, "app.py", "import os\n\n\ndef run(c):\n    c = input()\n    os.system(c)\n")
            current = scanned(root, finding("app.py", 6))
            self.assertTrue(current["findings"][0]["triage"]["stale"])
            sarif = report.sarif(current)
            self.assertNotIn("suppressions", sarif["runs"][0]["results"][0])
            self.assertIn("Untriaged findings", report.markdown(current))

    def test_unbound_legacy_verdict_still_matches_by_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "app.py", "x\n")
            triage.record(root, "semgrep-app.py-1", "true_positive", "real")
            self.assertEqual(scanned(root, finding("app.py", 1))["findings"][0]["triage"]["verdict"], "true_positive")


class BriefTests(unittest.TestCase):
    def test_brief_shares_rule_texts_and_counts_suppressed(self):
        items = [finding("a.py", 1), finding("b.py", 2)]
        items[0]["zone"] = None
        items[1]["zone"] = "test"
        out = report.brief({"findings": items, "suppressed": [{**finding("c.py", 1), "suppressed_reason": "fixture"}],
                            "coverage": {"excluded_dirs": ["x"], "oversized_count": 0}})
        self.assertNotIn("explanation", out["findings"][0])
        self.assertEqual(len(out["rules"]), 1)
        self.assertLessEqual(len(out["rules"]["seckit.python.subprocess-shell-true"]["explanation"]), 280)
        self.assertEqual(out["suppressed_by_reason"], {"fixture": 1})
        self.assertEqual(out["findings_by_zone"], {"production": 1, "test": 1})
        self.assertNotIn("excluded_dirs", out["coverage"])


class SurfaceSieveTests(unittest.TestCase):
    def test_zones_leave_the_review_order_and_are_counted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "app.py", "@app.route('/x')\ndef x():\n    os.system(request.args['c'])\n")
            write(root, "tests/test_app.py", "@app.route('/t')\ndef t():\n    os.system('ls')\n")
            result = audit.attack_surface(root)
            self.assertEqual([r["file"] for r in result["review_order"]], ["app.py"])
            self.assertEqual(result["deprioritized"]["test"]["files"], 1)
            everything = audit.attack_surface(root, include_zones=True)
            self.assertEqual({r["file"] for r in everything["review_order"]}, {"app.py", "tests/test_app.py"})

    def test_unreviewed_skips_read_files_until_they_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "app.py", "os.system(x)\n")
            self.assertEqual(ledger.mark(root, ["app.py", "../x", "missing.py"])["recorded"], ["app.py"])
            result = audit.attack_surface(root, unreviewed=True)
            self.assertEqual((result["review_order"], result["already_reviewed"]), ([], 1))
            write(root, "app.py", "os.system(y)\n")
            self.assertEqual(audit.attack_surface(root, unreviewed=True)["review_order"][0]["reviewed"], "changed")

    def test_nested_build_folders_are_mapped_like_scan_does(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "src/build/handler.py", "os.system(x)\n")
            write(root, "build/out.py", "os.system(x)\n")
            self.assertEqual([r["file"] for r in audit.attack_surface(root)["review_order"]], ["src/build/handler.py"])


class GraphRankingTests(unittest.TestCase):
    def test_entry_that_reaches_a_sink_through_imports_ranks_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "app/__init__.py", "")
            write(root, "app/routes.py", "from .shell import run\n@app.route('/a')\ndef a():\n    run(request.args['c'])\n")
            write(root, "app/other.py", "@app.route('/b')\ndef b():\n    return 1\n")
            write(root, "app/shell.py", "import subprocess\ndef run(c):\n    subprocess.run(c, shell=True)\n")
            rows = {r["file"]: r for r in audit.attack_surface(root)["review_order"]}
            self.assertEqual(rows["app/routes.py"]["reaches_sinks_in"], ["app/shell.py"])
            self.assertEqual(rows["app/shell.py"]["reached_from_entries"], ["app/routes.py"])
            self.assertGreater(rows["app/routes.py"]["score"], rows["app/other.py"]["score"])
            self.assertNotIn("reaches_sinks_in", rows["app/other.py"])

    def test_resolves_js_go_and_java_imports(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "go.mod", "module example.com/svc\n")
            files = {
                "web/server.ts": "import { q } from './db.js'\nconst h = require('../lib/exec')\n",
                "web/db.ts": "", "lib/exec/index.js": "",
                "cmd/main.go": 'package main\nimport (\n  "fmt"\n  st "example.com/svc/store"\n)\n',
                "store/db.go": "", "store/db_util.go": "",
                "src/main/java/a/Web.java": "import a.data.Repo;\nimport java.util.List;\n",
                "src/main/java/a/data/Repo.java": "",
            }
            for rel, text in files.items():
                write(root, rel, text)
            suffix = lambda rel: Path(rel).suffix
            resolver = graph.Resolver(files, graph.go_module(root))
            resolve = lambda rel: resolver.resolve(rel, graph.specifiers(files[rel], suffix(rel)))
            self.assertEqual(resolve("web/server.ts"), {"web/db.ts", "lib/exec/index.js"})
            self.assertEqual(resolve("cmd/main.go"), {"store/db.go", "store/db_util.go"})
            self.assertEqual(resolve("src/main/java/a/Web.java"), {"src/main/java/a/data/Repo.java"})


class ResidueTests(unittest.TestCase):
    def _ignore(self, root: Path, rules: list[dict]) -> None:
        write(root, ".seckit/ignore.json", json.dumps({"ignore": rules}))
        trust.remember(root, [".seckit/ignore.json"])

    def test_suppression_audit_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "api/views.py", "@app.route('/x')\ndef x():\n    os.system(c)\n")
            write(root, "tests/fixtures/bad.py", "os.system(c)\n")
            self._ignore(root, [{"path": "api/**", "reason": "legacy"},
                                {"path": "tests/**", "reason": "fixtures"},
                                {"rule_id": "gone", "reason": "old"}])
            report_ = scanned(root, finding("api/views.py", 3, priority="P1"), finding("tests/fixtures/bad.py", 1, priority="P1"))
            result = residue.residue(root, report_, week="2026-W01")
            flags = {json.dumps(r["rule"]): r["flags"] for r in result["suppressions"]["rules"]}
            self.assertIn("hides_p0_p1", flags['{"path": "api/**"}'])
            self.assertIn("covers_production_code", flags['{"path": "api/**"}'])
            self.assertEqual(flags['{"path": "tests/**"}'], ["zones_only"])
            self.assertEqual(flags['{"rule_id": "gone"}'], ["matches_nothing"])
            self.assertEqual(result["status"], "attention")
            self.assertEqual([a["kind"] for a in result["attention"]], ["suppression"])

    def test_verdict_problems(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "a.py", "os.system(c)\n")
            write(root, "b.py", "os.system(c)\n")
            first = scanned(root, finding("a.py", 1), finding("b.py", 1))
            triage.record(root, first["findings"][0]["id"], "fixed", "patched")
            triage.record(root, first["findings"][1]["id"], "false_positive", "constant")
            triage.record(root, "semgrep-gone", "false_positive", "old")
            write(root, "b.py", "c = input()\nos.system(c)\n")
            result = residue.residue(root, scanned(root, finding("a.py", 1), finding("b.py", 2)), week="2026-W01")
            verdicts = result["verdicts"]
            self.assertEqual([v["file"] for v in verdicts["fixed_but_reported"]], ["a.py"])
            self.assertEqual([v["file"] for v in verdicts["stale"]], ["b.py"])
            self.assertEqual(verdicts["orphaned"], ["semgrep-gone"])

    def test_blind_spots_and_rotating_spot_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "main.rb", "puts 1\n")
            write(root, "quiet.py", "x = 1\n")
            write(root, "routes.py", "@app.route('/x')\ndef x():\n    pass\n")
            write(root, "tests/test_routes.py", "@app.route('/debug')\ndef d():\n    pass\n")
            write(root, "vendor/lib/a.js", "eval(x)\n")
            result = residue.residue(root, {"findings": [], "errors": []}, sample=10, week="2026-W01")
            spots = result["blind_spots"]
            self.assertEqual(spots["languages_without_semgrep_rules"], {".rb": 1})
            self.assertEqual(spots["excluded_folders"][0]["folder"], "vendor/")
            self.assertEqual(spots["zone_files_with_entry_points"][0]["file"], "tests/test_routes.py")
            self.assertIn("vendored_source_not_analysed", [a["kind"] for a in result["attention"]])
            picked = [item["file"] for item in result["spot_check"]["files"]]
            self.assertEqual(picked[:1], ["main.rb"])  # production pools are drawn first
            self.assertEqual(set(picked), {"main.rb", "quiet.py", "tests/test_routes.py"})
            self.assertEqual(result["review_queue"]["next"][0]["file"], "routes.py")
            ledger.mark(root, ["main.rb", "routes.py"], "spot-check")
            again = residue.residue(root, {"findings": [], "errors": []}, sample=10, week="2026-W01")
            self.assertNotIn("main.rb", [item["file"] for item in again["spot_check"]["files"]])
            self.assertEqual(again["review_queue"]["reviewed_current"], 1)


class McpSieveTests(unittest.TestCase):
    def test_handlers_and_findings_filters(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "a.py", "os.system(c)\n")
            marked = agents._AUDIT_HANDLERS["mark_reviewed"](root, {"files": ["a.py", "../x"]}, None, None, None)
            self.assertEqual(marked["recorded"], ["a.py"])
            self.assertTrue(marked["errors"])
            out = agents._AUDIT_HANDLERS["residue"](root, {"sample": 1}, lambda: {"findings": [], "errors": []}, None, None)
            self.assertEqual(out["status"], "ok")
            items = [{**finding("a.py", 1), "zone": None, "triage": {"verdict": "false_positive"}},
                     {**finding("tests/t.py", 1), "zone": "test"}]
            page = agents._filter_findings({"findings": items}, {"zone": "test", "brief": True})
            self.assertEqual([f["file"] for f in page["findings"]], ["tests/t.py"])
            self.assertIn("rules", page)
            self.assertEqual(agents._filter_findings({"findings": items}, {"untriaged": True})["total"], 1)


if __name__ == "__main__":
    unittest.main()
