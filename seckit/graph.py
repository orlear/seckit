"""A static import graph between project files, for ranking the review order.

Read as text, never executed. It answers two questions per file: which files
with dangerous sinks an entry point can reach through imports, and which entry
points reach a sink file. Both raise a file's place in `review_order`: a route
that imports a module running shell commands is read before a route that does
not, and a helper with `subprocess` that three handlers import is read before
an unused one.

Resolution is deliberately simple and local: relative and project-absolute
Python modules, relative JS/TS specifiers, Go packages under the root `go.mod`
module, and Java single-type imports. Anything unresolved is ignored; the graph
only adds to the heuristic ranking, it never removes a file from it.
"""
from __future__ import annotations

import posixpath
import re
from collections import deque
from pathlib import Path
from typing import Any, Iterable

MAX_DEPTH = 3

_PY_FROM = re.compile(r"^[ \t]*from[ \t]+(\.*[\w.]*)[ \t]+import[ \t]+\(?([\w*, \t\n]+)", re.M)
_PY_IMPORT = re.compile(r"^[ \t]*import[ \t]+([\w.]+(?:[ \t]*,[ \t]*[\w.]+)*)", re.M)
_JS = re.compile(r"""(?:\bfrom\s*|\brequire\(\s*|\bimport\(\s*|^\s*import\s*|\bexport\s[^'"\n]*?\bfrom\s*)['"](\.{1,2}/[^'"\n]+)['"]""", re.M)
_GO_BLOCK = re.compile(r"^import\s*\(([^)]*)\)", re.M)
_GO_SINGLE = re.compile(r'^import\s+(?:[\w.]+\s+)?"([^"\n]+)"', re.M)
_GO_STRING = re.compile(r'"([^"\n]+)"')
_JAVA = re.compile(r"^\s*import\s+(?:static\s+)?([\w.]+)\s*;", re.M)
_GO_MODULE = re.compile(r"^module\s+(\S+)", re.M)

_JS_SUFFIXES = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".svelte")
_PY_ROOTS = ("", "src/", "lib/", "app/")


def specifiers(text: str, suffix: str) -> list[str]:
    """Raw import specifiers of one file; resolved later against the file set."""
    if suffix == ".py":
        found = []
        for module, names in _PY_FROM.findall(text):
            found.append(module)
            found.extend(f"{module}.{name.strip()}" if not module.endswith(".") else f"{module}{name.strip()}"
                         for name in names.replace("(", " ").replace("\n", " ").split(",")
                         if name.strip() and name.strip() != "*" and " " not in name.strip())
        for group in _PY_IMPORT.findall(text):
            found.extend(part.strip() for part in group.split(","))
        return found
    if suffix in _JS_SUFFIXES:
        return _JS.findall(text)
    if suffix == ".go":
        found = _GO_SINGLE.findall(text)
        for block in _GO_BLOCK.findall(text):
            found.extend(_GO_STRING.findall(block))
        return found
    if suffix in (".java", ".kt"):
        return _JAVA.findall(text)
    return []


class Resolver:
    def __init__(self, files: Iterable[str], go_module: str | None = None):
        self.files = set(files)
        self.go_module = go_module.rstrip("/") if go_module else None
        self.go_dirs: dict[str, list[str]] = {}
        self.java: dict[str, list[str]] = {}
        for rel in self.files:
            if rel.endswith(".go"):
                self.go_dirs.setdefault(posixpath.dirname(rel), []).append(rel)
            elif rel.endswith((".java", ".kt")):
                parts = rel[: rel.rindex(".")].split("/")
                for start in range(len(parts)):
                    self.java.setdefault(".".join(parts[start:]), []).append(rel)

    def _python(self, rel: str, spec: str) -> set[str]:
        dots = len(spec) - len(spec.lstrip("."))
        name = spec[dots:]
        if dots:
            base = posixpath.dirname(rel)
            for _ in range(dots - 1):
                base = posixpath.dirname(base)
            bases = [base + "/" if base else ""]
        else:
            bases = list(_PY_ROOTS)
        path = name.replace(".", "/")
        found = set()
        for base in bases:
            stem = (base + path).rstrip("/")
            for candidate in (stem + ".py", stem + "/__init__.py"):
                if candidate in self.files and candidate != rel:
                    found.add(candidate)
            if found:
                break
        return found

    def _js(self, rel: str, spec: str) -> set[str]:
        target = posixpath.normpath(posixpath.join(posixpath.dirname(rel), spec.split("?")[0]))
        if target.startswith("../"):
            return set()
        candidates = [target, *(target + s for s in _JS_SUFFIXES), *(target + "/index" + s for s in _JS_SUFFIXES)]
        # TypeScript sources import their compiled names: ./util.js means ./util.ts.
        stem, extension = posixpath.splitext(target)
        if extension in (".js", ".mjs", ".cjs", ".jsx"):
            candidates.extend(stem + s for s in (".ts", ".tsx", ".mts", ".cts"))
        return {c for c in candidates[:1] + candidates[1:] if c in self.files and c != rel}

    def _go(self, rel: str, spec: str) -> set[str]:
        if not self.go_module or not (spec == self.go_module or spec.startswith(self.go_module + "/")):
            return set()
        directory = spec[len(self.go_module):].strip("/")
        return {f for f in self.go_dirs.get(directory, []) if f != rel}

    def _java(self, rel: str, spec: str) -> set[str]:
        matches = self.java.get(spec, [])
        return {matches[0]} if len(matches) == 1 and matches[0] != rel else set()

    def resolve(self, rel: str, specs: list[str]) -> set[str]:
        resolver = {".py": self._python, ".go": self._go, ".java": self._java, ".kt": self._java}.get(
            posixpath.splitext(rel)[1].lower(), self._js)
        out: set[str] = set()
        for spec in specs:
            out |= resolver(rel, spec)
        return out


def go_module(root: Path) -> str | None:
    try:
        manifest = Path(root) / "go.mod"
        if manifest.is_file() and not manifest.is_symlink() and manifest.stat().st_size < 1_000_000:
            match = _GO_MODULE.search(manifest.read_text(encoding="utf-8", errors="replace"))
            return match.group(1) if match else None
    except OSError:
        return None
    return None


def link(root: Path, imports: dict[str, list[str]], counts: dict[str, dict[str, int]]) -> dict[str, dict[str, Any]]:
    """For each file: sink files reachable from it, entry files that reach it, and a ranking bonus.

    `imports` maps every walked file to its raw specifiers; `counts` holds the
    signal counts (entry, sink, auth, default) of files that have any.
    """
    resolver = Resolver(imports, go_module(root))
    edges = {rel: resolver.resolve(rel, specs) for rel, specs in imports.items()}
    out: dict[str, dict[str, Any]] = {}
    for start, c in counts.items():
        if not c.get("entry"):
            continue
        seen, queue, reached = {start}, deque([(start, 0)]), []
        while queue:
            node, depth = queue.popleft()
            if depth >= MAX_DEPTH:
                continue
            for target in sorted(edges.get(node, ())):
                if target in seen:
                    continue
                seen.add(target)
                queue.append((target, depth + 1))
                if counts.get(target, {}).get("sink"):
                    reached.append(target)
        if reached:
            out.setdefault(start, {})["reaches_sinks_in"] = sorted(reached, key=lambda r: (-counts[r]["sink"], r))
            for target in reached:
                out.setdefault(target, {}).setdefault("reached_from_entries", []).append(start)
    for rel, info in out.items():
        downstream = sum(counts[r]["sink"] for r in info.get("reaches_sinks_in", []))
        upstream = len(info.get("reached_from_entries", []))
        info["bonus"] = min(downstream, 6) + 2 * min(upstream, 3)
        for key in ("reaches_sinks_in", "reached_from_entries"):
            if key in info:
                info[key + "_count"] = len(info[key])
                info[key] = sorted(info[key])[:3] if key == "reached_from_entries" else info[key][:3]
    return out
