"""Path zones: code that is not shipped production code by its location or name.

A zone lowers a file's place in the review queue; it never hides a finding.
What the queue skips this way is listed by `seckit residue`, which samples it
for spot checks, because a path name is a guess: a `tests/` folder can hold a
real route and an `examples/` app can be deployed.
"""
from __future__ import annotations

import re

ZONES = ("fixture", "test", "example", "docs", "generated")

_DIRS = {
    "fixture": {"fixtures", "fixture", "__fixtures__", "testdata", "test-data", "test_data", "__mocks__", "mocks",
                "__snapshots__", "snapshots", "cassettes"},
    "test": {"test", "tests", "__tests__", "spec", "specs", "testing", "e2e", "cypress", "playwright",
             "benchmarks", "benchmark", "bench"},
    "example": {"examples", "example", "samples", "sample", "demo", "demos", "playground", "sandbox"},
    "docs": {"docs", "doc", "documentation", "site-docs"},
    "generated": {"generated", "__generated__", "gen", "migrations"},
}
_NAMES = [
    ("test", re.compile(r"(?i)^(?:test_.*\.py|.*_test\.(?:py|go|rb|rs|exs?)|conftest\.py|.*\.(?:test|spec|e2e|cy)\.[cm]?[jt]sx?|"
                        r".*(?:Test|Tests|IT)\.(?:java|kt|cs)|.*_spec\.rb)$")),
    ("generated", re.compile(r"(?i)^(?:.*\.min\.(?:js|css)|.*\.bundle\.js|.*_pb2(?:_grpc)?\.py|.*\.pb(?:\.gw)?\.go|"
                             r".*\.generated\.\w+|.*\.g\.dart)$")),
]


def zone(relative: str) -> str | None:
    """The zone of a project-relative path, or None for production code."""
    parts = [part.lower() for part in relative.replace("\\", "/").split("/") if part]
    if not parts:
        return None
    directories = parts[:-1]
    # The outermost matching folder decides: benchmarks/fixtures/x.py is a fixture,
    # because fixtures are checked first.
    for name in ZONES:
        if any(part in _DIRS[name] for part in directories):
            return name
    for name, pattern in _NAMES:
        if pattern.match(relative.replace("\\", "/").rsplit("/", 1)[-1]):
            return name
    return None
