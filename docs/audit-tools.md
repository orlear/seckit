# Code audit tools

Seckit gives a coding agent the tools for a full blue-team code audit, not
just a scanner run. They follow the workflow of public audit skill sets such as
[Trail of Bits skills](https://github.com/trailofbits/skills)
(audit-context-building, differential-review, variant-analysis, fp-check,
insecure-defaults, supply-chain-risk-auditor, agentic-actions-auditor, SARIF)
and the tools of the [Semgrep MCP server](https://github.com/semgrep/mcp)
(custom-rule scans). The implementation is original, offline and stdlib-only;
nothing executes project code.

`seckit init` installs skills into `.claude/skills/` and `.agents/skills/`,
the folders Claude Code, Codex, Cursor and OpenCode read. Each holds the
exact commands for this machine and one methodology; the same methodologies
are served as MCP prompts. Agents load a skill on their own when the task
matches its description, so each description says what the skill does and
then "Use when" with the words people type.

| Skill | Loads for | MCP prompt |
|---|---|---|
| `seckit` | scanning the project, safe fixes, changes to dependencies, auth or config | |
| `seckit-audit` | full audits, PR and diff reviews, triage, variants | `security_audit`, `differential_review`, `variant_analysis`, `triage_findings` |
| `seckit-access-control` | authentication and authorization: route matrix, IDOR/BOLA, function and property level, tenants, JWT, sessions, SSRF | `access_control_review` |
| `seckit-agent-security` | LLM features and agent configuration in the repository: prompt injection to tools, output handling, MCP, hooks, permissions | `agent_security_review` |
| `seckit-secret-leak` | a confirmed or reported leaked credential: classify, rotate first, fix, clean copies on request | `secret_leak_response` |
| `seckit-iac-review` | Terraform, CloudFormation, Kubernetes, Helm, Dockerfiles, compose, cloud IAM | `iac_review` |

`init` also replaces a skill header written by an earlier Seckit release, so
description updates reach existing projects; a header you edited is kept.

## Commands and MCP tools

| CLI | MCP tool | What it returns |
|---|---|---|
| `surface [--kind K] [--path P]` | `attack_surface` | Entry points (routes, CLI, handlers), sinks (exec, eval, SQL, files, SSRF, HTML, deserialization, weak crypto), auth/CSRF/validation controls, insecure defaults, and `review_order`: files ranked for manual reading, with `unguarded_entry` for routes without visible auth |
| `supply-chain` | `supply_chain` | Install scripts, git/URL dependencies, floating versions, missing lockfiles, packages without integrity, `--extra-index-url` (dependency confusion), unpinned or HTTP indexes, unpinned actions, `write-all`, missing `permissions`, workflow script injection, pwn requests, untrusted issue/PR text reaching AI agent actions, `curl \| sh`, untagged base images, `ADD <url>` |
| `diff --base REF [--no-scan]` | `diff_review` | Changed files with security-sensitive paths, new risky lines, removed controls (for example a deleted `@login_required`), and scan findings mapped to changed lines |
| `rule --pattern P --lang L` or `rule --config FILE` | `rule_scan` | Findings from one agent-written Semgrep rule (variant analysis), with rule syntax errors |
| | `search_code` | Regex matches with masked snippets; the pattern runs on masked text and credential files are skipped |
| | `read_code` | Numbered file lines, max 500 per call, credential-shaped values masked; credential files and `.git/` refused |
| `triage ID --verdict V --reason R` | `triage` | Stores `true_positive`, `false_positive`, `needs_info` or `fixed` with a reason in `.seckit/triage.json` |
| `trust` | | Shows `.seckit/ignore.json` and `.seckit/triage.json` and, after confirmation in a terminal, applies them on this machine |
| `residue [--sample N]` | `residue` | What the sieve dropped: suppression rules that hide P0/P1, credentials or production code, or match nothing; stale and contradicted triage verdicts; blind spots (excluded folders with source, languages without Semgrep rules, files with no signal, entry points in tests); ranked files not read since they changed; a weekly spot-check sample. Exit 1 when something needs attention |
| `reviewed FILE... [--spot-check]` | `mark_reviewed` | Records files read in full with their content hash, in the user cache outside the project; `surface --unreviewed` and `residue` skip them until they change |
| `report --format markdown\|sarif\|json [--output F]` | `audit_report` | Scan + supply-chain findings with triage verdicts; Markdown adds an attack-surface summary, SARIF 2.1.0 suits GitHub code scanning |

`scan --brief` (MCP `findings` with `brief: true`) returns short findings
with a masked `snippet` and each rule's texts once under `rules`. `surface`
leaves tests, fixtures, examples, docs and generated files out of its lists
and review order and counts them under `deprioritized` (`--include-zones`
maps them too). MCP `findings` also filters by `zone` and `untriaged`.

## The sieve and its residue

Scanners, `.seckit/ignore.json`, triage verdicts, path zones and the review
order decide what an agent reads. That keeps an audit fast and cheap, and it
is also where a real issue can be lost. Seckit keeps the narrowing checkable:

- Verdicts are bound to code. Each finding carries a `fingerprint` (the masked
  text of its line) and a `context` hash (the nearest meaningful lines around
  it; blank and comment lines are ignored). `triage` stores both from the
  latest scan on this machine. A verdict follows its finding when lines move
  (`matched_by: fingerprint`) and is marked `stale: true` when the code around
  it changes. A stale false positive is no SARIF suppression and is listed as
  untriaged in Markdown reports. Hashes use masked text, so secret values never
  influence them.
- The review order follows imports. A static import graph (Python modules,
  relative JS/TS specifiers, Go packages under the root `go.mod`, Java
  single-type imports; read as text, depth 3) adds to an entry file's score
  the sinks it reaches (`reaches_sinks_in`) and to a sink file's score the
  entry files that reach it (`reached_from_entries`). Unresolved imports are
  ignored; the graph only raises files, it never drops one.
- Zones lower priority and never hide: findings keep a `zone` and sort after
  production code of the same priority.
- `residue` reviews every removal and draws a spot-check sample each ISO week,
  one file per pool in turn: production files under a path suppression, files
  in languages without Semgrep rules, production files with no signal and no
  finding, then zone files with entry points or insecure defaults, then zone
  files with sinks. Files read since their last change leave the pool, so the
  sample covers the whole residue over time.
- The review ledger (`reviewed`) lives in the user cache. A cloned repository
  cannot mark its own files as reviewed.

MCP prompts: `security_audit`, `differential_review`, `variant_analysis`,
`triage_findings`, `access_control_review`, `agent_security_review`,
`secret_leak_response`, `iac_review`.

Exit codes match `scan`: 0 nothing found, 1 findings (for `diff`: new risky
lines, removed controls or findings in changed files), 2 incomplete or usage
error. `surface` and `triage` return 0; `reviewed` returns 2 when a path was rejected.

## Safety notes

- Signals from `surface` and `diff` are heuristics: places to read, not
  findings. The agent confirms or refutes them by reading the code.
- `diff` never runs `git diff` against the working tree. Repository-defined
  clean/smudge filters, textconv drivers, external diff tools and fsmonitor
  hooks could execute code. Seckit reads trees and blobs with git plumbing
  and compares working files in Python. Base refs that look like options are
  rejected.
- `read_code` and `search_code` resolve paths inside the root and never follow
  symlinks. Everything they return goes to the agent's model provider, so files
  that are credentials by name (`.env*` except `*.example`/`*.sample`/`*.template`,
  `*.pem`, `*.key`, `id_rsa*`, `.npmrc`, `.netrc`, `.pypirc`, `credentials*.json`,
  service-account JSON, `*.tfstate`, and anything under `.git/`) are refused or
  skipped. In other files, masking catches `key = value` assignments (also quoted
  JSON keys), bearer tokens, credentials in URLs, private-key blocks and common
  token formats (AWS, GitHub, Slack, OpenAI/Anthropic, Google, npm, PyPI, JWT).
  Masking is a fallback, not a guarantee: a secret in an unrecognized form can
  still be returned. `search_code` matches against the masked text, so a pattern
  cannot probe a secret character by character.
- `rule_scan` uses the pinned local Semgrep, writes the rule to a temporary
  directory outside the project and keeps the same exclusions and anti
  suppression flags as `scan`.
- Triage annotates findings and never hides them. A `false_positive` becomes a
  SARIF suppression with the reason so dashboards show it as reviewed.
  Suppression in Seckit's own reports remains `.seckit/ignore.json`.
- Both files are part of the project, so their author controls them. Verdicts
  and suppressions apply only when this machine wrote the file (`seckit triage`
  on an accepted or absent file) or the user accepted its exact bytes with
  `seckit trust`. A `triage.json` shipped with a cloned repository is therefore
  ignored, with a warning, until the user reviews it: otherwise its verdicts
  would become SARIF suppressions and text the agent reads. Recording a verdict
  in such a file keeps its existing entries and leaves it unaccepted.
- Supply-chain findings honour `.seckit/ignore.json` like scan findings.
