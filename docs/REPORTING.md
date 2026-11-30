# Reporting

## Artifacts per run (`navsentry test` or `navsentry scan`, `--out <dir>`)
| File | Content |
|---|---|
| `run.json` | Full `RunResult` (schema v1): scope, transports, redacted requests with response contracts, checks, findings (with OWASP, CWE, WSTG and ASVS mappings), coverage, budget, denials, incomplete reasons |
| `REPORT.md` | Human report (language from manifest `report.language`, en/th) — always give users this direct link |
| `REPORT.html` | The same report as one offline HTML file: colours by status and action level, a level filter, Export Markdown and Print / PDF. No external resources; a CSP allows only the file's own hashed style and script |
| `report.sarif` | SARIF 2.1.0 for code-scanning viewers (findings only). Each rule's `properties` has its category, priority and `asvs5Requirements`; `tags` has CWE, OWASP 2025 and one `ASVS v5.0.0-…` tag per requirement |
| `flows.json` | With `--flows`: `FlowRunResult` (schema 1) — per flow: level and reasons, executability, review state, status, value-free step assertions, linked finding fingerprints, manual replay checklist |
| `TEST-REPORT.md` | With `--flows`: functional report (en/th). Security result first, then functional results by level. See [FLOWS.md](FLOWS.md). |
| `client-findings.json` | `scan --mode page\|spider`: client-asset findings with masked previews only |
| `page-models/` | With `--analyze`: one redacted page model per HTML page |
| `VISUAL-SESSION.md`, `session.json` | `navsentry browse`: action log and findings of a visual-driver session |
| `MANIFEST.json` | `scan` and `test` (0.4.0): size and SHA-256 of every file the run wrote (files already in `--out` are not listed). Checked by `navsentry verify` |
| `junit.xml` | With `--flows --junit`: one testsuite per flow, one testcase per step (NOT_TESTED/INCONCLUSIVE → skipped) |

`navsentry report --input run.json --format markdown|html|json|sarif [--lang th] [--out <file>]` re-renders from a validated run file. `--out` writes the file and never overwrites one; without it, HTML is refused on a terminal (scan already wrote `REPORT.html`) and every format still goes to stdout when piped. `--input flows.json --format markdown|json|junit` re-renders a flow result.

`navsentry verify --run <dir> [--json]` checks a run folder against `MANIFEST.json` and lists every file that was modified, is missing or was added; it exits 1 on any change. The manifest is not signed: it catches accidental or partial changes (a copy that lost files, an edited report), not someone who also rewrites the manifest. Runs written before 0.4.0 have no manifest, and verify says so instead of passing.

## Reading a report
- **Replay timeline** (browser flows): TEST-REPORT.md shows a screenshot of the headless browser after each browser step, from `<run>/shots/` (git-ignored, at most 60 per run). It is evidence of what NavSentry clicked and what the page showed, including the page at a failed step. To drive a page step by step yourself, use `navsentry browse start`.
- **Verdict:** the first line of the Summary answers "Do I need to fix something now?": 🔴 yes (an IMMEDIATE or CAUTION finding, or test objects left behind), 🟡 schedule it (PLANNED findings only), 🟢 no fix needed in the tested scope (not proof of security), ⚪ can't tell (an incomplete run, or flows that failed or did not run, when nothing needs a fix now). `scan` prints the same line, and `scan --json` has it as `verdict`.
- **Execution status** (COMPLETE/PARTIAL/FAILED) is about the tool; **security result** (FINDINGS / NO_FINDINGS_IN_TESTED_SCOPE / INCOMPLETE) is about the target.
- Coverage lists every catalog case; NOT_TESTED rows carry a reason (manual-active, sast-only, planned, disabled…).
- Every report has the same twelve sections, in this order. A section without data says so.
  1. Summary
  2. Findings
  3. Fix verification
  4. Known vulnerabilities
  5. Coverage
  6. Not tested and limitations
  7. Transports and engine
  8. Requests refused before sending
  9. Redirect chains
  10. Client assets and browser
  11. Knowledge gaps
  12. Run details
- Each case gets one finding card, which lists every affected target. The card gives:
  - action level, severity, and why it matters;
  - expected vs observed, and how to reproduce;
  - how to fix, with **before/after examples** for common stacks (nginx, Express, ASP.NET Core, Spring, front-end builds). The examples are reviewed, but NavSentry does not execute them;
  - how to recheck, when it counts as fixed, and what must not break;
  - OWASP 2025/2021, CWE, WSTG and ASVS references: the ASVS 5.0 chapter, then the requirement IDs in OWASP's form (`v5.0.0-3.4.1`). A case with no fitting requirement shows "none" and the reason. A report re-rendered from a run written before requirement IDs existed shows only the chapter.
- Action levels come from the case's severity and priority:
  - 🔴 IMMEDIATE and 🟠 CAUTION keep the case's priority;
  - 🟡 PLANNED is scheduled work;
  - 🔵 OPTIONAL is low-severity planned hardening; it may be skipped with a recorded reason;
  - ⚪ INFO is an observation with info severity.
- Known vulnerabilities show the advisory's CVSS score and vector, with the source of the score.

## ASVS 5.0 requirement IDs in `run.json`
Each finding's `mappings` has `asvs5Chapter` and, since requirement IDs were reviewed (SPEC-0.4.0 §5), `asvs5Requirements`:

```json
"mappings": { "asvs5Chapter": ["V3 Web Frontend Security"], "asvs5Requirements": ["v5.0.0-3.4.3"] }
"mappings": { "asvs5Chapter": ["V13 Configuration"], "asvs5Requirements": [], "asvs5NoRequirementReason": "ASVS 5.0 has no requirement on internal IP addresses in responses; 13.4.6 covers component versions only" }
```

- The IDs follow OWASP's reference form `v<version>-<chapter>.<section>.<requirement>`, matched against OWASP/ASVS `v5.0.0_release` (commit `5cf9b03`). Only IDs are stored, never requirement text.
- An empty list always has `asvs5NoRequirementReason`, and a non-empty list never has one. Cases outside ASVS (infrastructure, NSC-INFO-005) get an empty list and say so.
- Both fields are optional in schema v1. They are absent in runs from earlier versions, and the reports then show only the chapter.

## Correlating with DevSift
`navsentry correlate --run runs/after --devsift devsift-report.json` lists leads between DevSift source-code cases and NavSentry findings (SPEC-0.4.0 §4.1). It reads the two files and runs nothing. Each pair is a lead for a person to confirm, not proof, and only DevSift report schema v1 is accepted.

## Resuming an interrupted run
`navsentry scan|test … --resume runs/before --out runs/before-2` continues a PARTIAL run as a new run (SPEC-0.4.0 §4). It refuses unless the earlier folder passes `verify` and the scope, mode and flows are unchanged. It uses only the request budget the earlier run had left, never resends a seed or flow that already sent a request, and records `resumedFrom` in run.json. Read both reports: each covers only what its run sent.

## Before/after workflow
1. `navsentry test … --out runs/before`
2. Fix (see the finding card's fix and before/after examples) and deploy to the same environment.
3. `navsentry test … --out runs/after`
   - Optional: `navsentry verify --run runs/before` before comparing a run folder that was copied or kept for a while.
4. `navsentry compare --before runs/before/run.json --after runs/after/run.json`
   - `IMPROVED_NO_DRIFT` → done; `IMPROVED_WITH_DRIFT` → each drift row needs owner approval; `REGRESSED` → stop; `FUNCTIONAL_REGRESSION` (a flow step went PASS → FAIL/ERROR) → stop and get the owner's decision.
   - Pass the run directories to compare flows too: `navsentry compare --before runs/before --after runs/after`.

## Delivery reports for agents and humans
Templates: [reports/templates](reports/templates/) (ISSUE, FIX, QA). This delivery's reports: [01](reports/01-ISSUE-REGISTER.md), [02](reports/02-FIX-REPORT.md), [03](reports/03-QA-REPORT.md), [Human summary](reports/HUMAN-SUMMARY.md).

## What a report never contains
Live tokens, cookie values, passwords, PII values, unredacted bodies, invented payloads/traces, "fixed" claims without an after-run, flow variable values, flow narrative text, manual replay results presented as PASS.
