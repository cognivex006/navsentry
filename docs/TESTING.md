# Testing

## Suites (`npm test`)
| File | Proves |
|---|---|
| `test/config.test.ts` | safe defaults; authorization required; plaintext secrets/unknown keys rejected without echo; unsafe modes/methods/origins refused |
| `test/scope.test.ts` | origin/scheme/port/credential/method denial; deny-wins globs; encoded traversal; address classification incl. metadata, IPv4-mapped, NAT64; DNS-rebinding rule |
| `test/redact.test.ts` | checksum validators; secrets/PII removed; headers/URLs; binary withheld |
| `test/e2e.test.ts` | zero-network dry-run; vulnerable fixture FAILs; secure fixture PASSes; compare no-drift and drift detection; redirect escape; connect-time denial (0 bytes sent); budget → PARTIAL; unreachable → never PASS; SARIF structure |
| `test/flow.test.ts` | flow parser strictness (unknown keys, block typos, nested fences, limits, no values in messages); lint/plan zero network and scope/secret/level rules; deterministic classification; vulnerable fixture → NSC-AC-002/003/007 FAIL (SUSPECTED for drafts, VALIDATED when approved); secure fixture PASS; UI steps NOT_TESTED and E2E never PASS; hostile extracted values never leave scope; budget exhaustion; approval hash; analyzer zero network, deterministic, no errors/values encoded; compare functional regressions; CLI outputs and exit codes; no network imports in `src/flow`; shipped examples lint |
| `test/visual.test.ts` | ADR-0009 visual driver: preconditions refuse with zero requests; clicks navigate in scope; an off-scope click never reaches the canary and is a denial; WebSocket/service worker/POST blocked; every app request is a recorded exchange; forged token refused; Budget and idle timeout end the session; work directory and screenshots deleted; CLI start/status/end |
| `test/console.test.ts` | 0.1.3-k: a known test token in console output is NSC-INFO-006 VALIDATED with a masked preview and no message text in artifacts; `console: "silent"` is a functional FAIL only; a later same-template message with a secret is still found; a console.log override and `?debug` toggle are observations and the toggle is never requested (S9); http engine → NOT_TESTED "no JS runtime"; bounded capture counts dropped messages |
| `test/browser.test.ts` | M1b / S1: browser steps pass and fail honestly; off-scope subresources never reach a canary origin; no WebSocket upgrade, service worker fetch or POST reaches the app; every request the app saw is a recorded direct-http exchange; Budget bounds the browser; no http fallback without the engine; launch flags alone block a direct connection. Needs the Chromium headless shell (see below), otherwise skipped with the reason |
| `test/a1.test.ts` | 0.1.3-a1: profiles from `environment`, production authorization window, manifest key ranges, scan modes, streamed capture, workspace lock and exit 4 |
| `test/a2.test.ts` | 0.1.3-a2 spider: path patterns and shape hash, tag scan, RFC 9309 robots.txt, per-template sampling within the request budget, redirect chains |
| `test/chain.test.ts` | chained flows: `requires`/`imports`, dependency order, graph lint, transitive approval hashes |
| `test/assets.test.ts` | 0.1.3-s static asset scan: chunk-boundary secrets with masked facts only, exposure probes, source maps, facts cache; vulnerable and secure fixtures |
| `test/libvuln.test.ts` | STA-LIBVULN: jQuery banner → NSC-SUPPLY-002 against reviewed advisories; secure version, candidate-only records and non-banner mentions |
| `test/knowledge.test.ts` | 0.1.3-v knowledge base: semver applicability, offline lookup, packaged snapshot, strict proposal schema |
| `test/inventory.test.ts` | 0.1.3-d: OpenAPI import to linted drafts, code inventory of routes, tests, OpenAPI files and lockfiles; read-only, development only |
| `test/analyzer.test.ts` | 0.1.3-b page models: structure only, stable shape hash, strict declarative extractors, redaction |
| `test/safe-validate.test.ts` | SPEC-0.2.0 tests 1–7: safe-validate config refusals, S13 declared entries only, id rules, cleanup, leftovers and signals |
| `test/safe-validate-b.test.ts` | SPEC-0.2.0 tests 2, 12, 13, 15: login actors (http, browser, cookie session), browser mutation matching, approval hashing |
| `test/safe-validate-c.test.ts` | SPEC-0.2.0 tests 8–10: NSC-AC-003 modification, NSC-AC-006 CSRF, NSC-AUTH-002 session after logout |
| `test/safe-validate-d.test.ts` | SPEC-0.2.0 tests 11, 14: NSC-BIZ-001 invariants and forbidden transitions, NSC-INJ-004 marker observations |
| `test/doctor.test.ts` | version doctor: packaging versions, statuses, installation discovery, skill update with backup |
| `test/skill-discovery.test.ts` | Codex entrypoint resolves the canonical skill; skill front matter shape |
| `test/transports.test.ts` | Pinned curl argv and the fixed PowerShell script; output parsers; `--transport` refusals; scrubbed env; honest optional adapters; router never substitutes; catalog integrity and anonymization |
| `test/cli-transports.test.ts` | M3 parity: the same observe run through direct-http, curl and PowerShell gives identical findings and check statuses on the vulnerable and secure demo |
| `test/gate-hygiene.test.ts` | GATE-09: a build or edit inside a nested `.claude/worktrees/<name>/` worktree is not reported, and a worktree added or removed mid-run is not either; a leftover or change in the checkout, a stray entry under `.claude/worktrees/`, a non-worktree directory there, a linked directory and a `.git` file elsewhere are still reported; git status records are filtered the same way |

Fixture app: `test/fixtures/demo-server.ts` — binds 127.0.0.1, synthetic data, `vulnerable` and `secure` variants with identical response contracts for legitimate callers. Flow routes: `/api/me` (AC-002), `/api/orders` and `/api/orders/:id` (AC-003), `/api/admin/stats` (AC-007), `/app/profile` and `/login` (E2E), `/api/hostile-ids` (NavSentry extraction-safety fixture). Fixture flows: `test/fixtures/flows/`, `test/fixtures/flows-hostile/`.

Browser tests: install the approved build once, outside the repository, and point the tests at it. GATE-02 shows the skip count when it is missing.

```bash
PLAYWRIGHT_BROWSERS_PATH=<dir outside the repo> npx playwright-core install --only-shell chromium
```

## Local gate (`npm run gate`)
GATE-01 no workflows · GATE-02 tests · GATE-03 generated docs · GATE-04 npm audit · GATE-05 lockfile provenance · GATE-06 terms decisions · GATE-07 SBOM · GATE-08 publication safety · GATE-09 workspace hygiene · GATE-10 dependency-audit self-test. PASS / FAIL / INCOMPLETE; exit 0 only when all PASS.

GATE-09 compares `git status` and a filesystem snapshot of the checkout from before and after the tests, so a test that leaves a file or changes the tree FAILs. Linked git worktrees that Claude Code keeps for parallel sessions at `.claude/worktrees/<name>/` are left out of both comparisons, because another session may build or edit there while the gate runs. A directory is left out only if it is a direct child of `.claude/worktrees/`, a plain directory (not a link or junction), its name uses only `A-Z a-z 0-9 . _ -`, and its `.git` is a regular file starting with `gitdir:`. Everything else is still compared: other files or directories under `.claude/worktrees/`, `.claude/` itself, and a `.git` file anywhere else in the tree. A worktree that another session adds or removes during the run is left out on both sides. The PASS detail says how many worktrees were left out. `scripts/gate-hygiene.ts` has the rule and `test/gate-hygiene.test.ts` tests it. Set `TMP`/`TEMP` to a drive with free space if the system drive is nearly full, because the tests write only under the OS temp directory.

## Platform matrix
| Platform | Node | Executed | Result |
|---|---|---|---|
| Windows 11 Pro 10.0.26300 x64 | 26.13.0 | ✅ 2026-11-05 | 156/156 tests, gate PASS |
| Windows | 22.x / 24.x | ❌ not executed | — |
| Linux, Docker `node:22-bookworm` x64 (kernel 6.12 linuxkit) | 22.23.5 | ✅ 2026-11-16 | 228/228 tests; curl 7.88.1 and PowerShell 7.6.10 parity ran, Chromium headless shell installed |
| Linux, Docker `node:24-bookworm` x64 | 24.22.3 | ✅ 2026-11-16 | 228/228 tests (same toolset) |
| Linux, Docker `node:26-bookworm` x64 | 26.13.1 | ✅ 2026-11-16 | 228/228 tests (same toolset) |
| macOS 26.7.3 x86_64 | 24.18.1 | ✅ 2026-11-16 | 226/228 tests, 2 skipped (powershell-http parity: PowerShell 7 not installed); curl parity and browser tests ran; gate PASS except GATE-08 INCOMPLETE (owner terms file not on that machine) |
| macOS arm64 | any | ❌ not executed | — |

Linux runs use a throwaway container (Debian 12, curl from apt, PowerShell 7 from the Microsoft Debian repository at `/opt/microsoft/powershell/7/pwsh`); the repository is mounted read-only and copied in. On macOS the CLI transport is `curl-cli` (system `/usr/bin/curl`); PowerShell is optional and `doctor` says so when it is missing. If installed, `powershell-http` only trusts the official `.pkg` location `/usr/local/microsoft/powershell/7/pwsh`; Homebrew prefixes are user-writable and are not trusted.

Unexecuted rows are not claims of support. Run `npm test` there and update this table with the real result.
