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
| `test/libvuln.test.ts` | STA-LIBVULN: jQuery, Bootstrap and AngularJS banners → NSC-SUPPLY-002 SUSPECTED against reviewed advisories, with version ranges checked at their boundaries (prereleases and unfixed records included); secure versions keep the response contract; candidate-only records, component files, prose mentions and Angular 2+ never match |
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
| `test/partial-body.test.ts` | Hard rule 5: a truncated, aborted, partly retained, undecoded or longer-than-window body is INCONCLUSIVE with the reason, never PASS; a match in the inspected part is still a FAIL; email, JWT and error-signature scans stay linear on hostile 8 MiB bodies |
| `test/init.test.ts` | 0.3.0-a: `init` target parsing (http(s) only, no credentials, metadata refused), authorization must be confirmed on a terminal, never overwrites; commands find `navsentry.json`; short `scan` and `--deep`; demo v2 secure variant |
| `test/mcp.test.ts` | 0.3.0-b: MCP handshake lists no tool that writes manifests, approves flows or cleans workspaces; flag-like and malformed arguments refused before anything runs; `scan --json`, `next` and the tools end to end on the demo shop; one JSON-RPC response per stdout line |
| `test/report.test.ts` | 0.3.0-c: action levels, a before/after fix example for every automated case, the twelve report sections in order (en and th), finding cards, offline CSP-hashed HTML with hostile text escaped, the verdict line, `report --out` never overwrites, `compare` by path |
| `test/visual-d.test.ts` | 0.3.0-d: `--headed` without the full Chromium build refused before a browser starts; snapshot, click by ref, typing rules, keys and a draft flow from the session |
| `test/visual-headed.test.ts` | Headed visual driver (D1): the probe asks for the full build; trusted clicks and main-frame navigations are logged as human, and page code cannot call the binding |
| `test/recording.test.ts` | 0.3.0-e: DevTools Recorder JSON → draft flow; values dropped, CSS/XPath-only selectors and second origins listed, never guessed; step limit; never overwrites |
| `test/navrec.test.ts` | 0.3.0-f: `.navrec.zip` strict reader (names, traversal, duplicates, symlinks, CRC, inflation limit, sha256 per screenshot), bundle → draft flow and RECORDING.md, and the extension's static properties (no network APIs, narrow permissions, no field values) |
| `test/login-helper.test.ts` | `flow login-from-draft`: `{{username}}`/`{{password}}` only in the right fields, ambiguous drafts refused, the manifest never edited or overwritten |
| `test/integrity.test.ts` | SPEC-0.4.0 §3: `MANIFEST.json` lists exactly the run's own files; `verify` reports modified, missing and added files and exits 1; entries escaping the folder refused; no manifest is never a PASS |
| `test/asvs5.test.ts` | SPEC-0.4.0 §5: every ASVS 5.0 ID exists in the pinned 345-ID list and in a chapter the case maps; an empty mapping gives a reason; source pinned and review dated |
| `test/resume.test.ts` | SPEC-0.4.0 D4: a resume sends only seeds the earlier run never sent, within the budget it had left; refused when the earlier folder fails `verify`, is not PARTIAL, the scope changed, or the budget is exhausted (even if `max_requests` is raised) |
| `test/devsift.test.ts` | SPEC-0.4.0 D3: the rule table maps only to real catalog cases; leads carry no code or prompts; unsupported or malformed reports refused; `correlate` end to end on a run folder |
| `test/dom-checks.test.ts` | M1b+ DOM checks: on `/dom/vuln` a script-readable session cookie and cross-origin framing fail; on `/dom/secure` the HttpOnly cookie, refused framing and browser-enforced CSP pass. Needs the Chromium headless shell |
| `test/console-color.test.ts` | Console colour only on a TTY; off for `--json`, `NO_COLOR`, `--no-color` and pipes; only ANSI codes are inserted, so `--json` output is byte-identical |

Fixture app: `test/fixtures/demo-server.ts` — binds 127.0.0.1, synthetic data, `vulnerable` and `secure` variants with identical response contracts for legitimate callers. Flow routes: `/api/me` (AC-002), `/api/orders` and `/api/orders/:id` (AC-003), `/api/admin/stats` (AC-007), `/app/profile` and `/login` (E2E), `/api/hostile-ids` (NavSentry extraction-safety fixture). Fixture flows: `test/fixtures/flows/`, `test/fixtures/flows-hostile/`.

Browser tests: install the approved build once, outside the repository, and point the tests at it. GATE-02 shows the skip count when it is missing.

```bash
PLAYWRIGHT_BROWSERS_PATH=<dir outside the repo> npx playwright-core install --only-shell chromium
```

## Local gate (`npm run gate`)
GATE-01 no workflows · GATE-02 tests · GATE-03 generated docs · GATE-04 npm audit · GATE-05 lockfile provenance · GATE-06 terms decisions · GATE-07 SBOM · GATE-08 publication safety · GATE-09 workspace hygiene · GATE-10 dependency-audit self-test. PASS / FAIL / INCOMPLETE; exit 0 only when all PASS.

## Platform matrix
| Platform | Node | Executed | Result |
|---|---|---|---|
| Windows 11 Pro 10.0.26300 x64 | 26.13.0 | ✅ 2026-11-30 | 244/244 tests, 0 skipped (curl 8.22.0, PowerShell 7.6.10, Chromium headless shell), gate PASS |
| Windows | 22.x / 24.x | ❌ not executed | — |
| Linux, Docker `node:22-bookworm` x64 (kernel 6.12 linuxkit) | 22.23.5 | ✅ 2026-11-16 | 228/228 tests; curl 7.88.1 and PowerShell 7.6.10 parity ran, Chromium headless shell installed |
| Linux, Docker `node:24-bookworm` x64 | 24.22.3 | ✅ 2026-11-16 | 228/228 tests (same toolset) |
| Linux, Docker `node:26-bookworm` x64 | 26.13.1 | ✅ 2026-11-16 | 228/228 tests (same toolset) |
| macOS 26.7.3 x86_64 | 24.18.1 | ✅ 2026-11-16 | 226/228 tests, 2 skipped (powershell-http parity: PowerShell 7 not installed); curl parity and browser tests ran; gate PASS except GATE-08 INCOMPLETE (owner terms file not on that machine) |
| macOS arm64 | any | ❌ not executed | — |

Linux runs use a throwaway container (Debian 12, curl from apt, PowerShell 7 from the Microsoft Debian repository at `/opt/microsoft/powershell/7/pwsh`); the repository is mounted read-only and copied in. On macOS the CLI transport is `curl-cli` (system `/usr/bin/curl`); PowerShell is optional and `doctor` says so when it is missing. If installed, `powershell-http` only trusts the official `.pkg` location `/usr/local/microsoft/powershell/7/pwsh`; Homebrew prefixes are user-writable and are not trusted.

Unexecuted rows are not claims of support. Run `npm test` there and update this table with the real result.
