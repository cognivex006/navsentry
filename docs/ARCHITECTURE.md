# Architecture

## Pipeline

1. **Manifest** (`config.ts`) — strict parse; unknown keys and plaintext secrets rejected; production limited to `observe`.
2. **Planner** (`runner.ts#planRun`) — builds steps (TLS probe per HTTPS origin; GET per seed × actor; CORS probe; OPTIONS probe) and the list of skipped cases with reasons. Performs **no network or DNS activity**.
3. **Authorization & Scope Gate** (`scope.ts`) — `checkRequest` (scheme, credentials, origin, method, encoded traversal, deny/allow globs, literal IP class) before any I/O; `checkResolvedAddress` inside the socket `lookup` for every resolved address (DNS rebinding, metadata, private networks need named approval).
   In safe-validate, `checkMutation(url, method, entry)` allows a non-observe request only when it exactly matches a declared fixture entry; `checkRequest` keeps refusing those methods ([ADR-0010](adr/0010-safe-validate-fixtures.md)).
4. **Budget** (`budget.ts`) — max requests, requests/second, duration; exhaustion makes the run `PARTIAL`. A safe-validate create reserves its cleanup slots (`reserve`/`release`), which ordinary requests cannot use.
4a. **Fixture lifecycle** (`fixtures/`) — config parsing, pending intents (`fixtures.pending.json`), create → id check → `exists`, reverse-order cleanup with `verify_gone`, leftovers (run FAILED), and the `SignalCoordinator` for SIGINT/SIGTERM. Every request goes through the runner's send (ScopeGate → Budget → connect-time check).
5. **Transport router** (`transports/registry.ts`) — chooses the lowest-cost *usable* adapter whose declared capabilities satisfy the check; if none, the check is `NOT_TESTED` (never silently downgraded, e.g. a DOM check is never "proven" by HTTP).
6. **Transports** — `direct-http` (usable), `tls-probe` (usable), `playwright-browser` (usable for development flows when the Chromium headless shell is installed, [ADR-0008](adr/0008-playwright-engine-s1.md)), `visual-computer-use` (the `navsentry browse` visual driver on that engine, [ADR-0009](adr/0009-visual-driver-on-owned-browser.md)), `curl-cli` / `powershell-http` (usable with `--transport`, observe only, pinned to the ScopeGate-checked address; M3), `zap-passive` (unavailable).
7. **Checks** (`checks/`) — deterministic functions over in-memory raw responses that emit redacted, value-free observations.
8. **Redaction** (`redact.ts`) — applied to URLs, headers and body excerpts before anything is stored; binary/undecodable bodies are withheld (`safe:false` → run lists the gap).
9. **Model & reports** — `RunResult` (schema v1) → JSON, Markdown (en/th), an offline `REPORT.html` built from the same Markdown (`report/html.ts`), SARIF 2.1.0; `compare` for before/after.
9a. **In-browser DOM checks** (`runner.ts#domChecks`, `--engine playwright` flow runs) — after the flows: session-like cookie names readable through `document.cookie` (NSC-SESS-002), cross-origin framing of up to 5 documents from a parent page served from memory on `https://navsentry-frame-probe.invalid` (NSC-CONF-003; the framed load goes through ScopeGate and the Budget), and CSP violations the browser enforced (NSC-CONF-002).
9b. **Run integrity and resume** (`integrity.ts`, `resume.ts`) — every `scan`/`test` writes `MANIFEST.json` (size and SHA-256 per file it wrote); `navsentry verify` checks a folder against it. `--resume` starts a new run from a PARTIAL one that passes `verify`, with only the budget the earlier run had left and without resending what it sent (SPEC-0.4.0 §3–§4).
10. **Flows** (`src/flow/`, ADR-0006) — `parse` (top-level `navsentry-*` JSON blocks in `*.flow.md`), `lint` (static ScopeGate check, redaction scan, positive controls, approval hash), `classify` (E2E/Integration), `execute` (steps through the runner's `send`; every exchange also runs the security checks; access post-pass emits NSC-AC-002/003/007 results), `analyze` (offline drafts from `run.json`). Output: `flows.json` (`FlowRunResult` schema 1), `TEST-REPORT.md`, optional JUnit. `src/flow/` has no network imports.

## Transport capability model

| Adapter | Mode | DOM | JS | Cookies | Trust | State | Unenforceable channels |
|---|---|---|---|---|---|---|---|
| direct-http | http | – | – | ✓ | in-process | usable | none |
| tls-probe | tls | – | – | – | in-process | usable | none |
| playwright-browser | browser | ✓ | ✓ | ✓ | in-process | usable (M1b; every request fulfilled through direct-http) | WebSocket (disabled), service workers (disabled), browser-internal traffic (disabled by launch flags, not by ScopeGate) |
| curl-cli | cli-http | – | – | ✓ | vetted executable | usable with `--transport` (M3; observe; `--resolve` pin) | none |
| powershell-http | cli-http | – | – | ✓ | vetted executable | usable with `--transport` (M3; observe; http only, IP + Host pin) | https (refused: cannot pin without breaking certificate checks) |
| visual-computer-use | visual | ✓ | ✓ | ✓ | in-process (NavSentry-owned browser) | usable in development (`navsentry browse`, observe-only) | same as playwright-browser; screenshots reach the agent's model provider (owner consent) |
| zap-passive | proxy | – | – | – | vetted executable | unavailable | — |

Selection principle: lowest risk that can verify the claim. A CLI or browserless check never proves a browser-only property.

## Data model highlights
- `CheckStatus` PASS/FAIL/INCONCLUSIVE/NOT_TESTED/ERROR; coverage per case = worst observed status; no rows → NOT_TESTED with a reason.
- `Finding` fingerprint = `sha256(caseId + method + URL without query)`; lifecycle VALIDATED for direct deterministic evidence, SUSPECTED for pattern evidence.
- `ResponseContract` = status, media type, non-volatile non-security header names, JSON key/type skeleton hash, body-size bucket.
- `executionStatus` (CLI) is separate from `securityResult` (FINDINGS / NO_FINDINGS_IN_TESTED_SCOPE / INCOMPLETE). Flows add a third, separate `functionalResult` (PASS / FAIL / INCOMPLETE).
- Flow requests carry `ObservedRequest.flow` and record template URLs (`/api/orders/{{orderA}}`), so fingerprints and `compare` keys are stable across runs. Findings that rest on draft flows carry `CheckResult.basis = "draft-flow"` and stay SUSPECTED.

## Agent surface
- `navsentry next` (`next.ts`) reads a finished run and lists actions by level, gaps and next commands, each marked as sending traffic or not; zero network.
- `navsentry mcp` (`mcp.ts`) is a stdio MCP server with no listener. Every tool runs the CLI as a child process with an argument array, so all refusals, ScopeGate and the Budget apply. There is no tool for `init`, `flow approve`, `workspace clean`, `doctor update` or manifest edits (TM-38).

## DevSift interoperability (M4, read-only)
Separate product. `navsentry correlate --run <dir> --devsift <report.json>` (`devsift.ts`, SPEC-0.4.0 D3) reads a DevSift report file (`tool: devsift`, `schema_version` "1"; any other version is refused) and lists leads where a DevSift rule maps, through a fixed table, to a case NavSentry found. Only IDs, enums, the file path and line are read; code excerpts and prompts are ignored. It never runs DevSift, imports none of its code, and a lead changes no finding (TM-43).
