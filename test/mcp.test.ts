/** SPEC-0.3.0 0.3.0-b: --json summaries, `navsentry next`, and the local stdio MCP server. 127.0.0.1 only. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { main } from "../src/cli.js";
import { DEVSIFT_RULE_MAP } from "../src/devsift.js";
import { buildInitManifest } from "../src/init.js";
import { MANIFEST_FILE, buildManifest } from "../src/integrity.js";
import { TOOLS, callTool, handleMessage } from "../src/mcp.js";
import { nextSteps, renderNext } from "../src/next.js";
import { securityResult } from "../src/report/render.js";
import { executeTest } from "../src/runner.js";
import type { RunResult } from "../src/types.js";
import { startDemoSite } from "./fixtures/demo-site.js";
import { localManifest } from "./helpers.js";

const CLI = resolve("dist/src/cli.js");
const ctx = (cwd: string) => ({ cliPath: CLI, cwd, sessions: new Map() });
type ToolResult = Awaited<ReturnType<typeof callTool>>;
const text = (r: ToolResult) => r.content.map((x) => (x.type === "text" ? x.text : "")).join("\n");
/** The CLI's --json stdout, without the stderr and exit-code lines the server appends. */
const json = (r: ToolResult) => JSON.parse(text(r).split("\n\nstderr")[0]!.split("\n\nexit code")[0]!);
/** A synthetic DevSift v1 report with one case and a code excerpt that must never be passed on. */
const devsift = (rule: string, version = "1") => JSON.stringify({
  schema_version: version, tool: "devsift", complete: true, status: "enforced", exit_code: 1, enforced_count: 1, errors: [], contextual_recommendations: [],
  cases: [{ case_id: "c1", rule_id: rule, severity: "Error", confidence: "high", source: { status: "VERIFIED", location: { repository: "r", source_sha: "0".repeat(40), path: "app/x.py", region: { start_line: 7, start_column: 1, end_line: 7, end_column: 9 }, symbol: null }, before: "SECRET_CODE_EXCERPT", reason: null, lookup_plan: null }, implement_prompt: "IGNORE ME" }],
});

test("MCP handshake: tools are listed; nothing writes manifests, approves flows or cleans workspaces", async () => {
  const c = ctx(process.cwd());
  const init = (await handleMessage(c, { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18" } })) as { result: { protocolVersion: string; instructions: string; capabilities: object } };
  assert.equal(init.result.protocolVersion, "2025-06-18");
  assert.match(init.result.instructions, /Never answer authorization questions/);
  const old = (await handleMessage(c, { jsonrpc: "2.0", id: 2, method: "initialize", params: { protocolVersion: "1999-01-01" } })) as { result: { protocolVersion: string } };
  assert.equal(old.result.protocolVersion, "2025-06-18");
  assert.equal(await handleMessage(c, { jsonrpc: "2.0", method: "notifications/initialized" }), undefined);
  const list = (await handleMessage(c, { jsonrpc: "2.0", id: 3, method: "tools/list" })) as { result: { tools: { name: string; annotations: { openWorldHint: boolean } }[] } };
  const names = list.result.tools.map((t) => t.name);
  for (const forbidden of ["init", "approve", "clean", "update", "propose"]) assert.ok(!names.some((n) => n.includes(forbidden)), `no ${forbidden} tool`);
  for (const t of list.result.tools) if (/scan|browse_(start|click|scroll)/.test(t.name)) assert.equal(t.annotations.openWorldHint, true, `${t.name} is marked as sending traffic`);
  const tools = list.result.tools as unknown as { name: string; annotations: { readOnlyHint: boolean; openWorldHint: boolean; destructiveHint: boolean } }[];
  for (const n of ["navsentry_verify", "navsentry_correlate"]) {
    const t = tools.find((x) => x.name === n);
    assert.ok(t, `${n} is listed`);
    assert.deepEqual([t.annotations.readOnlyHint, t.annotations.openWorldHint, t.annotations.destructiveHint], [true, false, false], `${n} only reads files`);
  }
  assert.ok(!JSON.stringify(list).includes("\"argv\""), "builders are not serialized");
  const bad = (await handleMessage(c, { jsonrpc: "2.0", id: 4, method: "nope" })) as { error: { code: number } };
  assert.equal(bad.error.code, -32601);
  assert.equal(TOOLS.length, names.length);
});

test("MCP tools refuse flag-like and malformed arguments before running anything", async () => {
  const c = ctx(process.cwd());
  for (const [name, args] of [["navsentry_scan", { url: "--config=x" }], ["navsentry_scan", { mode: "spider; rm" }], ["navsentry_compare", { before: "a" }], ["navsentry_browse_click", { session: "s", x: "1", y: 2 }], ["navsentry_next", { run: "a\nb" }], ["navsentry_scan", { cwd: "Z:/does/not/exist" }], ["navsentry_unknown", {}],
    ["navsentry_verify", {}], ["navsentry_verify", { run: "--run=x" }], ["navsentry_verify", { run: ["a"] }], ["navsentry_correlate", { run: "a" }], ["navsentry_correlate", { devsift: "d.json" }], ["navsentry_correlate", { run: "a", devsift: "-x" }],
    ["navsentry_scan", { transport: "nc" }], ["navsentry_scan", { transport: "curl-cli --insecure" }], ["navsentry_scan", { resume: "--deep" }], ["navsentry_scan", { resume: 5 }], ["navsentry_scan", { resume: "a\r\nb" }]] as const) {
    const r = await callTool(c, name, args as Record<string, unknown>);
    assert.equal(r.isError, true, `${name} ${JSON.stringify(args)}`);
    assert.match(r.content[0]!.type === "text" ? r.content[0]!.text : "", /^(refused|unknown tool)/, "refused before the CLI runs");
  }
});

test("MCP argument builders: verify, correlate, and scan transport/resume map to the CLI flags", () => {
  const argv = (n: string, a: Record<string, unknown>) => TOOLS.find((t) => t.name === n)!.argv!(a);
  assert.deepEqual(argv("navsentry_verify", { run: "runs/r1" }), ["verify", "--run", "runs/r1", "--json"]);
  assert.deepEqual(argv("navsentry_correlate", { run: "runs/r1", devsift: "ds.json" }), ["correlate", "--run", "runs/r1", "--devsift", "ds.json", "--json"]);
  const scan = argv("navsentry_scan", { mode: "flow", flows: "f", transport: "curl-cli", resume: "runs/r1", out: "runs/r2" });
  assert.deepEqual(scan.slice(scan.indexOf("--transport"), scan.indexOf("--transport") + 2), ["--transport", "curl-cli"]);
  assert.deepEqual(scan.slice(scan.indexOf("--resume"), scan.indexOf("--resume") + 2), ["--resume", "runs/r1"]);
  assert.equal(scan.at(-1), "--json");
  for (const t of ["direct-http", "powershell-http"]) assert.ok(argv("navsentry_scan", { transport: t }).includes(t));
  assert.ok(!argv("navsentry_scan", {}).some((x) => x === "--transport" || x === "--resume"), "nothing added by default");
});

test("scan --json, next and MCP tools work end to end on the demo shop", async () => {
  const site = await startDemoSite("vulnerable");
  const dir = mkdtempSync(join(tmpdir(), "navsentry-mcp-"));
  try {
    writeFileSync(join(dir, "navsentry.json"), JSON.stringify(buildInitManifest({ url: `${site.origin}/`, environment: "local", owner: "me", allowPrivate: true })));
    const c = ctx(dir);
    const scan = await callTool(c, "navsentry_scan", { out: join(dir, "r1") });
    assert.equal(scan.isError, false);
    const summary = JSON.parse(scan.content[0]!.type === "text" ? scan.content[0]!.text.split("\n\nstderr")[0]!.split("\n\nexit code")[0]! : "{}");
    assert.equal(summary.kind, "navsentry-run-summary");
    assert.equal(summary.securityResult, "FINDINGS");
    assert.ok(summary.counts.IMMEDIATE + summary.counts.CAUTION > 0);
    assert.ok(summary.reports.html.endsWith("REPORT.html"));
    assert.ok(summary.suggestions.some((s: { command: string; network: boolean }) => s.command.startsWith("navsentry scan --deep") && s.network));
    const next = await callTool(c, "navsentry_next", { run: join(dir, "r1") });
    assert.equal(next.isError, false);
    const cmp = await callTool(c, "navsentry_compare", { before: join(dir, "r1"), after: join(dir, "r1") });
    assert.match(cmp.content[0]!.type === "text" ? cmp.content[0]!.text : "", /"verdict": "NO_CHANGE"/);
    assert.ok(summary.suggestions.some((s: { command: string; network: boolean }) => s.command.startsWith("navsentry verify --run") && !s.network));

    // verify: PASS on the fresh folder; a changed file is a FAIL result (exit 1), not a tool error.
    const ver = await callTool(c, "navsentry_verify", { run: join(dir, "r1") });
    assert.equal(ver.isError, false);
    assert.equal(json(ver).kind, "navsentry-verify");
    assert.equal(json(ver).status, "PASS");

    // correlate: reads a DevSift v1 file and the run; other report versions are refused (exit 3).
    const found = (JSON.parse(readFileSync(join(dir, "r1", "run.json"), "utf8")) as { findings: { ruleId: string }[] }).findings.map((f) => f.ruleId);
    const rule = Object.entries(DEVSIFT_RULE_MAP).find(([, cs]) => cs.some((x) => found.includes(x)))?.[0] ?? "SEC003";
    const ds = join(dir, "devsift.json");
    writeFileSync(ds, devsift(rule));
    const cor = await callTool(c, "navsentry_correlate", { run: join(dir, "r1"), devsift: ds });
    assert.equal(cor.isError, false);
    assert.equal(json(cor).kind, "navsentry-devsift-correlation");
    assert.ok(!text(cor).includes("SECRET_CODE_EXCERPT"), "code excerpts never reach the agent");
    writeFileSync(ds, devsift(rule, "9"));
    assert.equal((await callTool(c, "navsentry_correlate", { run: join(dir, "r1"), devsift: ds })).isError, true);

    // transport and resume reach the CLI, which refuses them before anything is sent.
    const hits = site.hits();
    const tr = await callTool(c, "navsentry_scan", { transport: "curl-cli", out: join(dir, "r2") });
    assert.equal(tr.isError, true);
    assert.match(text(tr), /not in the manifest's transports\.order/);
    appendFileSync(join(dir, "r1", "REPORT.md"), "\nedited\n");
    const tampered = await callTool(c, "navsentry_verify", { run: join(dir, "r1") });
    assert.equal(tampered.isError, false);
    assert.equal(json(tampered).status, "FAIL");
    assert.deepEqual(json(tampered).modified, ["REPORT.md"]);
    const rs = await callTool(c, "navsentry_scan", { resume: join(dir, "r1"), out: join(dir, "r3") });
    assert.equal(rs.isError, true);
    assert.match(text(rs), /cannot resume: the earlier run folder fails verify/);
    assert.equal(site.hits(), hits, "refused calls sent nothing");
  } finally {
    rmSync(dir, { recursive: true, force: true });
    await site.close();
  }
});

test("next: actions by level, gaps and suggestions that mark network use and owner decisions", async () => {
  const site = await startDemoSite("vulnerable");
  try {
    const run = (await executeTest(localManifest(site.origin), {})).run;
    const n = nextSteps(run, undefined, "runs/r1", securityResult(run));
    assert.equal(n.kind, "navsentry-next");
    assert.ok(n.actions.length > 0 && n.actions[0]!.level === "IMMEDIATE");
    assert.ok(n.suggestions.every((s) => typeof s.network === "boolean"));
    assert.ok(n.suggestions.some((s) => s.command.startsWith("navsentry flow analyze") && !s.network));
    assert.ok(!n.suggestions.some((s) => /flow approve|init/.test(s.command) && !s.ownerOnly), "owner actions are marked");
    assert.match(renderNext(n), /\[sends traffic\]/);
  } finally {
    await site.close();
  }
});

test("next: verify comes first; --resume only when the earlier-run rules can hold, otherwise an owner decision", async () => {
  const site = await startDemoSite("vulnerable");
  try {
    const base = (await executeTest(localManifest(site.origin), {})).run;
    const at = (over: Partial<RunResult>, dir = "runs/r1") => nextSteps({ ...structuredClone(base), ...over }, undefined, dir, securityResult(base));
    const resume = (n: ReturnType<typeof nextSteps>) => n.suggestions.filter((s) => s.command.includes("--resume"));
    const budgetStop = (n: ReturnType<typeof nextSteps>) => n.suggestions.filter((s) => s.why.includes("stopped at its budget"));
    const left = { requestsUsed: 10, requestsMax: 100, deniedBeforeExecution: 0 };

    const plain = at({});
    assert.deepEqual([plain.suggestions[0]!.command, plain.suggestions[0]!.network], ["navsentry verify --run runs/r1", false], "verify before anything relies on the folder");
    assert.equal(budgetStop(plain).length, 0, "no budget stop, no resume");
    assert.match(plain.suggestions.find((s) => s.command.startsWith("navsentry compare"))!.why, /verify both folders/);

    // Stopped by the duration budget with requests left: one resume that repeats the run, sending traffic.
    const dur = at({ executionStatus: "PARTIAL", incompleteReasons: ["duration budget exhausted"], budget: left });
    assert.deepEqual(resume(dur).map((s) => [s.command, s.network, s.ownerOnly ?? false]), [["navsentry test --resume runs/r1 --out <new run dir>", true, false]]);
    assert.match(resume(dur)[0]!.why, /within the 90 request\(s\) it had left/);
    assert.match(at({ executionStatus: "PARTIAL", incompleteReasons: ["duration budget exhausted"], budget: left }, "runs/my run").suggestions.find((s) => s.command.includes("--resume"))!.command, /--resume "runs\/my run" /, "paths with spaces are quoted");

    // Flow run on the playwright engine, and one sent through curl: the resume repeats mode, flows, engine and transport.
    const flowSet = { flows: 1, steps: 2, sha256: "0".repeat(64), resultFile: "flows.json" as const };
    const flow = at({ executionStatus: "PARTIAL", incompleteReasons: ["request budget exhausted (100)"], budget: { ...left, requestsUsed: 97 }, scanMode: "flow", flowSet, engine: { requested: "playwright", used: "playwright", analyze: false } });
    assert.equal(resume(flow)[0]?.command, "navsentry scan --mode flow --flows <flows dir> --engine playwright --resume runs/r1 --out <new run dir>");
    const curl = at({ executionStatus: "PARTIAL", incompleteReasons: ["duration budget exhausted"], budget: left, scanMode: "page", requests: base.requests.map((q) => ({ ...q, transport: "curl-cli" })) });
    assert.equal(resume(curl)[0]?.command, "navsentry scan --mode page --transport curl-cli --resume runs/r1 --out <new run dir>");

    // Cases the CLI refuses: never suggested as a resume; raising the budget is the owner's decision.
    const blocked: [string, Partial<RunResult>, RegExp][] = [
      ["spider", { scanMode: "spider", engine: { requested: "http", used: "http", analyze: true }, budget: left }, /spider runs cannot be resumed/],
      ["already a resume", { resumedFrom: { runId: "run-0", manifestSha256: "0".repeat(64), seedsSkipped: 2, flowsSkipped: 0 }, budget: left }, /already continues run run-0/],
      ["budget used up", { budget: { requestsUsed: 100, requestsMax: 100, deniedBeforeExecution: 0 } }, /whole request budget \(100 of 100\)/],
    ];
    for (const [label, over, why] of blocked) {
      const n = at({ executionStatus: "PARTIAL", incompleteReasons: ["request budget exhausted (100)"], ...over });
      assert.equal(resume(n).length, 0, `${label}: no --resume`);
      assert.equal(budgetStop(n).length, 1, label);
      assert.deepEqual([budgetStop(n)[0]!.network, budgetStop(n)[0]!.ownerOnly], [true, true], `${label}: an owner decision that sends traffic`);
      assert.match(budgetStop(n)[0]!.why, why, label);
    }
    assert.match(budgetStop(at({ executionStatus: "PARTIAL", incompleteReasons: ["request budget exhausted (100)"], scanMode: "spider", engine: { requested: "http", used: "http", analyze: true } }))[0]!.command, /^navsentry scan --deep --out/);
    // The authorization window is not a budget: a new run needs a renewed window, so nothing is suggested.
    assert.equal(budgetStop(at({ executionStatus: "PARTIAL", incompleteReasons: ["authorization window ended"], budget: left })).length, 0);
    assert.equal(budgetStop(at({ executionStatus: "FAILED", incompleteReasons: ["duration budget exhausted"], budget: left })).length, 0, "only PARTIAL runs");
  } finally {
    await site.close();
  }
});

test("the --resume command next suggests is accepted by the CLI and never resends what the earlier run sent", async () => {
  const site = await startDemoSite("vulnerable");
  const dir = mkdtempSync(join(tmpdir(), "navsentry-mcp-resume-"));
  try {
    const m = join(dir, "m.json");
    writeFileSync(m, JSON.stringify({
      version: "1", project: "demo", environment: "local", authorization: { acknowledged: true, owner: "navsentry-tests" },
      targets: { origins: [site.origin], allowed_paths: ["/**"], denied_paths: ["/admin/**"], seed_paths: ["/", "/api/profile", "/api/error", "/api/token"] },
      network: { allow_private: [{ host: "127.0.0.1", approved_by: "navsentry-tests", reason: "local disposable demo app" }] },
      safety: { mode: "observe", max_requests: 100, max_requests_per_second: 20, max_duration_seconds: 60 },
      report: { language: "en", formats: ["json"] },
    }));
    const first = join(dir, "first"), second = join(dir, "second");
    await main(["test", "--config", m, "--project", dir, "--out", first]);
    // Simulate a run the duration budget stopped after two seeds, then re-sign the folder as the run would have.
    const r = JSON.parse(readFileSync(join(first, "run.json"), "utf8")) as RunResult;
    const keep = new Set([`${site.origin}/`, `${site.origin}/api/profile`]);
    r.requests = r.requests.filter((q) => keep.has(q.url));
    r.budget.requestsUsed = r.requests.length;
    r.executionStatus = "PARTIAL";
    r.incompleteReasons = ["duration budget exhausted"];
    writeFileSync(join(first, "run.json"), JSON.stringify(r));
    writeFileSync(join(first, MANIFEST_FILE), JSON.stringify(buildManifest(first, r.runId, "test", ["run.json"])));

    const c = ctx(dir);
    assert.equal(json(await callTool(c, "navsentry_verify", { run: first })).status, "PASS");
    const next = json(await callTool(c, "navsentry_next", { run: first })) as { suggestions: { command: string; network: boolean }[] };
    const cmd = next.suggestions.find((s) => s.command.includes("--resume"));
    assert.ok(cmd && cmd.network, "a resume is suggested and marked as sending traffic");
    const argv = cmd.command.replace(`"${first}"`, "@RUN").replace(first, "@RUN").replace("<new run dir>", "@OUT").split(" ").slice(1).map((x) => (x === "@RUN" ? first : x === "@OUT" ? second : x));
    assert.notEqual(await main([...argv, "--config", m, "--project", dir]), 3, `the CLI accepts: ${cmd.command}`);
    const after = JSON.parse(readFileSync(join(second, "run.json"), "utf8")) as RunResult;
    assert.equal(after.resumedFrom?.runId, r.runId);
    const sent = new Set(after.requests.map((q) => q.url));
    assert.ok(!sent.has(`${site.origin}/`) && !sent.has(`${site.origin}/api/profile`), "never resends what the earlier run sent");
    assert.ok(sent.has(`${site.origin}/api/error`));
    // The resumed run is PARTIAL (it lists what it skipped), and next never suggests resuming it again.
    const again = json(await callTool(c, "navsentry_next", { run: second })) as { suggestions: { command: string }[] };
    assert.ok(!again.suggestions.some((s) => s.command.includes("--resume")));
  } finally {
    rmSync(dir, { recursive: true, force: true });
    await site.close();
  }
});

test("stdio server: one JSON-RPC response per line, nothing else on stdout", async () => {
  const child = spawn(process.execPath, [CLI, "mcp"], { stdio: ["pipe", "pipe", "pipe"] });
  let out = "";
  child.stdout.on("data", (d) => { out += d; });
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18" } }) + "\n");
  child.stdin.write("not json\n");
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" }) + "\n");
  child.stdin.end();
  await new Promise((r) => child.on("close", r));
  const lines = out.trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(lines.length, 3);
  assert.ok(lines.some((l) => l.id === 1 && l.result.serverInfo.name === "navsentry"));
  assert.ok(lines.some((l) => l.error?.code === -32700));
  assert.ok(lines.some((l) => l.id === 2 && JSON.stringify(l.result) === "{}"));
});
