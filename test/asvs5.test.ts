/** SPEC-0.4.0 §5: ASVS 5.0 requirement IDs stay consistent with the pinned source and the catalog, and reach run.json, reports and SARIF. 127.0.0.1 only. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { CASES } from "../src/catalog.js";
import { ASVS5_IDS, ASVS5_NO_REQUIREMENT, ASVS5_OUTSIDE, ASVS5_REQUIREMENTS, ASVS5_SOURCE, asvs5Entry, asvs5Mapping } from "../src/asvs5.js";
import { renderHtml } from "../src/report/html.js";
import { renderJson, renderMarkdown, renderSarif, validateRunResult } from "../src/report/render.js";
import { buildFindings, executeRun } from "../src/runner.js";
import type { CheckResult, RunResult } from "../src/types.js";
import { startDemo } from "./fixtures/demo-server.js";
import { localManifest } from "./helpers.js";

test("every mapped ID exists in ASVS 5.0.0 and belongs to a chapter the case already maps", () => {
  assert.equal(ASVS5_IDS.size, 345);
  const byId = new Map(CASES.map((c) => [c.id, c]));
  for (const [id, reqs] of Object.entries(ASVS5_REQUIREMENTS)) {
    const c = byId.get(id);
    assert.ok(c, `${id} is a catalog case`);
    assert.equal(new Set(reqs).size, reqs.length, `${id} has no duplicate IDs`);
    const chapters = new Set(c!.asvs5Chapter.map((ch) => ch.split(" ")[0]!.slice(1)));
    for (const r of reqs) {
      assert.ok(ASVS5_IDS.has(r), `${id}: ${r} is in ASVS 5.0.0`);
      assert.ok(chapters.has(r.split(".")[0]!), `${id}: ${r} is in a chapter the catalog maps (${[...chapters].join(",")})`);
    }
  }
});

test("an empty mapping always says why, and every case with an ASVS chapter is mapped", () => {
  for (const [id, reqs] of Object.entries(ASVS5_REQUIREMENTS)) if (!reqs.length) assert.ok(ASVS5_NO_REQUIREMENT[id], `${id} explains its empty mapping`);
  for (const id of Object.keys(ASVS5_NO_REQUIREMENT)) assert.deepEqual(ASVS5_REQUIREMENTS[id], [], `${id} has a reason only when it maps nothing`);
  for (const c of CASES) if (c.asvs5Chapter.length) assert.ok(c.id in ASVS5_REQUIREMENTS, `${c.id} has a requirement-level entry`);
});

test("the source is pinned and the review is dated", () => {
  assert.match(ASVS5_SOURCE.commit, /^[0-9a-f]{40}$/);
  assert.equal(ASVS5_SOURCE.status, "reviewed");
  assert.match(ASVS5_SOURCE.reviewed, /^\d{4}-\d{2}-\d{2}$/);
});

// ── Promotion into run.json, REPORT.md/REPORT.html and SARIF (SPEC-0.4.0 §5, reviewed 2026-11-20) ──

const fail = (ruleId: string): CheckResult => ({ ruleId, status: "FAIL", target: "GET http://127.0.0.1/", transport: "direct-http", summary: "s", observations: [], requestIds: [] });

async function vulnerableRun(): Promise<RunResult> {
  const demo = await startDemo("vulnerable");
  try {
    return await executeRun(localManifest(demo.origin));
  } finally {
    await demo.close();
  }
}

test("asvs5Mapping gives OWASP-form references, or an empty list with its reason, for every case", () => {
  for (const c of CASES) {
    const m = asvs5Mapping(c.id);
    const reqs = ASVS5_REQUIREMENTS[c.id];
    if (reqs === undefined) {
      assert.deepEqual(m, { asvs5Requirements: [], asvs5NoRequirementReason: ASVS5_OUTSIDE }, `${c.id} is outside ASVS`);
      assert.deepEqual(c.asvs5Chapter, [], `${c.id} maps no chapter`);
    } else if (reqs.length) {
      assert.deepEqual(m, { asvs5Requirements: reqs.map((x) => `v5.0.0-${x}`) }, `${c.id} carries its reviewed IDs and no reason`);
    } else {
      assert.deepEqual(m, { asvs5Requirements: [], asvs5NoRequirementReason: ASVS5_NO_REQUIREMENT[c.id] }, `${c.id} says why it maps nothing`);
    }
  }
});

test("only reviewed IDs are promoted: a pending status leaves finding mappings without them", () => {
  const saved = ASVS5_SOURCE.status;
  try {
    ASVS5_SOURCE.status = "pending-independent-review";
    assert.deepEqual(asvs5Mapping("NSC-CONF-002"), {});
    assert.equal(buildFindings([fail("NSC-CONF-002")])[0]!.mappings.asvs5Requirements, undefined);
    assert.deepEqual(asvs5Entry("NSC-CONF-002").asvs5Requirements, ["v5.0.0-3.4.3"], "the catalog docs still list them");
  } finally {
    ASVS5_SOURCE.status = saved;
  }
});

test("buildFindings carries the requirement mapping, including the outside-ASVS reason", () => {
  const inside = buildFindings([fail("NSC-SESS-001")])[0]!.mappings;
  const outside = buildFindings([fail("NSC-INFO-005")])[0]!.mappings;
  assert.deepEqual(inside.asvs5Requirements, ["v5.0.0-3.3.1"]);
  assert.equal(inside.asvs5NoRequirementReason, undefined);
  assert.deepEqual(outside.asvs5Requirements, []);
  assert.equal(outside.asvs5NoRequirementReason, ASVS5_OUTSIDE);
});

test("run.json, REPORT.md, REPORT.html and SARIF carry the requirement IDs; an empty mapping shows its reason", async () => {
  // run.json: round-trips through the import validator with the new fields.
  const json = validateRunResult(JSON.parse(renderJson(await vulnerableRun())));
  const byRule = (id: string) => json.findings.find((f) => f.ruleId === id)!.mappings;
  assert.deepEqual(byRule("NSC-CONF-002").asvs5Requirements, ["v5.0.0-3.4.3"]);
  assert.equal("asvs5NoRequirementReason" in byRule("NSC-CONF-002"), false);
  assert.deepEqual(byRule("NSC-INFO-003").asvs5Requirements, []);
  assert.equal(byRule("NSC-INFO-003").asvs5NoRequirementReason, ASVS5_NO_REQUIREMENT["NSC-INFO-003"]);
  for (const f of json.findings) {
    const m = f.mappings;
    assert.ok(Array.isArray(m.asvs5Requirements), `${f.ruleId} has a requirement-level mapping`);
    assert.equal(m.asvs5Requirements!.length === 0, typeof m.asvs5NoRequirementReason === "string", `${f.ruleId}: a reason exactly when empty`);
  }

  // REPORT.md (en, th) and REPORT.html: the finding card's references line.
  const md = renderMarkdown(json, "en");
  assert.match(md, /ASVS 5\.0 V3 Web Frontend Security · ASVS 5\.0 requirements v5\.0\.0-3\.4\.3\n/);
  assert.ok(md.includes(`ASVS 5.0 requirements none (${ASVS5_NO_REQUIREMENT["NSC-INFO-003"]})`), "the empty mapping shows its reason");
  assert.ok(renderMarkdown(json, "th").includes("ข้อกำหนด ASVS 5.0 v5.0.0-3.4.3"));
  const html = renderHtml(md, "t", "en");
  assert.ok(html.includes("ASVS 5.0 requirements v5.0.0-3.4.3"));
  assert.ok(html.includes("ASVS 5.0 requirements none (ASVS 5.0 has no requirement on internal IP addresses"));

  // SARIF: rule properties and tags.
  type Rule = { id: string; properties: { tags: string[]; asvs5Requirements?: string[]; asvs5NoRequirementReason?: string } };
  const rules = (renderSarif(json) as { runs: { tool: { driver: { rules: Rule[] } } }[] }).runs[0]!.tool.driver.rules;
  const rule = (id: string) => rules.find((x) => x.id === id)!.properties;
  assert.deepEqual(rule("NSC-CONF-002").asvs5Requirements, ["v5.0.0-3.4.3"]);
  assert.ok(rule("NSC-CONF-002").tags.includes("ASVS v5.0.0-3.4.3"));
  assert.equal(rule("NSC-CONF-002").asvs5NoRequirementReason, undefined);
  assert.deepEqual(rule("NSC-INFO-003").asvs5Requirements, []);
  assert.equal(rule("NSC-INFO-003").asvs5NoRequirementReason, ASVS5_NO_REQUIREMENT["NSC-INFO-003"]);
  assert.ok(!rule("NSC-INFO-003").tags.some((t) => t.startsWith("ASVS ")), "no ASVS tag without a requirement");
});

test("older run.json files without the fields stay readable and show no guessed IDs; a malformed mapping is refused", async () => {
  const r = await vulnerableRun();
  const strip = (x: RunResult): RunResult => ({ ...x, findings: x.findings.map((f) => ({ ...f, mappings: { owasp2021: f.mappings.owasp2021, owasp2025: f.mappings.owasp2025, cwe: f.mappings.cwe, wstg: f.mappings.wstg, asvs5Chapter: f.mappings.asvs5Chapter } })) });
  const old = validateRunResult(JSON.parse(renderJson(strip(r))));
  assert.ok(!renderMarkdown(old, "en").includes("ASVS 5.0 requirements"), "a run without the field gets no IDs from the current catalog");

  const edit = (ruleId: string, m: Record<string, unknown>) => JSON.parse(renderJson({ ...r, findings: r.findings.map((f) => (f.ruleId === ruleId ? { ...f, mappings: { ...f.mappings, ...m } } : f)) }));
  assert.throws(() => validateRunResult(edit("NSC-INFO-003", { asvs5NoRequirementReason: undefined })), /empty list needs asvs5NoRequirementReason/);
  assert.throws(() => validateRunResult(edit("NSC-INFO-003", { asvs5NoRequirementReason: " " })), /empty list needs asvs5NoRequirementReason/);
  assert.throws(() => validateRunResult(edit("NSC-CONF-002", { asvs5NoRequirementReason: "x" })), /only an empty list has one/);
  assert.throws(() => validateRunResult(edit("NSC-CONF-002", { asvs5Requirements: ["3.4.3"] })), /invalid asvs5Requirements/);
  assert.throws(() => validateRunResult(edit("NSC-CONF-002", { asvs5Requirements: "v5.0.0-3.4.3" })), /invalid asvs5Requirements/);

  // A reason from an imported file cannot add a heading or a table row to REPORT.md.
  const hostile = validateRunResult(edit("NSC-INFO-003", { asvs5NoRequirementReason: "x\n## Injected\n| a | b |" }));
  const md = renderMarkdown(hostile, "en");
  assert.ok(!md.split("\n").includes("## Injected"), "no injected heading");
  assert.ok(md.includes("ASVS 5.0 requirements none (x ## Injected \\| a \\| b \\|)"));
});
