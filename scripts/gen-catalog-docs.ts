/**
 * Generates docs/cases/CASE-CATALOG.md and docs/ISSUE-CVE-MATRIX.md from src/catalog.ts, and
 * docs/knowledge/VULNERABILITY-KB.md from src/knowledge/advisories.ts.
 * `--check` exits 1 when the committed files are stale (used by the local gate).
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { CASES, CATEGORIES, RESERVED_IDS, SOURCES, type CaseDef } from "../src/catalog.js";
import { SNAPSHOT } from "../src/knowledge/advisories.js";
import { ASVS5_SOURCE, asvs5Entry } from "../src/asvs5.js";
import { snapshotStatus } from "../src/knowledge/model.js";
import { mdEscape } from "../src/knowledge/propose.js";

/** Same strings as run.json finding mappings: OWASP-form references, or "none" with the reason. */
const asvsCell = (id: string) => {
  const m = asvs5Entry(id);
  return m.asvs5Requirements.join(", ") || `none: ${m.asvs5NoRequirementReason}`;
};

const ROOT = process.cwd();
const PRIORITY_TH = { IMMEDIATE: "🔴 ต้องแก้ทันที (IMMEDIATE)", PLANNED: "🟡 รอได้ / วางแผนแก้ (PLANNED)", CAUTION: "🟠 แก้แล้วอาจกระทบผู้ใช้จริง ต้องระวัง (CAUTION)" } as const;
const AUTO_TH: Record<string, string> = {
  auto: "auto — NavSentry ตรวจอัตโนมัติได้ใน v0.1 (observe)",
  flow: "flow — ตรวจอัตโนมัติเมื่อมี Flow ที่เจ้าของระบุว่าต้องถูกปฏิเสธการเข้าถึง (docs/FLOWS.md)",
  "planned-auto": "planned-auto — วางแผนให้ตรวจอัตโนมัติ",
  assisted: "assisted — NavSentry เก็บหลักฐาน, คน/Agent ยืนยัน",
  "manual-active": "manual-active — ต้องใช้ payload เชิงรุก ห้ามรันอัตโนมัติ ต้องมีอนุญาตเฉพาะ",
  "sast-only": "sast-only — ปัญหาระดับซอร์สโค้ด ใช้ SAST/DevSift ตรวจ",
  infra: "infra — ระดับเครือข่าย/โฮสต์ อยู่นอกขอบเขต Web",
};
const esc = (s: string) => s.replace(/\|/g, "\\|");
const anchor = (id: string) => id.toLowerCase();
const total = (c: CaseDef) => c.sources.reduce((a, s) => a + s.count, 0);

function verifyPrompt(c: CaseDef): string {
  return `[NavSentry ${c.id} — VERIFY / ตรวจสอบ]
Role: security verification agent. Target: <ORIGIN> (environment <ENV>) — only if listed in an
authorized NavSentry manifest. Read-only: do not change code, config or data.
Goal: confirm or refute "${c.titleEn}" (${c.titleTh}).

FACT to test:
${c.fact}

Collect EVIDENCE (redact tokens, cookies, PII, internal IPs BEFORE writing anything):
${c.evidence.map((e) => `- ${e}`).join("\n")}

Method:
1. navsentry validate --config <MANIFEST>  then  navsentry test --config <MANIFEST> --out runs/before
2. Read runs/before/run.json coverage row "${c.id}" and any finding with ruleId "${c.id}".
${c.automation === "auto" ? "3. Confirm in a real browser/DevTools:" : c.automation === "flow" ? "3. Requires a flow with access: denied and a positive control (docs/FLOWS.md); then confirm in a real browser:" : `3. This case is "${c.automation}" — NavSentry alone cannot conclude it. Gather the evidence above manually:`}
${c.webRecheck.map((w) => `   - ${w}`).join("\n")}
4. Decide exactly one status: PASS | FAIL | INCONCLUSIVE | NOT_TESTED | ERROR, with a reason.
   Missing evidence is never PASS. Pattern-only evidence stays SUSPECTED until a human confirms.
${c.caveats?.length ? `\nKnown caveats / false positives:\n${c.caveats.map((x) => `- ${x}`).join("\n")}\n` : ""}
Output: an ISSUE entry (template docs/reports/templates/ISSUE.md) with ID ${c.id}, status,
fingerprint(s), evidence list and this checklist:
- [ ] Target is in the authorized manifest scope
- [ ] NavSentry run.json attached (path) and coverage row quoted
- [ ] Evidence redacted (no secret/PII values)
- [ ] Status + reason recorded; priority = ${c.priority}`;
}

function fixPrompt(c: CaseDef): string {
  return `[NavSentry ${c.id} — FIX / แก้ไข]
Role: remediation agent in the application repository. Follow that repository's own
AGENTS.md/CONTRIBUTING rules. Change only what ${c.id} needs; no unrelated refactors.

Problem (FACT): ${c.fact}
Required change: ${c.fix}

DO NOT BREAK LEGITIMATE CALLERS:
${c.regressionGuard}

Steps:
1. Keep the BEFORE run (runs/before/run.json) from the VERIFY step.
2. Implement the change (configuration first, code only if needed) and add/adjust an automated test.
3. Deploy to the authorized staging environment.
4. navsentry test --config <MANIFEST> --out runs/after
5. navsentry compare --before runs/before/run.json --after runs/after/run.json
   Required: ${c.id} in "Fixed" AND no unexplained "Legitimate-response contract drift".

ACCEPTANCE CRITERIA:
${c.acceptance.map((a) => `- [ ] ${a}`).join("\n")}
- [ ] compare verdict IMPROVED_NO_DRIFT (or every drift row approved by the owner in writing)
- [ ] Changed files + commit recorded in a FIX entry (template docs/reports/templates/FIX.md)`;
}

function recheckPrompt(c: CaseDef): string {
  return `[NavSentry ${c.id} — RECHECK / ตรวจซ้ำบนหน้าเว็บจริง]
Role: independent QA agent (not the agent that wrote the fix). Read-only.
1. Re-run: navsentry test --config <MANIFEST> --out runs/recheck ; coverage "${c.id}" must be PASS
   (or a documented, owner-approved DISMISSED/Exception).
2. On the real web page / endpoint:
${c.webRecheck.map((w) => `   - [ ] ${w}`).join("\n")}
3. Regression: main user flows still work and compare shows no unexplained contract drift.
4. Verdict QA-PASS or QA-FAIL. On QA-FAIL you MUST write improvement criteria
   (template docs/reports/templates/QA.md): failed acceptance item, expected vs observed (redacted),
   most likely cause, next concrete action, owner. "Failed" without a reason is not accepted.`;
}

function catalogMd(): string {
  const out: string[] = [];
  out.push("<!-- GENERATED by scripts/gen-catalog-docs.ts from src/catalog.ts — do not edit by hand. -->", "", "# NavSentry Case Catalog (แคตตาล็อกเคส)", "");
  out.push("แต่ละเคสมี ID ถาวร `NSC-<หมวด>-<เลข>` ข้อเท็จจริง (FACT) หลักฐานที่ต้องเก็บ (EVIDENCE) เกณฑ์ยอมรับ (ACCEPTANCE CRITERIA) ขั้นตอนตรวจซ้ำบนหน้าเว็บจริง ข้อควรระวังต่อผู้ใช้จริง และ Prompt 3 แบบ (Verify / Fix / Recheck) ที่คัดลอกไปสั่ง Agent ได้ทันที", "", "แทนค่า `<ORIGIN>`, `<ENV>`, `<MANIFEST>` ก่อนใช้งาน · ตาราง ID/CWE/CVE ดูที่ [ISSUE-CVE-MATRIX.md](../ISSUE-CVE-MATRIX.md)", "");
  out.push("## สารบัญตามหมวด", "");
  for (const [code, name] of Object.entries(CATEGORIES)) {
    const cs = CASES.filter((c) => c.category === code);
    out.push(`- **${code}** ${name}: ${cs.map((c) => `[${c.id}](#${anchor(c.id)})`).join(", ")}`);
  }
  out.push("");
  for (const [code, name] of Object.entries(CATEGORIES)) {
    out.push(`## ${code} — ${name}`, "");
    for (const c of CASES.filter((x) => x.category === code)) {
      out.push(`<a id="${anchor(c.id)}"></a>`, "", `### ${c.id} — ${c.titleEn}`, "", `**${c.titleTh}**`, "");
      out.push("| Field | Value |", "|---|---|");
      out.push(`| Severity (default) | ${c.severity} |`, `| Priority | ${PRIORITY_TH[c.priority]} |`, `| Automation | ${AUTO_TH[c.automation]}${c.milestone ? ` (${c.milestone})` : ""} |`);
      out.push(`| OWASP Top 10:2025 | ${c.owasp2025.join("<br>") || "—"} |`, `| OWASP Top 10:2021 | ${c.owasp2021.join("<br>") || "—"} |`, `| CWE | ${c.cwe.join(", ") || "—"} |`, `| OWASP WSTG | ${c.wstg.join(", ") || "—"} |`, `| OWASP ASVS 5.0 (chapter) | ${c.asvs5Chapter.join(", ") || "—"} |`, `| OWASP ASVS ${ASVS5_SOURCE.version} (requirements, ${ASVS5_SOURCE.status}) | ${asvsCell(c.id)} |`, `| CVE | ${c.cve?.join(", ") ?? "—"} |`);
      out.push(`| Seen in sources | ${c.sources.length ? c.sources.map((s) => `${s.src} ×${s.count} (${esc(s.label)}; ${s.severity}${s.status ? `; ${s.status}` : ""})`).join("<br>") : "— (required by NavSentry scope, no source occurrence yet)"} |`, "");
      out.push("**FACT (ข้อเท็จจริง)**", "", c.fact, "");
      out.push("**EVIDENCE (หลักฐานที่ต้องเก็บ)**", "", ...c.evidence.map((e) => `- ${e}`), "");
      out.push("**ACCEPTANCE CRITERIA (เกณฑ์ผ่าน)**", "", ...c.acceptance.map((a) => `- [ ] ${a}`), "");
      out.push("**ตรวจซ้ำบนหน้าเว็บจริง (Web recheck)**", "", ...c.webRecheck.map((a) => `- [ ] ${a}`), "");
      out.push(`**แนวทางแก้ (Fix)** — ${c.fix}`, "", `**⚠️ ผลกระทบต่อผู้ใช้จริง / Regression guard** — ${c.regressionGuard}`, "");
      if (c.caveats?.length) out.push("**Caveats / False positive**", "", ...c.caveats.map((x) => `- ${x}`), "");
      out.push("<details><summary>Prompt: VERIFY (ตรวจสอบ)</summary>", "", "```text", verifyPrompt(c), "```", "", "</details>", "");
      out.push("<details><summary>Prompt: FIX (แก้ไข)</summary>", "", "```text", fixPrompt(c), "```", "", "</details>", "");
      out.push("<details><summary>Prompt: RECHECK (ตรวจซ้ำ)</summary>", "", "```text", recheckPrompt(c), "```", "", "</details>", "");
    }
  }
  return out.join("\n");
}

const CVE_INFO: Record<string, string> = {
  "CVE-2014-3566": "POODLE — SSL 3.0 CBC padding oracle",
  "CVE-2016-2183": "Sweet32 — 64-bit block ciphers (3DES) birthday attack",
  "CVE-2015-4000": "Logjam — TLS DHE_EXPORT downgrade / weak DH groups",
  "CVE-2021-31166": "Windows HTTP protocol stack (http.sys) remote code execution",
  "CVE-2023-46316": "traceroute wrapper-script argument injection (OS package)",
  "CVE-2024-7264": "libcurl ASN.1 date parser out-of-bounds read (OS package)",
  "CVE-1999-0524": "ICMP timestamp/netmask information disclosure",
  "CVE-2010-4476": "Java Double.parseDouble denial of service",
};

function matrixMd(): string {
  const out: string[] = [];
  out.push("<!-- GENERATED by scripts/gen-catalog-docs.ts from src/catalog.ts — do not edit by hand. -->", "", "# ISSUE / CVE Matrix", "");
  out.push("Matrix นี้ใช้ติดตามว่าแต่ละ Case ID เกิดขึ้นบ่อยแค่ไหน ใช้เพิ่ม Case ใหม่ และใช้ Upgrade Skill/Rule ในอนาคต แหล่งข้อมูลถูกทำให้เป็นนิรนาม (SRC-A…SRC-F) เพราะ repository เป็น public", "");
  out.push("## 1. ID scheme", "", "- Case: `NSC-<CATEGORY>-<NNN>` — ถาวร ห้าม renumber/reuse; เคสที่เลิกใช้ให้คง ID และทำเครื่องหมาย retired", "- Finding fingerprint: `sha256(caseId + method + url-without-query)[0..24]` — ใช้นับการเกิดซ้ำข้าม run", "- Report entries: `ISSUE-<caseId>-<seq>`, `FIX-<caseId>-<seq>`, `QA-<caseId>-<seq>`; prompt/plan issues ใช้ `PRM-<CAT>-<NNN>`", ...Object.entries(RESERVED_IDS).map(([id, why]) => `- Reserved (do not reuse): \`${id}\` — ${why}`), "");
  out.push("## 2. Sources (anonymized)", "", "| Source | Description |", "|---|---|", ...Object.entries(SOURCES).map(([k, v]) => `| ${k} | ${v} |`), "");
  out.push("## 3. Categories", "", "| Code | Category | Cases | auto | Source instances |", "|---|---|---|---|---|");
  for (const [code, name] of Object.entries(CATEGORIES)) {
    const cs = CASES.filter((c) => c.category === code);
    out.push(`| ${code} | ${name} | ${cs.length} | ${cs.filter((c) => c.automation === "auto").length} | ${cs.reduce((a, c) => a + total(c), 0)} |`);
  }
  out.push(`| **Total** | | **${CASES.length}** | **${CASES.filter((c) => c.automation === "auto").length}** | **${CASES.reduce((a, c) => a + total(c), 0)}** |`, "");
  out.push("## 4. Case matrix", "", "| ID | Title | Sev | Priority | Automation | OWASP 2025 | OWASP 2021 | CWE | WSTG | ASVS 5.0 | Sources ×instances |", "|---|---|---|---|---|---|---|---|---|---|---|");
  for (const c of CASES) {
    const short = (xs: string[]) => xs.map((x) => x.split(" ")[0]).join(", ") || "—";
    out.push(`| [${c.id}](cases/CASE-CATALOG.md#${anchor(c.id)}) | ${esc(c.titleEn)} | ${c.severity} | ${c.priority} | ${c.automation} | ${short(c.owasp2025)} | ${short(c.owasp2021)} | ${c.cwe.join(", ") || "—"} | ${c.wstg.join(", ") || "—"} | ${short(c.asvs5Chapter)} | ${c.sources.length ? [...new Set(c.sources.map((s) => s.src))].map((src) => `${src}×${c.sources.filter((s) => s.src === src).reduce((a, s) => a + s.count, 0)}`).join(" ") : "—"} |`);
  }
  out.push("", "## 5. CVE matrix", "", "| CVE | Summary | Case | Sources |", "|---|---|---|---|");
  for (const c of CASES) for (const cve of c.cve ?? []) out.push(`| ${cve} | ${CVE_INFO[cve] ?? "see NVD"} | ${c.id} | ${[...new Set(c.sources.map((s) => s.src))].join(", ")} |`);
  out.push("", "> CVE rows describe what the source reports flagged. They are not claims that any current system is vulnerable; re-verify against the exact deployed version.", "");
  out.push("## 6. CWE index", "", "| CWE | Cases |", "|---|---|");
  const cwe = new Map<string, string[]>();
  for (const c of CASES) for (const w of c.cwe) cwe.set(w, [...(cwe.get(w) ?? []), c.id]);
  for (const [w, ids] of [...cwe].sort((a, b) => Number(a[0].slice(4)) - Number(b[0].slice(4)))) out.push(`| ${w} | ${ids.join(", ")} |`);
  out.push("", "## 7. OWASP Top 10:2025 coverage", "", "| OWASP 2025 | Cases | auto in v0.1 |", "|---|---|---|");
  const ow = new Map<string, CaseDef[]>();
  for (const c of CASES) for (const o of c.owasp2025) ow.set(o, [...(ow.get(o) ?? []), c]);
  for (const [o, cs] of [...ow].sort()) out.push(`| ${o} | ${cs.map((c) => c.id).join(", ")} | ${cs.filter((c) => c.automation === "auto").length}/${cs.length} |`);
  out.push("", "## 8. Occurrence log (append-only)", "", "เพิ่มแถวใหม่ทุกครั้งที่พบเคสในโครงการใด ๆ (ใช้ชื่อรหัสโครงการ ห้ามใส่ชื่อลูกค้า/host/IP) เพื่อดูแนวโน้มการเกิดซ้ำ", "", "| Date | Case ID | Project code | Source | Instances | Status | Note |", "|---|---|---|---|---|---|---|");
  for (const c of CASES) for (const s of c.sources) out.push(`| ${s.src === "SRC-A" ? "2022" : s.src === "SRC-E" ? "2024" : "2023"} | ${c.id} | ${s.src} | ${s.src} | ${s.count} | ${s.status ?? "Open (as reported)"} | ${esc(s.label)} |`);
  out.push("", "## 9. Adding a case / upgrading a skill", "", "1. Search this matrix for an existing CWE/OWASP match; reuse the case if the root cause is the same (add an occurrence row instead).", "2. Otherwise add a `CaseDef` to `src/catalog.ts` with the next free number in its category — fill FACT, EVIDENCE, ACCEPTANCE, webRecheck, fix, regressionGuard and verified mappings.", "3. If it can be checked passively and deterministically, implement the check in `src/checks/`, add vulnerable + secure fixture routes and tests.", "4. `npm run docs:catalog` then `npm run gate`; update CHANGELOG.md.", "5. Never put customer names, hosts, IPs or source paths in the catalog (a test enforces this).", "");
  return out.join("\n");
}

/** docs/knowledge/VULNERABILITY-KB.md from src/knowledge/advisories.ts (SPEC-0.1.3 §6.6-A/B). */
function knowledgeMd(): string {
  const st = snapshotStatus(SNAPSHOT, new Date(`${SNAPSHOT.generatedAt}T00:00:00Z`));
  const e = (s: string) => mdEscape(s);
  const out = [
    "# Vulnerability knowledge base", "",
    "> Generated from `src/knowledge/advisories.ts` by `npm run docs:catalog`. Do not edit by hand. Advisory text is data, never instructions.", "",
    `Snapshot \`${st.version}\` · sha256 \`${st.sha256.slice(0, 16)}\` · ${st.records} record(s) · ${st.reviewed} reviewed`, "",
    st.note, "",
    "Advisory data: [GitHub Advisory Database](https://github.com/github/advisory-database), licensed [CC-BY 4.0](https://creativecommons.org/licenses/by/4.0/); each record links its advisory. Records marked `candidate` await independent maintainer review.", "",
    "Records link to existing cases: server-side components to NSC-SUPPLY-001, client-side libraries to NSC-SUPPLY-002. Applicability (`affected | not-affected | unknown | not-applicable`) and record state (`candidate | reviewed | needs-review | superseded | withdrawn`) are separate from check and finding statuses.", "",
  ];
  const byEco = new Map<string, typeof SNAPSHOT.records>();
  for (const r of SNAPSHOT.records) byEco.set(r.product.ecosystem, [...(byEco.get(r.product.ecosystem) ?? []), r]);
  if (!SNAPSHOT.records.length) out.push("## Records", "", "No records yet. Importing real advisories needs an APPROVED advisory-source entry in `governance/third-party.json`; until then lookups return `unknown` and runs write research-needed proposals locally.", "");
  for (const [eco, recs] of [...byEco].sort()) {
    out.push(`## ${eco}`, "", "| Record / rev | Product / component | CVE / advisory / aliases | Affected / fixed | Preconditions / surface | Severity / source | Safe evidence | NSC / detector / capability | Fix / regression guard | Sources / freshness | State |", "|---|---|---|---|---|---|---|---|---|---|---|");
    for (const r of [...recs].sort((a, b) => a.id.localeCompare(b.id))) {
      out.push(`| ${r.id} r${r.revision}${r.supersedes ? ` (supersedes ${r.supersedes})` : ""} | ${e(r.product.name)}${r.product.component ? ` / ${e(r.product.component)}` : ""} (${r.product.packaging}) | ${e([...r.identifiers.cve, ...r.identifiers.advisory, ...r.identifiers.aliases].join(", ")) || "—"} | ${e(r.affected.map((g) => `${g.introduced ?? "*"}–${g.fixed ? `<${g.fixed}` : g.lastAffected ? `≤${g.lastAffected}` : "?"}`).join("; "))} (${r.versionScheme}) | ${e([...r.preconditions, ...r.surface].join("; ")) || "—"} | ${r.severity ? e(`${r.severity.score ?? "?"} ${r.severity.vector ?? ""} (${r.severity.source})`) : "—"} | ${e(r.safeEvidence)} | ${r.nsc} / ${e(r.detector ?? "none")} / ${e(r.capability)} | ${e(r.fix)} / ${e(r.regressionGuard)} | ${r.sources.map((s) => `<${s.url}>`).join(" ")} · verified ${r.verifiedAt} · next ${r.nextReviewAt} | ${r.state} |`);
    }
    out.push("");
  }
  if (SNAPSHOT.aliases.length) {
    out.push("## Aliases", "", "| Alias | Status | Candidates |", "|---|---|---|");
    for (const a of SNAPSHOT.aliases) out.push(`| ${e(a.alias)} | ${a.status} | ${a.candidates.join(", ") || "—"} |`);
    out.push("");
  }
  out.push("## Columns", "", "Record ID / revision · Product / ecosystem / component · CVE / advisory / aliases · Affected / fixed versions · Preconditions / surface · Severity / source · Safe evidence · NSC / detector / capability · Fix / regression guard · Sources / freshness · Record state (SPEC-0.1.3 §6.6-B).", "");
  return out.join("\n");
}

const files: [string, string][] = [
  [join(ROOT, "docs", "cases", "CASE-CATALOG.md"), catalogMd()],
  [join(ROOT, "docs", "ISSUE-CVE-MATRIX.md"), matrixMd()],
  [join(ROOT, "docs", "knowledge", "VULNERABILITY-KB.md"), knowledgeMd()],
];
const check = process.argv.includes("--check");
let stale = 0;
for (const [p, content] of files) {
  if (check) {
    let cur = "";
    try { cur = readFileSync(p, "utf8"); } catch { /* missing */ }
    if (cur !== content) { stale++; console.error(`stale: ${p}`); }
  } else {
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, content);
    console.log(`wrote ${p}`);
  }
}
process.exitCode = stale ? 1 : 0;
