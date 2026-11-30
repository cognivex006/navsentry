import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { applySkillUpdate, compareVersions, launchCheck, findInstallations, manifestVersions, normalizeHost, planSkillUpdate, SKILLS, skillVersion, statusOf, DoctorError } from "../src/doctor.js";
import { TOOL_VERSION } from "../src/types.js";

const skill = (name: string, version?: string) => `---\nname: ${name}\ndescription: test\n${version ? `metadata:\n  version: "${version}"\n` : ""}---\n\nbody\n`;

function sandbox() {
  const dir = mkdtempSync(join(tmpdir(), "navsentry-doctor-"));
  return { home: join(dir, "home"), project: join(dir, "project"), backups: join(dir, "backups"), done: () => rmSync(dir, { recursive: true, force: true }) };
}

test("every packaging manifest carries the CLI version", () => {
  const m = manifestVersions();
  for (const f of [".claude-plugin/plugin.json", ".claude-plugin/marketplace.json", ".codex-plugin/plugin.json", ".agents/plugins/marketplace.json", ".antigravity-plugin/plugin.json", "gemini-extension.json", ...SKILLS.map((s) => `skills/${s}/SKILL.md`)])
    assert.ok(m.some((x) => x.file === f), `missing ${f}`);
  for (const x of m) assert.equal(x.status, "CURRENT", `${x.file} has ${x.version}, CLI is ${TOOL_VERSION}`);
  assert.equal(JSON.parse(readFileSync("package.json", "utf8")).version, TOOL_VERSION);
});

test("version comparison and statuses", () => {
  assert.equal(compareVersions("0.1.0", "v0.1.0"), 0);
  assert.equal(compareVersions("0.1.0", "0.10.0"), -1);
  assert.equal(statusOf("0.0.9", "0.1.0"), "OUTDATED");
  assert.equal(statusOf("0.2.0", "0.1.0"), "NEWER");
  assert.equal(statusOf(null), "UNKNOWN");
  assert.equal(statusOf("local"), "UNKNOWN");
  assert.equal(normalizeHost("agy"), "antigravity");
  assert.equal(normalizeHost("cursor"), undefined);
});

test("finds plugin and skill installations per host without touching them", () => {
  const s = sandbox();
  try {
    const claudePlugin = join(s.home, ".claude", "plugins", "cache", "navsentry", "navsentry", "0.0.9");
    mkdirSync(join(claudePlugin, ".claude-plugin"), { recursive: true });
    writeFileSync(join(claudePlugin, ".claude-plugin", "plugin.json"), JSON.stringify({ name: "navsentry", version: "0.0.9" }));
    writeFileSync(join(s.home, ".claude", "plugins", "installed_plugins.json"), JSON.stringify({ version: 2, plugins: { "navsentry@navsentry": [{ scope: "user", installPath: claudePlugin, version: "0.0.9" }], "other@x": [{ scope: "user", installPath: "/x", version: "9.9.9" }] } }));
    const codex = join(s.home, ".codex", "plugins", "cache", "navsentry", "navsentry", "local", ".codex-plugin");
    mkdirSync(codex, { recursive: true });
    writeFileSync(join(codex, "plugin.json"), JSON.stringify({ name: "navsentry", version: TOOL_VERSION }));
    mkdirSync(join(s.home, ".gemini", "extensions", "navsentry"), { recursive: true });
    mkdirSync(join(s.project, ".claude", "skills", "navsentry"), { recursive: true });
    writeFileSync(join(s.project, ".claude", "skills", "navsentry", "SKILL.md"), skill("navsentry"));
    mkdirSync(join(s.home, ".gemini", "config", "plugins", "navsentry", ".antigravity-plugin"), { recursive: true });
    writeFileSync(join(s.home, ".gemini", "config", "plugins", "navsentry", ".antigravity-plugin", "plugin.json"), JSON.stringify({ name: "navsentry", version: "99.0.0" }));

    const found = findInstallations(["claude", "codex", "gemini", "antigravity"], s.home, s.project);
    const by = (host: string, kind: string) => found.filter((i) => i.host === host && i.kind === kind).map((i) => i.status);
    assert.deepEqual(by("claude", "plugin"), ["OUTDATED"]);
    assert.deepEqual(by("claude", "skill"), ["UNKNOWN"]);
    assert.deepEqual(by("codex", "plugin"), ["CURRENT"]);
    assert.deepEqual(by("gemini", "plugin"), ["UNKNOWN"]);
    assert.deepEqual(by("antigravity", "plugin"), ["NEWER"]);
  } finally { s.done(); }
});

test("skill update installs, then replaces with a backup outside the skills directory", () => {
  const s = sandbox();
  try {
    const first = planSkillUpdate("codex", "project", s.home, s.project);
    assert.ok(first.copies.every((c) => c.replaces === null));
    assert.equal(applySkillUpdate(first, s.backups), null);
    for (const k of SKILLS) assert.equal(skillVersion(join(s.project, ".agents", "skills", k, "SKILL.md")), TOOL_VERSION);

    writeFileSync(join(s.project, ".agents", "skills", "navsentry", "SKILL.md"), skill("navsentry", "0.0.1"));
    const second = planSkillUpdate("codex", "project", s.home, s.project);
    assert.equal(second.copies.find((c) => c.skill === "navsentry")?.replaces, "0.0.1");
    const backup = applySkillUpdate(second, s.backups);
    assert.ok(backup && existsSync(join(backup, "navsentry", "SKILL.md")));
    assert.equal(skillVersion(join(s.project, ".agents", "skills", "navsentry", "SKILL.md")), TOOL_VERSION);
  } finally { s.done(); }
});

test("skill update refuses foreign skills and the package itself", () => {
  const s = sandbox();
  try {
    mkdirSync(join(s.home, ".claude", "skills", "navsentry"), { recursive: true });
    writeFileSync(join(s.home, ".claude", "skills", "navsentry", "SKILL.md"), skill("someone-else"));
    assert.throws(() => planSkillUpdate("claude", "user", s.home, s.project), DoctorError);
    assert.throws(() => planSkillUpdate("codex", "project", s.home, process.cwd()), DoctorError);
  } finally { s.done(); }
});

test("launch check finds navsentry on PATH or gives an absolute MCP command", () => {
  const dir = mkdtempSync(join(tmpdir(), "navsentry-launch-"));
  try {
    const none = launchCheck(dir, process.platform, dir, process.execPath);
    assert.equal(none.status, "NOT_FOUND");
    assert.equal(none.onPath, null);
    assert.deepEqual(none.mcpCommand, { command: process.execPath, args: [join(dir, "dist", "src", "cli.js"), "mcp"] });
    assert.deepEqual(none.fallback, none.mcpCommand);
    writeFileSync(join(dir, process.platform === "win32" ? "navsentry.cmd" : "navsentry"), "");
    const found = launchCheck(dir, process.platform, dir, process.execPath);
    assert.equal(found.status, "OK", "a real file on PATH, outside node's folder, is found with the default file check");
    assert.deepEqual(found.mcpCommand, { command: "navsentry", args: ["mcp"] });
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

// Made-up paths only. `exists` stands in for the file system, so nothing is read or run.
const files = (...f: string[]) => (p: string) => f.includes(p);

test("launch check: a normal Windows install is OK, and the absolute fallback is still given", () => {
  const r = launchCheck("X:\\nodejs;X:\\roaming\\npm", "win32", "X:\\pkg", "X:\\nodejs\\node.exe", files("X:\\roaming\\npm\\navsentry.cmd"));
  assert.equal(r.status, "OK");
  assert.equal(r.onPath, "X:\\roaming\\npm\\navsentry.cmd");
  assert.equal(r.reason, null);
  assert.deepEqual(r.mcpCommand, { command: "navsentry", args: ["mcp"] });
  assert.deepEqual(r.fallback, { command: "X:\\nodejs\\node.exe", args: ["X:\\pkg\\dist\\src\\cli.js", "mcp"] });
});

test("launch check: a hit only in the running node's folder (version-manager launcher) is UNCONFIRMED, never OK", () => {
  // The launcher starts X:\vm\v22.0.0\node.exe and prepends that folder to PATH for the node process only.
  const node = "X:\\vm\\v22.0.0\\node.exe";
  const shim = "X:\\vm\\v22.0.0\\navsentry.cmd";
  const r = launchCheck("X:\\vm\\v22.0.0;X:\\vm\\launcher;X:\\system", "win32", "X:\\pkg", node, files(shim));
  assert.equal(r.status, "UNCONFIRMED");
  assert.equal(r.onPath, shim);
  assert.match(r.reason ?? "", /folder of the running node.*Cannot confirm/s);
  assert.deepEqual(r.mcpCommand, { command: node, args: ["X:\\pkg\\dist\\src\\cli.js", "mcp"] }, "recommends the absolute command");
  assert.deepEqual(r.fallback, r.mcpCommand);
  // Windows paths compare without case and trailing separators.
  assert.equal(launchCheck("x:\\VM\\V22.0.0\\", "win32", "X:\\pkg", node, files("x:\\VM\\V22.0.0\\navsentry.cmd")).status, "UNCONFIRMED");
  // The same shim also on a folder of the real PATH confirms it.
  const both = launchCheck("X:\\vm\\v22.0.0;X:\\roaming\\npm", "win32", "X:\\pkg", node, files(shim, "X:\\roaming\\npm\\navsentry.ps1"));
  assert.equal(both.status, "OK");
  assert.equal(both.onPath, "X:\\roaming\\npm\\navsentry.ps1");
});

test("launch check: POSIX paths, npm's node_modules/.bin and file names", () => {
  const r = launchCheck("/opt/node/bin:/usr/local/bin", "linux", "/srv/pkg", "/opt/node/bin/node", files("/usr/local/bin/navsentry"));
  assert.equal(r.status, "OK");
  assert.deepEqual(r.fallback, { command: "/opt/node/bin/node", args: ["/srv/pkg/dist/src/cli.js", "mcp"] });
  assert.equal(launchCheck("/opt/node/bin", "linux", "/srv/pkg", "/opt/node/bin/node", files("/opt/node/bin/navsentry")).status, "UNCONFIRMED");
  const npx = launchCheck("/srv/app/node_modules/.bin:/usr/bin", "linux", "/srv/pkg", "/usr/bin/node", files("/srv/app/node_modules/.bin/navsentry"));
  assert.equal(npx.status, "UNCONFIRMED");
  assert.match(npx.reason ?? "", /node_modules\/\.bin.*Cannot confirm/s);
  assert.equal(launchCheck("X:\\app\\node_modules\\.bin", "win32", "X:\\pkg", "X:\\nodejs\\node.exe", files("X:\\app\\node_modules\\.bin\\navsentry.cmd")).status, "UNCONFIRMED");
  assert.equal(launchCheck("/usr/local/bin", "linux", "/srv/pkg", "/opt/node/bin/node", files("/usr/local/bin/navsentry.cmd")).status, "NOT_FOUND", "linux needs a file named navsentry");
});
