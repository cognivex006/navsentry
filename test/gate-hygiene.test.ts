/** GATE-09: nested Claude Code worktrees are left out of the hygiene comparison; changes in the checkout still FAIL. */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { diffSnapshots } from "../src/workspace.js";
import { hygieneSnapshot, isLinkedWorktree, nestedWorktrees, withoutWorktrees } from "../scripts/gate-hygiene.js";

const WT = ".claude/worktrees";

/** A fake checkout under the OS temp dir with one linked worktree, as `git worktree add` lays it out. */
function checkout(): string {
  const root = mkdtempSync(join(tmpdir(), "navsentry-g9-"));
  writeFileSync(join(root, "a.txt"), "1");
  mkdirSync(join(root, ".claude"));
  writeFileSync(join(root, ".claude", "settings.json"), "{}");
  addWorktree(root, "busy-session-1a2b3c");
  return root;
}

function addWorktree(root: string, name: string, gitFile = `gitdir: ${root}/.git/worktrees/${name}\n`): string {
  const dir = join(root, WT, name);
  mkdirSync(join(dir, "src"), { recursive: true });
  writeFileSync(join(dir, ".git"), gitFile);
  writeFileSync(join(dir, "src", "x.ts"), "export {};\n");
  return dir;
}

const diff = (root: string, before: ReturnType<typeof hygieneSnapshot>) => diffSnapshots(before.fs, hygieneSnapshot(root, ["dist/**"], before.worktrees).fs);

test("a build or edit inside a nested worktree is not reported", () => {
  const root = checkout();
  try {
    const before = hygieneSnapshot(root, ["dist/**"]);
    assert.deepEqual(before.worktrees, [`${WT}/busy-session-1a2b3c`]);
    const wt = join(root, WT, "busy-session-1a2b3c");
    writeFileSync(join(wt, "src", "x.ts"), "export const changed = true;\n");
    mkdirSync(join(wt, "dist", "test"), { recursive: true });
    writeFileSync(join(wt, "dist", "test", "x.test.js"), "built");
    mkdirSync(join(wt, "node_modules"));
    writeFileSync(join(wt, "node_modules", "dep.js"), "x");
    assert.deepEqual(diff(root, before), { created: [], modified: [], deleted: [] });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("a leftover or change in the checkout itself is still reported", () => {
  const root = checkout();
  try {
    const before = hygieneSnapshot(root, ["dist/**"]);
    writeFileSync(join(root, "a.txt"), "22");
    writeFileSync(join(root, "tmp-helper.cjs"), "x");
    writeFileSync(join(root, ".claude", "settings.json"), "{\"changed\":1}");
    writeFileSync(join(root, WT, "busy-session-1a2b3c", "src", "x.ts"), "edited by the other session");
    assert.deepEqual(diff(root, before), { created: ["tmp-helper.cjs"], modified: [".claude/settings.json", "a.txt"], deleted: [] });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("only linked worktrees directly under .claude/worktrees are left out", () => {
  const root = checkout();
  try {
    mkdirSync(join(root, WT, "plain-dir", "src"), { recursive: true });               // no .git
    addWorktree(root, "not-a-gitfile", "this is not a gitfile\n");                     // .git without gitdir:
    mkdirSync(join(root, WT, "full-clone", ".git"), { recursive: true });              // .git directory, not a linked worktree
    addWorktree(root, "odd name");                                                     // outside the plain-name allowlist: fails closed
    mkdirSync(join(root, "src"));
    writeFileSync(join(root, "src", ".git"), "gitdir: /elsewhere/.git/worktrees/src\n"); // gitfile outside .claude/worktrees
    assert.equal(isLinkedWorktree(join(root, "src")), true, "it is a gitfile, but not where Claude Code keeps worktrees");
    const before = hygieneSnapshot(root, []);
    assert.deepEqual(before.worktrees, [`${WT}/busy-session-1a2b3c`]);
    writeFileSync(join(root, WT, "stray.txt"), "x");
    writeFileSync(join(root, WT, "plain-dir", "src", "a.ts"), "x");
    writeFileSync(join(root, WT, "not-a-gitfile", "src", "x.ts"), "changed");
    writeFileSync(join(root, WT, "full-clone", "README"), "x");
    writeFileSync(join(root, WT, "odd name", "src", "x.ts"), "changed");
    writeFileSync(join(root, "src", "leftover.ts"), "x");
    const d = diffSnapshots(before.fs, hygieneSnapshot(root, [], before.worktrees).fs);
    assert.deepEqual(d.created, [`${WT}/full-clone/README`, `${WT}/plain-dir/src/a.ts`, `${WT}/stray.txt`, "src/leftover.ts"]);
    assert.deepEqual(d.modified, [`${WT}/not-a-gitfile/src/x.ts`, `${WT}/odd name/src/x.ts`]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("a linked .claude/worktrees or a linked worktree directory is never treated as a worktree", () => {
  const root = checkout();
  const outside = mkdtempSync(join(tmpdir(), "navsentry-g9-out-"));
  try {
    writeFileSync(join(outside, ".git"), "gitdir: /elsewhere/.git/worktrees/x\n");
    symlinkSync(outside, join(root, WT, "linked"), "junction");
    assert.equal(isLinkedWorktree(join(root, WT, "linked")), false);
    assert.deepEqual(nestedWorktrees(root), [`${WT}/busy-session-1a2b3c`]);
    const root2 = mkdtempSync(join(tmpdir(), "navsentry-g9-"));
    try {
      mkdirSync(join(root2, ".claude"));
      symlinkSync(join(root, WT), join(root2, WT), "junction");
      assert.deepEqual(nestedWorktrees(root2), [], "snapshot() records a link and never walks it, so nothing is left out");
    } finally {
      rmSync(root2, { recursive: true, force: true });
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }
});

test("a worktree added or removed by another session during the tests is not reported", () => {
  const root = checkout();
  try {
    const before = hygieneSnapshot(root, []);
    rmSync(join(root, WT, "busy-session-1a2b3c"), { recursive: true, force: true });
    addWorktree(root, "new-session-4d5e6f");
    const after = hygieneSnapshot(root, [], before.worktrees);
    assert.deepEqual(after.worktrees, [`${WT}/busy-session-1a2b3c`, `${WT}/new-session-4d5e6f`]);
    assert.deepEqual(diffSnapshots(before.fs, after.fs), { created: [], modified: [], deleted: [] });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("git status records for nested worktrees are dropped and every other record is kept", () => {
  const wts = [`${WT}/busy-session-1a2b3c`];
  const before = ["?? .claude/worktrees/busy-session-1a2b3c/", " M src/a.ts", "R  b.ts", "old-b.ts", "!! .navsentry/", ""].join("\0");
  const after = ["?? .claude/worktrees/new-session-4d5e6f/", " M src/a.ts", "R  b.ts", "old-b.ts", "!! .navsentry/", ""].join("\0");
  assert.equal(withoutWorktrees(before, wts), [" M src/a.ts", "R  b.ts", "old-b.ts", "!! .navsentry/"].join("\0"));
  const all = [...wts, `${WT}/new-session-4d5e6f`];
  assert.equal(withoutWorktrees(before, all), withoutWorktrees(after, all));
  assert.notEqual(withoutWorktrees(before, all), withoutWorktrees(before.replace(" M src/a.ts", "MM src/a.ts"), all), "a change in the checkout still differs");
  assert.equal(withoutWorktrees("?? .claude/worktrees/busy-session-1a2b3c-notes.md\0", wts), "?? .claude/worktrees/busy-session-1a2b3c-notes.md", "a sibling path with the same prefix is kept");
});
