/**
 * GATE-09 helpers (maintainer gate only; not part of the published package).
 *
 * Claude Code keeps each parallel session in a linked git worktree at `.claude/worktrees/<name>/`,
 * inside the checkout. Another session building or editing there while the gate runs is not a test
 * leftover, so those worktrees are left out of the before/after comparison. Only they are: a
 * directory is left out when it is a direct child of `.claude/worktrees/`, a plain directory (not a
 * link or junction), and its `.git` entry is a regular file starting with `gitdir:` (what
 * `git worktree add` writes). Everything else is still compared, including other files and
 * directories under `.claude/worktrees/` and a `.git` file anywhere else in the tree.
 */
import { lstatSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { snapshot, type Snapshot } from "../src/workspace.js";

export const WORKTREE_PARENT = ".claude/worktrees";
/** Names are passed on as ignore globs; anything unusual stays in the comparison (fails closed). */
const PLAIN_NAME = /^[A-Za-z0-9._-]+$/;

const plainDir = (p: string) => {
  const st = lstatSync(p, { throwIfNoEntry: false });
  return !!st && st.isDirectory() && !st.isSymbolicLink();
};

/** True when `dir` is a plain directory whose `.git` is a small regular file that starts with `gitdir:`. */
export function isLinkedWorktree(dir: string): boolean {
  if (!plainDir(dir)) return false;
  const gitPath = join(dir, ".git");
  const st = lstatSync(gitPath, { throwIfNoEntry: false });
  if (!st || !st.isFile() || st.size > 4096) return false;
  try { return /^gitdir: \S/.test(readFileSync(gitPath, "utf8")); } catch { return false; }
}

/** Linked worktrees directly under `.claude/worktrees/`, as sorted "/"-separated paths relative to `root`. */
export function nestedWorktrees(root: string): string[] {
  const parts = WORKTREE_PARENT.split("/");
  // A linked parent is recorded as a link and never walked by snapshot(), so there is nothing to leave out.
  for (let i = 1; i <= parts.length; i++) if (!plainDir(join(root, ...parts.slice(0, i)))) return [];
  const base = join(root, ...parts);
  let names: string[];
  try { names = readdirSync(base); } catch { return []; }
  return names.filter((n) => PLAIN_NAME.test(n) && isLinkedWorktree(join(base, n))).map((n) => `${WORKTREE_PARENT}/${n}`).sort();
}

export interface HygieneSnapshot { fs: Snapshot; worktrees: string[] }

/**
 * Filesystem snapshot without nested worktrees. Pass the "before" worktrees as `known` for the
 * "after" snapshot, so a worktree removed during the tests is left out of both sides as well.
 */
export function hygieneSnapshot(root: string, ignore: string[], known: string[] = []): HygieneSnapshot {
  const worktrees = [...new Set([...known, ...nestedWorktrees(root)])].sort();
  return { fs: snapshot(root, [...ignore, ...worktrees]), worktrees };
}

/** Drops `git status --porcelain=v1 -z` records for paths inside the given worktrees (git lists each as one untracked entry). */
export function withoutWorktrees(status: string, worktrees: string[]): string {
  const tokens = status.split("\0");
  const kept: string[] = [];
  for (let i = 0; i < tokens.length; i++) {
    const rec = tokens[i]!;
    if (!rec) continue;
    const xy = rec.slice(0, 2);
    // Renames and copies carry the source path as the next token.
    const from = /[RC]/.test(xy) ? tokens[++i] : undefined;
    const path = rec.slice(3);
    if (worktrees.some((w) => path === w || path.startsWith(`${w}/`))) continue;
    kept.push(from === undefined ? rec : `${rec}\0${from}`);
  }
  return kept.join("\0");
}
