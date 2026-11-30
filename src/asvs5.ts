/**
 * OWASP ASVS 5.0 requirement IDs per case (M4, SPEC-0.4.0 §5).
 *
 * Every ID below was matched by hand against the requirement text in the OWASP source at the pinned
 * commit, on the date given, and independently reviewed on the `reviewed` date. Only while `status` is
 * `reviewed` does `asvs5Mapping` put the IDs into run.json finding mappings, the reports and SARIF;
 * otherwise they appear only in the generated catalog docs. The chapter-level `asvs5Chapter` mapping
 * in catalog.ts is unchanged. Only IDs are stored here, not requirement text.
 */
export const ASVS5_SOURCE = {
  standard: "OWASP Application Security Verification Standard",
  version: "5.0.0",
  repository: "https://github.com/OWASP/ASVS",
  ref: "v5.0.0_release",
  commit: "5cf9b032440be53ce345ab3c130fda46ba1ce7a2",
  path: "5.0/en/",
  checked: "2026-11-12",
  reviewed: "2026-11-20",
  status: "reviewed" as "pending-independent-review" | "reviewed",
};

/** Every requirement ID in the pinned source (345, including V10 and V17), used to reject typos. */
export const ASVS5_IDS: ReadonlySet<string> = new Set([
  "1.1.1", "1.1.2", "1.2.1", "1.2.2", "1.2.3", "1.2.4", "1.2.5", "1.2.6", "1.2.7", "1.2.8", "1.2.9", "1.2.10",
  "1.3.1", "1.3.2", "1.3.3", "1.3.4", "1.3.5", "1.3.6", "1.3.7", "1.3.8", "1.3.9", "1.3.10", "1.3.11", "1.3.12",
  "1.4.1", "1.4.2", "1.4.3", "1.5.1", "1.5.2", "1.5.3", "2.1.1", "2.1.2", "2.1.3", "2.2.1", "2.2.2", "2.2.3",
  "2.3.1", "2.3.2", "2.3.3", "2.3.4", "2.3.5", "2.4.1", "2.4.2", "3.1.1", "3.2.1", "3.2.2", "3.2.3", "3.3.1",
  "3.3.2", "3.3.3", "3.3.4", "3.3.5", "3.4.1", "3.4.2", "3.4.3", "3.4.4", "3.4.5", "3.4.6", "3.4.7", "3.4.8",
  "3.5.1", "3.5.2", "3.5.3", "3.5.4", "3.5.5", "3.5.6", "3.5.7", "3.5.8", "3.6.1", "3.7.1", "3.7.2", "3.7.3",
  "3.7.4", "3.7.5", "4.1.1", "4.1.2", "4.1.3", "4.1.4", "4.1.5", "4.2.1", "4.2.2", "4.2.3", "4.2.4", "4.2.5",
  "4.3.1", "4.3.2", "4.4.1", "4.4.2", "4.4.3", "4.4.4", "5.1.1", "5.2.1", "5.2.2", "5.2.3", "5.2.4", "5.2.5",
  "5.2.6", "5.3.1", "5.3.2", "5.3.3", "5.4.1", "5.4.2", "5.4.3", "6.1.1", "6.1.2", "6.1.3", "6.2.1", "6.2.2",
  "6.2.3", "6.2.4", "6.2.5", "6.2.6", "6.2.7", "6.2.8", "6.2.9", "6.2.10", "6.2.11", "6.2.12", "6.3.1", "6.3.2",
  "6.3.3", "6.3.4", "6.3.5", "6.3.6", "6.3.7", "6.3.8", "6.4.1", "6.4.2", "6.4.3", "6.4.4", "6.4.5", "6.4.6",
  "6.5.1", "6.5.2", "6.5.3", "6.5.4", "6.5.5", "6.5.6", "6.5.7", "6.5.8", "6.6.1", "6.6.2", "6.6.3", "6.6.4",
  "6.7.1", "6.7.2", "6.8.1", "6.8.2", "6.8.3", "6.8.4", "7.1.1", "7.1.2", "7.1.3", "7.2.1", "7.2.2", "7.2.3",
  "7.2.4", "7.3.1", "7.3.2", "7.4.1", "7.4.2", "7.4.3", "7.4.4", "7.4.5", "7.5.1", "7.5.2", "7.5.3", "7.6.1",
  "7.6.2", "8.1.1", "8.1.2", "8.1.3", "8.1.4", "8.2.1", "8.2.2", "8.2.3", "8.2.4", "8.3.1", "8.3.2", "8.3.3",
  "8.4.1", "8.4.2", "9.1.1", "9.1.2", "9.1.3", "9.2.1", "9.2.2", "9.2.3", "9.2.4", "11.1.1", "11.1.2", "11.1.3",
  "11.1.4", "11.2.1", "11.2.2", "11.2.3", "11.2.4", "11.2.5", "11.3.1", "11.3.2", "11.3.3", "11.3.4", "11.3.5", "11.4.1",
  "11.4.2", "11.4.3", "11.4.4", "11.5.1", "11.5.2", "11.6.1", "11.6.2", "11.7.1", "11.7.2", "12.1.1", "12.1.2", "12.1.3",
  "12.1.4", "12.1.5", "12.2.1", "12.2.2", "12.3.1", "12.3.2", "12.3.3", "12.3.4", "12.3.5", "13.1.1", "13.1.2", "13.1.3",
  "13.1.4", "13.2.1", "13.2.2", "13.2.3", "13.2.4", "13.2.5", "13.2.6", "13.3.1", "13.3.2", "13.3.3", "13.3.4", "13.4.1",
  "13.4.2", "13.4.3", "13.4.4", "13.4.5", "13.4.6", "13.4.7", "14.1.1", "14.1.2", "14.2.1", "14.2.2", "14.2.3", "14.2.4",
  "14.2.5", "14.2.6", "14.2.7", "14.2.8", "14.3.1", "14.3.2", "14.3.3", "15.1.1", "15.1.2", "15.1.3", "15.1.4", "15.1.5",
  "15.2.1", "15.2.2", "15.2.3", "15.2.4", "15.2.5", "15.3.1", "15.3.2", "15.3.3", "15.3.4", "15.3.5", "15.3.6", "15.3.7",
  "15.4.1", "15.4.2", "15.4.3", "15.4.4", "16.1.1", "16.2.1", "16.2.2", "16.2.3", "16.2.4", "16.2.5", "16.3.1", "16.3.2",
  "10.1.1", "10.1.2", "10.2.1", "10.2.2", "10.2.3", "10.3.1", "10.3.2", "10.3.3", "10.3.4", "10.3.5", "10.4.1", "10.4.2", "10.4.3", "10.4.4", "10.4.5", "10.4.6", "10.4.7", "10.4.8", "10.4.9", "10.4.10", "10.4.11", "10.4.12",
  "10.4.13", "10.4.14", "10.4.15", "10.4.16", "10.5.1", "10.5.2", "10.5.3", "10.5.4", "10.5.5", "10.6.1", "10.6.2", "10.7.1", "10.7.2", "10.7.3",
  "17.1.1", "17.1.2", "17.2.1", "17.2.2", "17.2.3", "17.2.4", "17.2.5", "17.2.6", "17.2.7", "17.2.8", "17.3.1", "17.3.2",
  "16.3.3", "16.3.4", "16.4.1", "16.4.2", "16.4.3", "16.5.1", "16.5.2", "16.5.3", "16.5.4"]);

/**
 * Case → requirement IDs. A case with an empty list has no ASVS 5.0 requirement that states its defect
 * directly; the reason is in ASVS5_NO_REQUIREMENT. Cases not listed (infrastructure) are outside ASVS.
 */
export const ASVS5_REQUIREMENTS: Record<string, string[]> = {
  "NSC-CONF-001": ["3.4.1"],
  "NSC-CONF-002": ["3.4.3"],
  "NSC-CONF-003": ["3.4.6"],
  "NSC-CONF-004": ["3.4.4", "4.1.1"],
  "NSC-CONF-005": ["13.4.2"],
  "NSC-CONF-006": ["4.1.4", "13.4.4"],
  "NSC-CONF-007": ["14.2.2", "14.3.2"],
  "NSC-CONF-008": ["4.2.1", "4.2.2", "4.2.3"],
  "NSC-CONF-009": ["13.4.1", "13.4.7"],
  "NSC-INFO-001": ["13.4.6"],
  "NSC-INFO-003": [],
  "NSC-INFO-004": ["14.2.6"],
  "NSC-INFO-006": [],
  "NSC-INFO-007": ["13.3.1"],
  "NSC-INFO-008": ["13.4.7", "15.2.3"],
  "NSC-ERR-001": ["16.5.1", "16.5.4"],
  "NSC-ERR-002": ["15.2.2"],
  "NSC-PRIV-001": ["14.2.6", "15.3.1"],
  "NSC-PRIV-002": ["14.2.1"],
  "NSC-SESS-001": ["3.3.1"],
  "NSC-SESS-002": ["3.3.4"],
  "NSC-SESS-003": ["3.3.2"],
  "NSC-SESS-004": ["9.1.1", "9.1.2", "9.2.1", "9.2.3"],
  "NSC-CRYPT-001": ["12.1.1"],
  "NSC-CRYPT-002": ["12.1.2", "11.6.2"],
  "NSC-CRYPT-003": ["11.6.1", "12.2.2"],
  "NSC-CRYPT-004": [],
  "NSC-CRYPT-005": ["13.3.1"],
  "NSC-CRYPT-006": ["12.2.1", "4.1.2"],
  "NSC-AC-001": ["13.4.2", "13.4.5", "6.3.4"],
  "NSC-AC-002": ["8.2.1", "8.3.1"],
  "NSC-AC-003": ["8.2.2"],
  "NSC-AC-004": ["3.4.2"],
  "NSC-AC-005": ["1.3.6", "13.2.5"],
  "NSC-AC-006": ["3.5.1", "3.5.3"],
  "NSC-AC-007": ["8.2.1"],
  "NSC-AC-008": ["3.7.2"],
  "NSC-AUTH-001": ["13.3.1"],
  "NSC-AUTH-002": ["7.4.1"],
  "NSC-INJ-001": ["1.2.4"],
  "NSC-INJ-002": ["1.3.2", "1.3.7"],
  "NSC-INJ-003": ["1.2.6"],
  "NSC-INJ-004": ["1.2.1", "1.2.3", "3.2.2"],
  "NSC-INJ-005": ["1.2.1", "4.1.3", "4.2.4", "4.2.5"],
  "NSC-INJ-006": ["5.3.2"],
  "NSC-SUPPLY-001": ["15.2.1"],
  "NSC-SUPPLY-002": ["15.2.1"],
  "NSC-LOG-001": ["16.3.1", "16.3.2", "16.3.3"],
  "NSC-BIZ-001": ["2.3.1", "2.3.2"],
};

export const ASVS5_NO_REQUIREMENT: Record<string, string> = {
  "NSC-INFO-003": "ASVS 5.0 has no requirement on internal IP addresses in responses; 13.4.6 covers component versions only",
  "NSC-INFO-006": "ASVS 5.0 covers server-side logs (V16) and browser storage (14.3.3), not the browser console",
  "NSC-CRYPT-004": "Public key pinning is deprecated and ASVS 5.0 does not require it",
};

/** Reason given for cases the catalog maps to no ASVS chapter (infrastructure and NSC-INFO-005). */
export const ASVS5_OUTSIDE = "Outside ASVS 5.0: the catalog maps no ASVS chapter to this case";

/**
 * OWASP's recommended reference form, `v<version>-<chapter>.<section>.<requirement>` (ASVS 5.0
 * "How to Reference ASVS Requirements", 0x03-What-is-the-ASVS.md at the pinned commit).
 */
export const asvs5Ref = (id: string): string => `v${ASVS5_SOURCE.version}-${id}`;

/** Requirement-level mapping as it appears in run.json (`RuleMappings`), the reports and SARIF. */
export interface Asvs5Mapping {
  asvs5Requirements: string[];
  /** Present exactly when `asvs5Requirements` is empty. */
  asvs5NoRequirementReason?: string;
}

/** The case's ASVS 5.0 requirement references, or an empty list with its reason, whatever the review status. */
export function asvs5Entry(caseId: string): Asvs5Mapping {
  const reqs = ASVS5_REQUIREMENTS[caseId];
  if (reqs === undefined) return { asvs5Requirements: [], asvs5NoRequirementReason: ASVS5_OUTSIDE };
  if (reqs.length) return { asvs5Requirements: reqs.map(asvs5Ref) };
  const reason = ASVS5_NO_REQUIREMENT[caseId];
  if (!reason) throw new Error(`${caseId}: empty ASVS 5.0 mapping without a reason`);
  return { asvs5Requirements: [], asvs5NoRequirementReason: reason };
}

/**
 * What run.json findings, the reports and SARIF carry: `asvs5Entry` once the IDs are independently reviewed
 * (SPEC-0.4.0 §5), otherwise `{}` (no requirement-level mapping at all).
 */
export function asvs5Mapping(caseId: string): Partial<Asvs5Mapping> {
  return ASVS5_SOURCE.status === "reviewed" ? asvs5Entry(caseId) : {};
}
