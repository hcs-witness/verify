import { NonJsonValueError } from "./jcs.js";
import { proofFingerprint } from "./fingerprint.js";
import {
  verifyProof,
  type VerifyErrorCode,
  type VerifyOptions,
} from "./verify.js";

export type BundleErrorCode =
  | "MEMBER_COUNT_MISMATCH"
  | "MEMBER_ORDER_MISMATCH"
  | "MEMBER_SHA256_MISMATCH"
  | "MEMBER_PROOF_INVALID"
  | "MEMBER_DECISION_MISMATCH"
  | "MEMBER_SUBJECT_MISMATCH"
  | "MEMBER_DUPLICATE_APPROVER"
  | "MEMBER_ORG_IDENTITY_MISSING"
  | "MEMBER_DUPLICATE_ORG_IDENTITY"
  | "MEMBER_ANCHOR_INVALID"
  | "APPROVER_DISTINCTNESS_INVALID"
  | "APPROVER_DISTINCTNESS_INCONSISTENT";

export interface BundleVerification {
  readonly valid: boolean;
  readonly errors: readonly BundleErrorCode[];
}

interface BundleVerificationDetails extends BundleVerification {
  readonly memberProofErrors: readonly (readonly VerifyErrorCode[])[];
}

interface Memberish {
  proof_id?: unknown;
  action?: unknown;
  subject_ref?: unknown;
  context_sha256?: unknown;
  display_sha256?: unknown;
  human_factor?: unknown;
}

function recordOrEmpty(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function humanFactor(member: Memberish): Record<string, unknown> | null {
  const hf = member.human_factor;
  return typeof hf === "object" && hf !== null && !Array.isArray(hf)
    ? (hf as Record<string, unknown>)
    : null;
}

function credentialOf(member: Memberish): string | null {
  const cred = humanFactor(member)?.credential_id_sha256;
  return typeof cred === "string" ? cred : null;
}

function orgPseudonymOf(member: Memberish): string | null {
  const org = humanFactor(member)?.org_identity;
  if (typeof org !== "object" || org === null || Array.isArray(org)) {
    return null;
  }
  const pseudonym = (org as Record<string, unknown>).pseudonym;
  return typeof pseudonym === "string" && pseudonym.length > 0
    ? pseudonym
    : null;
}

function fingerprintOrNull(member: unknown): string | null {
  try {
    return proofFingerprint(member);
  } catch (error) {
    if (error instanceof NonJsonValueError) return null;
    throw error;
  }
}

/**
 * Vérifie la chaîne de liaison entre une enveloppe v4 et ses membres.
 * Les ancres ne sont pas exigées des membres ; leur validité éventuelle
 * est contrôlée par verifyDocument. Mêmes règles que la plateforme.
 */
export function verifyBundleMembersDetailed(
  envelope: unknown,
  members: readonly unknown[],
  keyset: unknown,
  opts: VerifyOptions = {},
): BundleVerificationDetails {
  const errors: BundleErrorCode[] = [];
  const memberProofErrors: (readonly VerifyErrorCode[])[] = [];
  const env = recordOrEmpty(envelope) as {
    action?: unknown;
    context_sha256?: unknown;
    display_sha256?: unknown;
    subject_refs?: unknown;
    approvals?: unknown;
    approver_distinctness?: unknown;
  };
  const entries = Array.isArray(env.approvals) ? env.approvals : [];
  if (members.length !== entries.length) {
    errors.push("MEMBER_COUNT_MISMATCH");
  }
  const subjectRefs = Array.isArray(env.subject_refs) ? env.subject_refs : [];
  const seenSubjects = new Set<string>();
  const seenCredentials = new Set<string>();
  const seenOrgPseudonyms = new Set<string>();
  const distinctness = env.approver_distinctness;
  if (distinctness !== "credential" && distinctness !== "org_identity") {
    errors.push("APPROVER_DISTINCTNESS_INVALID");
  }
  let orgSeen = false;
  let orgMissingSeen = false;
  const n = Math.min(members.length, entries.length);
  for (let i = 0; i < n; i += 1) {
    const rawMember = members[i];
    const member = recordOrEmpty(rawMember) as Memberish;
    const entry = recordOrEmpty(entries[i]) as {
      approval_id?: unknown;
      proof_id?: unknown;
      sha256?: unknown;
    };
    if (member.proof_id !== entry.proof_id) {
      errors.push("MEMBER_ORDER_MISMATCH");
      continue;
    }
    if (fingerprintOrNull(rawMember) !== entry.sha256) {
      errors.push("MEMBER_SHA256_MISMATCH");
    }
    const result = verifyProof(rawMember, keyset, {
      ...(opts.now === undefined ? {} : { now: opts.now }),
      ...(opts.expectedKeysetSha256 === undefined
        ? {}
        : { expectedKeysetSha256: opts.expectedKeysetSha256 }),
    });
    memberProofErrors.push(result.errors);
    if (!result.valid) {
      errors.push("MEMBER_PROOF_INVALID");
    }
    if (
      member.action !== env.action ||
      member.context_sha256 !== env.context_sha256 ||
      member.display_sha256 !== env.display_sha256
    ) {
      errors.push("MEMBER_DECISION_MISMATCH");
    }
    if (
      typeof member.subject_ref !== "string" ||
      !subjectRefs.includes(member.subject_ref)
    ) {
      errors.push("MEMBER_SUBJECT_MISMATCH");
    } else if (seenSubjects.has(member.subject_ref)) {
      errors.push("MEMBER_DUPLICATE_APPROVER");
    } else {
      seenSubjects.add(member.subject_ref);
    }
    const cred = credentialOf(member);
    if (cred !== null) {
      if (seenCredentials.has(cred)) {
        errors.push("MEMBER_DUPLICATE_APPROVER");
      } else {
        seenCredentials.add(cred);
      }
    }
    const orgPseudonym = orgPseudonymOf(member);
    if (orgPseudonym === null) {
      orgMissingSeen = true;
      if (distinctness === "org_identity") {
        errors.push("MEMBER_ORG_IDENTITY_MISSING");
      }
    } else {
      orgSeen = true;
      if (distinctness === "org_identity") {
        if (seenOrgPseudonyms.has(orgPseudonym)) {
          errors.push("MEMBER_DUPLICATE_ORG_IDENTITY");
        } else {
          seenOrgPseudonyms.add(orgPseudonym);
        }
      }
    }
  }
  if (
    distinctness === "credential" &&
    orgSeen &&
    members.length === entries.length
  ) {
    errors.push("APPROVER_DISTINCTNESS_INCONSISTENT");
  }
  if (
    distinctness === "org_identity" &&
    orgSeen &&
    orgMissingSeen &&
    members.length === entries.length
  ) {
    errors.push("APPROVER_DISTINCTNESS_INCONSISTENT");
  }
  return {
    valid: errors.length === 0,
    errors,
    memberProofErrors,
  };
}

export function verifyBundleMembers(
  envelope: unknown,
  members: readonly unknown[],
  keyset: unknown,
  opts: VerifyOptions = {},
): BundleVerification {
  const detailed = verifyBundleMembersDetailed(envelope, members, keyset, opts);
  return { valid: detailed.valid, errors: detailed.errors };
}
