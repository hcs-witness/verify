import { parseStrictRfc3339UtcOrNaN } from "./date.js";
import { assertValidNow } from "./input-validation.js";
import { NonJsonValueError } from "./jcs.js";
import { pushErrorOnce } from "./error-utils.js";
import { proofFingerprint } from "./fingerprint.js";
import { MAX_BUNDLE_MEMBERS } from "./schema.js";
import {
  verifyProof,
  type VerifyErrorCode,
  type VerifyOptions,
  type VerifyWarningCode,
} from "./verify.js";
import { verifyProofV5 } from "./verify-v5.js";
import { verifyProofV7 } from "./verify-v7.js";

export type BundleErrorCode =
  | "MEMBER_COUNT_MISMATCH"
  | "MEMBER_ORDER_MISMATCH"
  | "MEMBER_SHA256_MISMATCH"
  | "MEMBER_PROOF_INVALID"
  | "MEMBER_TENANT_MISMATCH"
  | "MEMBER_APPROVAL_MISMATCH"
  | "MEMBER_DECISION_MISMATCH"
  | "MEMBER_SUBJECT_MISMATCH"
  | "MEMBER_DUPLICATE_APPROVER"
  | "MEMBER_ORG_IDENTITY_MISSING"
  | "MEMBER_DUPLICATE_ORG_IDENTITY"
  | "MEMBER_ANCHOR_INVALID"
  | "MEMBER_EXPIRED_AT_ENVELOPE"
  | "APPROVER_DISTINCTNESS_INVALID"
  | "APPROVER_DISTINCTNESS_INCONSISTENT";

export interface BundleVerification {
  readonly valid: boolean;
  readonly errors: readonly BundleErrorCode[];
  /** Avertissements des preuves membres sans effet sur la validité
   *  (ex. attestation BrowserGuard sous clé auto-déclarée) — un
   *  bundle valide n'est jamais silencieux dans ce cas. */
  readonly warnings?: readonly VerifyWarningCode[];
}

interface BundleVerificationDetails extends BundleVerification {
  readonly memberProofErrors: readonly (readonly VerifyErrorCode[])[];
}

interface Memberish {
  proof_id?: unknown;
  tenant_id?: unknown;
  approval_id?: unknown;
  decision?: unknown;
  action?: unknown;
  subject_ref?: unknown;
  context_sha256?: unknown;
  display_sha256?: unknown;
  human_factor?: unknown;
  expires_at?: unknown;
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
  if (typeof member !== "object" || member === null || Array.isArray(member)) {
    return null;
  }
  try {
    return proofFingerprint(member);
  } catch (error) {
    if (error instanceof NonJsonValueError) return null;
    throw error;
  }
}

/**
 * Vérifie la chaîne de liaison entre une enveloppe v4 ou v6 et ses membres.
 * Depuis 2.4.2, cette liaison exige tenant_id, decision et approval_id :
 * tenant et approval doivent être identiques à ceux de l'enveloppe ou de
 * son entrée, et la décision des membres doit être cohérente avec celle
 * de l'enveloppe. Les ancres ne sont pas exigées des membres ; leur
 * validité éventuelle est contrôlée par verifyDocument.
 */
export function verifyBundleMembersDetailed(
  envelope: unknown,
  members: readonly unknown[],
  keyset: unknown,
  opts: VerifyOptions = {},
): BundleVerificationDetails {
  assertValidNow(opts.now, "verifyBundleMembersDetailed");
  const errors: BundleErrorCode[] = [];
  const memberProofErrors: (readonly VerifyErrorCode[])[] = [];
  const memberWarnings: VerifyWarningCode[] = [];
  const env = recordOrEmpty(envelope) as {
    v?: unknown;
    tenant_id?: unknown;
    decision?: unknown;
    action?: unknown;
    context_sha256?: unknown;
    display_sha256?: unknown;
    subject_refs?: unknown;
    approvals?: unknown;
    approver_distinctness?: unknown;
    issued_at?: unknown;
  };
  // Une enveloppe v6 n'admet que des membres v5 ou v7 (même génération
  // ES384 — v7 est v5 plus un champ optionnel), et une v4 que des v1-v3 :
  // les deux générations ont des clés distinctes et ne se mélangent pas.
  const verifyMember =
    env.v === 6
      ? (member: unknown, ks: unknown, o: VerifyOptions) =>
          recordOrEmpty(member).v === 7
            ? verifyProofV7(member, ks, o)
            : verifyProofV5(member, ks, o)
      : verifyProof;
  const memberList: readonly unknown[] = members;
  if (!Array.isArray(members)) {
    return {
      valid: false,
      errors: ["MEMBER_COUNT_MISMATCH"],
      memberProofErrors,
    };
  }
  const rawApprovals: unknown = env.approvals;
  const approvalsIsArray = Array.isArray(rawApprovals);
  const entries: readonly unknown[] = approvalsIsArray ? rawApprovals : [];
  if (
    members.length > MAX_BUNDLE_MEMBERS ||
    entries.length > MAX_BUNDLE_MEMBERS
  ) {
    return {
      valid: false,
      errors: ["MEMBER_COUNT_MISMATCH"],
      memberProofErrors,
    };
  }
  if (!approvalsIsArray) {
    pushErrorOnce(errors, "MEMBER_APPROVAL_MISMATCH");
  }
  if (members.length !== entries.length) {
    pushErrorOnce(errors, "MEMBER_COUNT_MISMATCH");
  }
  for (const rawEntry of entries) {
    if (recordOrEmpty(rawEntry).approval_id === undefined) {
      pushErrorOnce(errors, "MEMBER_APPROVAL_MISMATCH");
    }
  }
  const subjectRefs = Array.isArray(env.subject_refs) ? env.subject_refs : [];
  const seenSubjects = new Set<string>();
  const seenCredentials = new Set<string>();
  const seenOrgPseudonyms = new Set<string>();
  const distinctness = env.approver_distinctness;
  if (distinctness !== "credential" && distinctness !== "org_identity") {
    pushErrorOnce(errors, "APPROVER_DISTINCTNESS_INVALID");
  }
  let orgSeen = false;
  let orgMissingSeen = false;
  if (env.tenant_id === undefined) {
    pushErrorOnce(errors, "MEMBER_TENANT_MISMATCH");
  }
  if (env.decision === "approved") {
    if (
      members.some(
        (raw) => (recordOrEmpty(raw) as Memberish).decision !== "approved",
      )
    ) {
      pushErrorOnce(errors, "MEMBER_DECISION_MISMATCH");
    }
  } else if (env.decision === "denied") {
    if (
      !members.some(
        (raw) => (recordOrEmpty(raw) as Memberish).decision === "denied",
      )
    ) {
      pushErrorOnce(errors, "MEMBER_DECISION_MISMATCH");
    }
  } else {
    pushErrorOnce(errors, "MEMBER_DECISION_MISMATCH");
  }
  const n = Math.min(memberList.length, entries.length);
  for (let i = 0; i < n; i += 1) {
    const rawMember = memberList[i];
    const member = recordOrEmpty(rawMember) as Memberish;
    const entry = recordOrEmpty(entries[i]) as {
      approval_id?: unknown;
      proof_id?: unknown;
      sha256?: unknown;
    };
    if (member.tenant_id !== env.tenant_id) {
      pushErrorOnce(errors, "MEMBER_TENANT_MISMATCH");
    }
    if (
      entry.approval_id !== undefined &&
      member.approval_id !== entry.approval_id
    ) {
      pushErrorOnce(errors, "MEMBER_APPROVAL_MISMATCH");
    }
    const envelopeIssuedMs =
      typeof env.issued_at === "string"
        ? parseStrictRfc3339UtcOrNaN(env.issued_at)
        : Number.NaN;
    const memberExpiresMs =
      typeof member.expires_at === "string"
        ? parseStrictRfc3339UtcOrNaN(member.expires_at)
        : Number.NaN;
    if (
      Number.isNaN(envelopeIssuedMs) ||
      Number.isNaN(memberExpiresMs) ||
      memberExpiresMs < envelopeIssuedMs
    ) {
      pushErrorOnce(errors, "MEMBER_EXPIRED_AT_ENVELOPE");
    }
    if (member.proof_id !== entry.proof_id) {
      pushErrorOnce(errors, "MEMBER_ORDER_MISMATCH");
      continue;
    }
    if (fingerprintOrNull(rawMember) !== entry.sha256) {
      pushErrorOnce(errors, "MEMBER_SHA256_MISMATCH");
    }
    const result = verifyMember(rawMember, keyset, {
      ...(opts.now === undefined ? {} : { now: opts.now }),
      ...(opts.expectedKeysetSha256 === undefined
        ? {}
        : { expectedKeysetSha256: opts.expectedKeysetSha256 }),
      ...(opts.expectedAudiences === undefined
        ? {}
        : { expectedAudiences: opts.expectedAudiences }),
      ...(opts.additionalPresenceKeys === undefined
        ? {}
        : { additionalPresenceKeys: opts.additionalPresenceKeys }),
      ...(opts.requirePresenceAttestation === undefined
        ? {}
        : { requirePresenceAttestation: opts.requirePresenceAttestation }),
    });
    memberProofErrors.push(result.errors);
    for (const warning of result.warnings ?? []) {
      if (!memberWarnings.includes(warning)) memberWarnings.push(warning);
    }
    if (!result.valid) {
      pushErrorOnce(errors, "MEMBER_PROOF_INVALID");
    }
    if (
      member.action !== env.action ||
      member.context_sha256 !== env.context_sha256 ||
      member.display_sha256 !== env.display_sha256
    ) {
      pushErrorOnce(errors, "MEMBER_DECISION_MISMATCH");
    }
    if (
      typeof member.subject_ref !== "string" ||
      !subjectRefs.includes(member.subject_ref)
    ) {
      pushErrorOnce(errors, "MEMBER_SUBJECT_MISMATCH");
    } else if (seenSubjects.has(member.subject_ref)) {
      pushErrorOnce(errors, "MEMBER_DUPLICATE_APPROVER");
    } else {
      seenSubjects.add(member.subject_ref);
    }
    const cred = credentialOf(member);
    if (cred !== null) {
      if (seenCredentials.has(cred)) {
        pushErrorOnce(errors, "MEMBER_DUPLICATE_APPROVER");
      } else {
        seenCredentials.add(cred);
      }
    }
    // Le pseudonyme suffit : il dérive déjà du type de sujet et de
    // l'émetteur côté plateforme ; comparer tout le triplet serait moins strict.
    const orgPseudonym = orgPseudonymOf(member);
    if (orgPseudonym === null) {
      orgMissingSeen = true;
      if (distinctness === "org_identity") {
        pushErrorOnce(errors, "MEMBER_ORG_IDENTITY_MISSING");
      }
    } else {
      orgSeen = true;
      if (distinctness === "org_identity") {
        if (seenOrgPseudonyms.has(orgPseudonym)) {
          pushErrorOnce(errors, "MEMBER_DUPLICATE_ORG_IDENTITY");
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
    pushErrorOnce(errors, "APPROVER_DISTINCTNESS_INCONSISTENT");
  }
  if (
    distinctness === "org_identity" &&
    orgSeen &&
    orgMissingSeen &&
    members.length === entries.length
  ) {
    pushErrorOnce(errors, "APPROVER_DISTINCTNESS_INCONSISTENT");
  }
  return {
    valid: errors.length === 0,
    errors,
    memberProofErrors,
    ...(memberWarnings.length === 0 ? {} : { warnings: memberWarnings }),
  };
}

export function verifyBundleMembers(
  envelope: unknown,
  members: readonly unknown[],
  keyset: unknown,
  opts: VerifyOptions = {},
): BundleVerification {
  assertValidNow(opts.now, "verifyBundleMembers");
  const detailed = verifyBundleMembersDetailed(envelope, members, keyset, opts);
  return {
    valid: detailed.valid,
    errors: detailed.errors,
    ...(detailed.warnings === undefined ? {} : { warnings: detailed.warnings }),
  };
}
