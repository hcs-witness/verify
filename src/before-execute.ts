import type { Sha256Reference } from "./binding.js";
import { parseStrictRfc3339UtcOrNaN } from "./date.js";
import { assertValidNow } from "./input-validation.js";
import {
  verifyDocument,
  type DocumentErrorCode,
  type VerificationReport,
} from "./document.js";
import {
  isProof,
  isWitnessBundle,
  type Proof,
  type ProofV4,
} from "./schema.js";
import {
  isProofV5,
  isWitnessBundleV2,
  type ProofV5,
  type ProofV6,
} from "./schema-v5.js";
import { isProofV7, type ProofV7 } from "./schema-v7.js";
import type { PinnedPresenceKey } from "./presence-keys.js";
import { assertValidPresenceVerifyOptions } from "./verify-v7.js";

export type GateCode =
  | DocumentErrorCode
  | "NOT_APPROVED"
  | "TENANT_MISMATCH"
  | "QUORUM_NOT_MET"
  | "ENVELOPE_ONLY"
  | "MEMBER_NOT_APPROVED"
  | "ORG_IDENTITY_REQUIRED"
  | "PROOF_TOO_OLD"
  | "ISSUED_IN_FUTURE"
  | "ALREADY_USED"
  | "REPLAY_GUARD_ERROR"
  | "BROWSERGUARD_SELF_DECLARED_KEY";

export interface ReplayGuard {
  consumeOnce(keys: readonly string[], retainUntil: Date): Promise<boolean>;
}

export interface VerifyBeforeExecuteExpect {
  readonly tenantId: string;
  readonly action: string;
  readonly context: Record<string, unknown> | Sha256Reference;
  readonly displayText: string | Sha256Reference;
  readonly requiredApprovals: number;
  readonly maxAgeSeconds: number;
  readonly requireOrgIdentity?: boolean;
}

export interface VerifyBeforeExecuteOptions {
  readonly keyset: unknown;
  readonly expectedKeysetSha256: string;
  readonly replay: ReplayGuard;
  readonly now?: Date;
  readonly clockSkewSeconds?: number;
  /** Audiences admises pour l'attestation BrowserGuard d'une preuve
   *  v7, transmises telles quelles à verifyDocument. Par défaut
   *  l'audience du service Witness public. À passer pour une instance
   *  Witness autre que la publique. */
  readonly expectedAudiences?: readonly string[];
  /** Par défaut une attestation BrowserGuard signée par une clé absente
   *  de la liste épinglée fait REFUSER l'exécution : la clé figée dans
   *  la preuve n'est alors qu'une auto-déclaration, inacceptable au
   *  moment d'exécuter une action. Passer true pour n'en faire qu'un
   *  avertissement (le rapport le porte toujours). */
  readonly allowSelfDeclaredPresenceKey?: boolean;
  /** Clés HCS Presence reconnues en plus de la liste épinglée,
   *  transmises telles quelles à verifyDocument, pour reconnaître
   *  une clé nouvelle avant qu'une version du vérificateur l'épingle.
   *  Même format et mêmes gardes que les entrées épinglées. */
  readonly additionalPresenceKeys?: readonly PinnedPresenceKey[];
  /** Exigence d'une attestation BrowserGuard, transmise telle quelle
   *  à verifyDocument : à true, une preuve sans bloc
   *  browserguard_presence est refusée (v7 sans bloc, v1 à v6 qui ne
   *  peuvent pas en porter). Booléen strict, false par défaut. */
  readonly requirePresenceAttestation?: boolean;
}

export type VerifyBeforeExecuteResult =
  | {
      readonly allow: true;
      readonly proof_id: string;
      readonly approval_ids: string[];
      readonly issued_at: string;
      /** Avertissements du rapport de vérification : jamais un ALLOW
       *  silencieux quand la preuve en porte (ex. attestation sous clé
       *  auto-déclarée acceptée par option). Vide sinon. */
      readonly warnings: VerificationReport["warnings"];
    }
  | {
      readonly allow: false;
      readonly codes: readonly GateCode[];
      readonly report: VerificationReport;
    };

const HEX64 = /^[0-9a-f]{64}$/;
const DEFAULT_CLOCK_SKEW_SECONDS = 60;
const MAX_CLOCK_SKEW_SECONDS = 300;
const MAX_AGE_SECONDS_LIMIT = 3600;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function sha256Reference(value: unknown): Sha256Reference | null {
  if (!isRecord(value)) return null;
  const keys = Object.keys(value);
  return keys.length === 1 && typeof value.sha256 === "string"
    ? { sha256: value.sha256 }
    : null;
}

function requireHex64(value: string, name: string): void {
  if (!HEX64.test(value)) {
    throw new TypeError(`${name} must be a lowercase sha256 hex digest`);
  }
}

function validateExpect(expect: VerifyBeforeExecuteExpect): void {
  if (typeof expect.tenantId !== "string" || expect.tenantId.length === 0) {
    throw new TypeError("tenantId must be a non-empty string");
  }
  if (typeof expect.action !== "string" || expect.action.length === 0) {
    throw new TypeError("action must be a non-empty string");
  }
  const contextReference = sha256Reference(expect.context);
  if (contextReference !== null) {
    requireHex64(contextReference.sha256, "context.sha256");
  } else if (!isRecord(expect.context)) {
    throw new TypeError("context must be an object or a sha256 reference");
  }
  const displayReference = sha256Reference(expect.displayText);
  if (displayReference !== null) {
    requireHex64(displayReference.sha256, "displayText.sha256");
  } else if (typeof expect.displayText !== "string") {
    throw new TypeError("displayText must be a string or a sha256 reference");
  }
  if (
    !Number.isInteger(expect.requiredApprovals) ||
    expect.requiredApprovals < 1 ||
    expect.requiredApprovals > 5
  ) {
    throw new TypeError("requiredApprovals must be an integer from 1 to 5");
  }
  if (
    !Number.isFinite(expect.maxAgeSeconds) ||
    expect.maxAgeSeconds <= 0 ||
    expect.maxAgeSeconds > MAX_AGE_SECONDS_LIMIT
  ) {
    throw new TypeError(
      `maxAgeSeconds must be positive and at most ${String(MAX_AGE_SECONDS_LIMIT)}`,
    );
  }
  if (
    expect.requireOrgIdentity !== undefined &&
    typeof expect.requireOrgIdentity !== "boolean"
  ) {
    throw new TypeError("requireOrgIdentity must be a boolean");
  }
}

function validateOptions(opts: VerifyBeforeExecuteOptions): {
  now: Date;
  clockSkewSeconds: number;
} {
  requireHex64(opts.expectedKeysetSha256, "expectedKeysetSha256");
  const replayCandidate: unknown = opts.replay;
  if (
    typeof replayCandidate !== "object" ||
    replayCandidate === null ||
    !("consumeOnce" in replayCandidate) ||
    typeof replayCandidate.consumeOnce !== "function"
  ) {
    throw new TypeError("replay.consumeOnce must be a function");
  }
  assertValidNow(opts.now, "verifyBeforeExecute");
  assertValidPresenceVerifyOptions(opts, "verifyBeforeExecute");
  if (
    opts.allowSelfDeclaredPresenceKey !== undefined &&
    typeof opts.allowSelfDeclaredPresenceKey !== "boolean"
  ) {
    throw new TypeError("allowSelfDeclaredPresenceKey must be a boolean");
  }
  const now = opts.now ?? new Date();
  const clockSkewSeconds = opts.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS;
  if (
    !Number.isFinite(clockSkewSeconds) ||
    clockSkewSeconds < 0 ||
    clockSkewSeconds > MAX_CLOCK_SKEW_SECONDS
  ) {
    throw new TypeError(
      `clockSkewSeconds must be between 0 and ${String(MAX_CLOCK_SKEW_SECONDS)}`,
    );
  }
  return { now, clockSkewSeconds };
}

function unique(codes: readonly GateCode[]): GateCode[] {
  return [...new Set(codes)];
}

function deny(
  codes: readonly GateCode[],
  report: VerificationReport,
): VerifyBeforeExecuteResult {
  return { allow: false, codes: unique(codes), report };
}

type ExecutionTarget =
  | { readonly kind: "proof"; readonly proof: Proof | ProofV5 | ProofV7 }
  | {
      readonly kind: "bundle";
      readonly envelope: ProofV4 | ProofV6;
      readonly members: readonly (Proof | ProofV5 | ProofV7)[];
    };

function executionTarget(
  document: unknown,
  report: VerificationReport,
): ExecutionTarget | null {
  if (report.input_kind === "proof") {
    return isProof(document) || isProofV5(document) || isProofV7(document)
      ? { kind: "proof", proof: document }
      : null;
  }
  if (!isWitnessBundle(document) && !isWitnessBundleV2(document)) {
    return null;
  }
  const members: (Proof | ProofV5 | ProofV7)[] = [];
  for (const member of document.members) {
    if (!isProof(member) && !isProofV5(member) && !isProofV7(member))
      return null;
    members.push(member);
  }
  return { kind: "bundle", envelope: document.envelope, members };
}

export async function verifyBeforeExecute(
  document: unknown,
  expect: VerifyBeforeExecuteExpect,
  opts: VerifyBeforeExecuteOptions,
): Promise<VerifyBeforeExecuteResult> {
  validateExpect(expect);
  const { now, clockSkewSeconds } = validateOptions(opts);

  const report = verifyDocument(document, opts.keyset, {
    now,
    expectedKeysetSha256: opts.expectedKeysetSha256,
    ...(opts.expectedAudiences === undefined
      ? {}
      : { expectedAudiences: opts.expectedAudiences }),
    ...(opts.additionalPresenceKeys === undefined
      ? {}
      : { additionalPresenceKeys: opts.additionalPresenceKeys }),
    ...(opts.requirePresenceAttestation === undefined
      ? {}
      : { requirePresenceAttestation: opts.requirePresenceAttestation }),
    binding: {
      action: expect.action,
      context: expect.context,
      displayText: expect.displayText,
    },
  });

  if (report.errors.length > 0) {
    return deny(report.errors, report);
  }
  if (
    report.input_kind === "v4_envelope" ||
    report.input_kind === "v6_envelope"
  ) {
    return deny(["ENVELOPE_ONLY"], report);
  }
  if (report.inconclusive.some((code) => code !== "ANCHOR_UNCONFIRMED")) {
    return deny(["ENVELOPE_ONLY"], report);
  }

  const target = executionTarget(document, report);
  if (target === null) {
    return deny(["SCHEMA_INVALID"], report);
  }

  const codes: GateCode[] = [];
  /* Une attestation signée par une clé absente de la liste épinglée
   *  n'est qu'une auto-déclaration : refus à l'exécution, sauf option
   *  explicite. L'avertissement du rapport reste porté dans tous les
   *  cas ; verifyDocument, lui, n'en fait jamais une erreur. */
  if (
    opts.allowSelfDeclaredPresenceKey !== true &&
    report.warnings.includes("BROWSERGUARD_SELF_DECLARED_KEY")
  ) {
    codes.push("BROWSERGUARD_SELF_DECLARED_KEY");
  }
  const nowMs = now.getTime();
  let proofId: string;
  let approvalIds: string[];
  let issuedAt: string;
  let expiresAt: string;
  let replayKeys: string[];

  if (target.kind === "proof") {
    const proof = target.proof;
    proofId = proof.proof_id;
    approvalIds = [proof.approval_id];
    issuedAt = proof.issued_at;
    expiresAt = proof.expires_at;
    replayKeys = [proof.proof_id, proof.approval_id];

    if (proof.decision !== "approved") codes.push("NOT_APPROVED");
    if (proof.tenant_id !== expect.tenantId) codes.push("TENANT_MISMATCH");
    if (expect.requiredApprovals !== 1) codes.push("QUORUM_NOT_MET");
    if (expect.requireOrgIdentity === true) {
      codes.push("ORG_IDENTITY_REQUIRED");
    }
  } else {
    const { envelope, members } = target;
    proofId = envelope.proof_id;
    approvalIds = members.map((member) => member.approval_id);
    issuedAt = envelope.issued_at;
    expiresAt = envelope.expires_at;
    replayKeys = [
      envelope.proof_id,
      envelope.batch_id,
      ...members.flatMap((member) => [member.proof_id, member.approval_id]),
    ];

    if (envelope.decision !== "approved") codes.push("NOT_APPROVED");
    if (
      envelope.tenant_id !== expect.tenantId ||
      members.some((member) => member.tenant_id !== expect.tenantId)
    ) {
      codes.push("TENANT_MISMATCH");
    }
    const approvedDistinctMembers = new Set(
      members
        .filter((member) => member.decision === "approved")
        .map((member) => member.proof_id),
    );
    if (
      expect.requiredApprovals === 1 ||
      envelope.required_approvals < expect.requiredApprovals ||
      approvedDistinctMembers.size < expect.requiredApprovals
    ) {
      codes.push("QUORUM_NOT_MET");
    }
    if (members.some((member) => member.decision !== "approved")) {
      codes.push("MEMBER_NOT_APPROVED");
    }
    if (
      expect.requireOrgIdentity === true &&
      envelope.approver_distinctness !== "org_identity"
    ) {
      codes.push("ORG_IDENTITY_REQUIRED");
    }
  }

  const issuedMs = parseStrictRfc3339UtcOrNaN(issuedAt);
  const expiresMs = parseStrictRfc3339UtcOrNaN(expiresAt);
  if (nowMs - issuedMs > expect.maxAgeSeconds * 1000) {
    codes.push("PROOF_TOO_OLD");
  }
  if (issuedMs > nowMs + clockSkewSeconds * 1000) {
    codes.push("ISSUED_IN_FUTURE");
  }

  if (codes.length > 0) {
    return deny(codes, report);
  }

  const retainUntil = new Date(
    Math.min(expiresMs, issuedMs + expect.maxAgeSeconds * 1000),
  );
  let consumed: unknown;
  try {
    consumed = await opts.replay.consumeOnce(replayKeys, retainUntil);
  } catch {
    return deny(["REPLAY_GUARD_ERROR"], report);
  }
  if (consumed === true) {
    return {
      allow: true,
      proof_id: proofId,
      approval_ids: approvalIds,
      issued_at: issuedAt,
      warnings: report.warnings,
    };
  }
  return deny(
    [consumed === false ? "ALREADY_USED" : "REPLAY_GUARD_ERROR"],
    report,
  );
}
