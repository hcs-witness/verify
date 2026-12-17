import { createHash } from "node:crypto";

import {
  canonicalBytes,
  proofFingerprint,
  type Proof,
  type ProofV4,
  type UnsignedProofV1,
  type UnsignedProofV4,
} from "../../src/index.js";
import {
  makeSeededTestSigners,
  signTestProof,
  signTestProofV4,
} from "./signer.js";

export const LINKAGE_ACTION = "armoury.firearm.release";
export const LINKAGE_CONTEXT = { room: "vault-7", ticket: 42 } as const;
export const LINKAGE_DISPLAY = "Release firearm to operator-42";
export const LINKAGE_ISSUED_AT = "2026-12-01T10:05:00.000Z";
export const LINKAGE_EXPIRES_AT = "2026-12-01T11:00:00.000Z";
export const LINKAGE_TENANT = "tnt_01ARZ3NDEKTSV4RRFFQ69G5FAW";
export const FOREIGN_LINKAGE_TENANT = "tnt_01ARZ3NDEKTSV4RRFFQ69G5FA0";

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

export const LINKAGE_CONTEXT_SHA256 = sha256Hex(
  canonicalBytes(LINKAGE_CONTEXT),
);
export const LINKAGE_DISPLAY_SHA256 = sha256Hex(
  new TextEncoder().encode(LINKAGE_DISPLAY.normalize("NFC")),
);

export const linkageSigners = makeSeededTestSigners(
  new TextEncoder().encode("v4-linkage-security-242"),
);
export const linkageKeyset = linkageSigners.keyset("2020-01-01T00:00:00Z");

export interface LinkageMemberSpec {
  readonly tenantId?: string;
  readonly approvalId?: string;
  readonly decision?: "approved" | "denied" | "expired";
  readonly issuedAt?: string;
  readonly expiresAt?: string;
}

export interface LinkageBundle {
  readonly type: "hcs-witness-bundle";
  readonly version: 1;
  readonly envelope: ProofV4;
  readonly members: Proof[];
}

function memberIdPart(index: number): string {
  return String(index + 1).padStart(2, "0");
}

export function linkageMember(
  index: number,
  spec: LinkageMemberSpec = {},
): Proof {
  const unsigned: UnsignedProofV1 = {
    v: 1,
    proof_id: `ggp_01ARZ3NDEKTSV4RRFFQ69G5F${memberIdPart(index)}`,
    tenant_id: spec.tenantId ?? LINKAGE_TENANT,
    approval_id: `apr_01ARZ3NDEKTSV4RRFFQ69G5F${memberIdPart(index)}`,
    action: LINKAGE_ACTION,
    subject_ref: `linkage-approver-${String(index)}`,
    context_sha256: LINKAGE_CONTEXT_SHA256,
    display_sha256: LINKAGE_DISPLAY_SHA256,
    decision: spec.decision ?? "approved",
    human_factor: {
      method: "webauthn",
      user_verified: true,
      credential_id_sha256: String(index + 1).repeat(64),
      authenticator_aaguid: "3f6b0f42-3d5a-4b8e-9c1d-2e4f5a6b7c8d",
    },
    issued_at: spec.issuedAt ?? LINKAGE_ISSUED_AT,
    expires_at: spec.expiresAt ?? LINKAGE_EXPIRES_AT,
  };
  const member = signTestProof(unsigned, linkageSigners);
  if (spec.approvalId === undefined) return member;
  return signTestProof(
    { ...unsigned, approval_id: spec.approvalId },
    linkageSigners,
  );
}

export function makeLinkageBundle(
  options: {
    readonly memberSpecs?: readonly LinkageMemberSpec[];
    readonly envelopeDecision?: "approved" | "denied";
    readonly envelopeIssuedAt?: string;
    readonly envelopeExpiresAt?: string;
    readonly entryApprovalIds?: readonly string[];
  } = {},
): LinkageBundle {
  const memberSpecs = options.memberSpecs ?? [{}, {}];
  const members = memberSpecs.map((spec, index) => linkageMember(index, spec));
  const unsignedEnvelope: UnsignedProofV4 = {
    v: 4,
    proof_id: "ggp_01ARZ3NDEKTSV4RRFFQ69G5F99",
    tenant_id: LINKAGE_TENANT,
    batch_id: "bat_v4_linkage_security_242",
    action: LINKAGE_ACTION,
    subject_refs: members.map((member) => member.subject_ref),
    context_sha256: LINKAGE_CONTEXT_SHA256,
    display_sha256: LINKAGE_DISPLAY_SHA256,
    decision: options.envelopeDecision ?? "approved",
    required_approvals: 2,
    approver_distinctness: "credential",
    approvals: members.map((member, index) => ({
      approval_id: options.entryApprovalIds?.[index] ?? member.approval_id,
      proof_id: member.proof_id,
      sha256: proofFingerprint(member),
    })),
    issued_at: options.envelopeIssuedAt ?? LINKAGE_ISSUED_AT,
    expires_at: options.envelopeExpiresAt ?? LINKAGE_EXPIRES_AT,
  };
  return {
    type: "hcs-witness-bundle",
    version: 1,
    envelope: signTestProofV4(unsignedEnvelope, linkageSigners),
    members,
  };
}
