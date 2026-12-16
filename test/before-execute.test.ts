import { createHash } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  canonicalBytes,
  keysetSha256,
  proofFingerprint,
  verifyBeforeExecute,
  type Proof,
  type ProofV4,
  type ReplayGuard,
  type UnsignedProofV1,
  type UnsignedProofV3,
  type UnsignedProofV4,
  type VerifyBeforeExecuteExpect,
} from "../src/index.js";
import {
  makeSeededTestSigners,
  signTestProof,
  signTestProofV4,
  type TestSigners,
} from "./helpers/signer.js";

const ACTION = "armoury.firearm.release";
const CONTEXT = { room: "vault-7", ticket: 42 } as const;
const DISPLAY = "Release firearm to operator-42";
const NOW = new Date("2026-06-01T00:00:00Z");
const ISSUED_AT = "2026-06-01T00:00:00Z";
const EXPIRES_AT = "2026-06-01T01:00:00Z";
const MAX_AGE_SECONDS = 300;

const PROOF_BASE = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const APPROVAL_BASE = "01ARZ3NDEKTSV4RRFFQ69G5FAX";
const TENANT = "tnt_01ARZ3NDEKTSV4RRFFQ69G5FAW";
const FOREIGN_TENANT = "tnt_01ARZ3NDEKTSV4RRFFQ69G5FA0";

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

const CONTEXT_SHA256 = sha256Hex(canonicalBytes(CONTEXT));
const DISPLAY_SHA256 = sha256Hex(
  new TextEncoder().encode(DISPLAY.normalize("NFC")),
);

function ulid(base: string, index: number): string {
  return `${base.slice(0, -1)}${String(index)}`;
}

const signers: TestSigners = makeSeededTestSigners(
  new TextEncoder().encode("verify-before-execute-test"),
);
const keyset = signers.keyset("2020-01-01T00:00:00Z");
const KEYSET_PIN = keysetSha256(keyset);

class MemoryReplayGuard implements ReplayGuard {
  private readonly seen = new Set<string>();
  readonly calls: { keys: string[]; retainUntil: Date }[] = [];

  consumeOnce(keys: readonly string[], retainUntil: Date): Promise<boolean> {
    this.calls.push({ keys: [...keys], retainUntil });
    if (keys.some((key) => this.seen.has(key))) {
      return Promise.resolve(false);
    }
    for (const key of keys) this.seen.add(key);
    return Promise.resolve(true);
  }
}

function baseExpect(
  overrides: Partial<VerifyBeforeExecuteExpect> = {},
): VerifyBeforeExecuteExpect {
  return {
    tenantId: TENANT,
    action: ACTION,
    context: CONTEXT,
    displayText: DISPLAY,
    requiredApprovals: 1,
    maxAgeSeconds: MAX_AGE_SECONDS,
    ...overrides,
  };
}

async function execute(
  document: unknown,
  expectOverrides: Partial<VerifyBeforeExecuteExpect> = {},
  replay: ReplayGuard = new MemoryReplayGuard(),
) {
  return verifyBeforeExecute(document, baseExpect(expectOverrides), {
    keyset,
    expectedKeysetSha256: KEYSET_PIN,
    replay,
    now: NOW,
  });
}

interface ProofOverrides {
  proofId?: string;
  approvalId?: string;
  tenantId?: string;
  decision?: "approved" | "denied" | "expired";
  action?: string;
  contextSha256?: string;
  displaySha256?: string;
  issuedAt?: string;
  expiresAt?: string;
}

function makeProof(overrides: ProofOverrides = {}): Proof {
  const unsigned: UnsignedProofV1 = {
    v: 1,
    proof_id: overrides.proofId ?? `ggp_${ulid(PROOF_BASE, 1)}`,
    tenant_id: overrides.tenantId ?? TENANT,
    approval_id: overrides.approvalId ?? `apr_${ulid(APPROVAL_BASE, 1)}`,
    action: overrides.action ?? ACTION,
    subject_ref: "operator-42",
    context_sha256: overrides.contextSha256 ?? CONTEXT_SHA256,
    display_sha256: overrides.displaySha256 ?? DISPLAY_SHA256,
    decision: overrides.decision ?? "approved",
    human_factor: {
      method: "webauthn",
      user_verified: true,
      credential_id_sha256: "b".repeat(64),
      authenticator_aaguid: "3f6b0f42-3d5a-4b8e-9c1d-2e4f5a6b7c8d",
    },
    issued_at: overrides.issuedAt ?? ISSUED_AT,
    expires_at: overrides.expiresAt ?? EXPIRES_AT,
  };
  return signTestProof(unsigned, signers);
}

interface MemberSpec {
  decision?: "approved" | "denied";
  tenantId?: string;
  orgIdentity?: boolean;
}

interface TestBundle {
  type: "hcs-witness-bundle";
  version: 1;
  envelope: ProofV4;
  members: Proof[];
}

function memberUnsigned(index: number, spec: MemberSpec): UnsignedProofV3 {
  const orgIdentity = spec.orgIdentity === true;
  return {
    v: 3,
    proof_id: `ggp_${ulid(PROOF_BASE, index + 2)}`,
    tenant_id: spec.tenantId ?? TENANT,
    approval_id: `apr_${ulid(APPROVAL_BASE, index + 2)}`,
    action: ACTION,
    subject_ref: `approver-${String(index)}`,
    context_sha256: CONTEXT_SHA256,
    display_sha256: DISPLAY_SHA256,
    decision: spec.decision ?? "approved",
    human_factor: {
      method: "webauthn",
      user_verified: true,
      credential_id_sha256: String(index + 1).repeat(64),
      authenticator_aaguid: "3f6b0f42-3d5a-4b8e-9c1d-2e4f5a6b7c8d",
      enrolled_at: "2026-01-10T09:00:00Z",
      confirmed_at: "2026-01-10T09:12:00Z",
      invited_by_ref: null,
      confirmed_by_ref: null,
      self_confirmed: false,
      enrollment_code_verified: true,
      ...(orgIdentity
        ? {
            org_identity: {
              v: 1 as const,
              key_v: 1,
              subject_kind: "entra_oid" as const,
              idp_iss_sha256: "4".repeat(64),
              pseudonym: String(index + 8).repeat(64),
              bound_at: "2026-01-10T09:30:00Z",
            },
          }
        : {}),
    },
    assurance: {
      level: "N2",
      controls: [
        "passkey_uv",
        "enrollment_code_verified",
        "enrollment_confirmed",
      ],
    },
    issued_at: ISSUED_AT,
    expires_at: EXPIRES_AT,
  };
}

function makeBundle(options: {
  memberSpecs?: readonly MemberSpec[];
  approverDistinctness?: "credential" | "org_identity";
}): TestBundle {
  const memberSpecs = options.memberSpecs ?? [{}, {}];
  const members = memberSpecs.map((spec, index) =>
    signTestProof(memberUnsigned(index, spec), signers),
  );
  const unsignedEnvelope: UnsignedProofV4 = {
    v: 4,
    proof_id: `ggp_${ulid(PROOF_BASE, 9)}`,
    tenant_id: TENANT,
    batch_id: "bat_verify_before_execute_test",
    action: ACTION,
    subject_refs: members.map((member) => member.subject_ref),
    context_sha256: CONTEXT_SHA256,
    display_sha256: DISPLAY_SHA256,
    decision: "approved",
    required_approvals: 2,
    approver_distinctness: options.approverDistinctness ?? "credential",
    approvals: members.map((member) => ({
      approval_id: member.approval_id,
      proof_id: member.proof_id,
      sha256: proofFingerprint(member),
    })),
    issued_at: ISSUED_AT,
    expires_at: EXPIRES_AT,
  };
  return {
    type: "hcs-witness-bundle",
    version: 1,
    envelope: signTestProofV4(unsignedEnvelope, signers),
    members,
  };
}

describe("verifyBeforeExecute - autorisations", () => {
  it("autorise une preuve individuelle approuvée et consomme ses deux clés une fois", async () => {
    const proof = makeProof();
    const replay = new MemoryReplayGuard();
    const result = await execute(proof, {}, replay);

    if (!result.allow) throw new Error("proof unexpectedly refused");
    expect(result).toMatchObject({
      proof_id: proof.proof_id,
      approval_ids: [proof.approval_id],
      issued_at: proof.issued_at,
    });
    expect(replay.calls).toHaveLength(1);
    expect(replay.calls[0]?.keys).toEqual([proof.proof_id, proof.approval_id]);
    expect(replay.calls[0]?.retainUntil.toISOString()).toBe(
      "2026-06-01T00:05:00.000Z",
    );
  });

  it("accepte le contexte et le texte sous forme d'empreintes", async () => {
    const result = await execute(makeProof(), {
      context: { sha256: CONTEXT_SHA256 },
      displayText: { sha256: DISPLAY_SHA256 },
    });
    expect(result.allow).toBe(true);
  });

  it("autorise un bundle 2 sur 2 et réserve toutes ses clés en un seul appel", async () => {
    const bundle = makeBundle({});
    const replay = new MemoryReplayGuard();
    const result = await execute(bundle, { requiredApprovals: 2 }, replay);

    if (!result.allow) throw new Error("bundle unexpectedly refused");
    expect(result.approval_ids).toEqual(
      bundle.members.map((member) => member.approval_id),
    );
    expect(replay.calls).toHaveLength(1);
    expect(replay.calls[0]?.keys).toEqual([
      bundle.envelope.proof_id,
      bundle.envelope.batch_id,
      ...bundle.members.flatMap((member) => [
        member.proof_id,
        member.approval_id,
      ]),
    ]);
  });

  it("accepte un bundle org_identity quand requireOrgIdentity est exigé", async () => {
    const bundle = makeBundle({
      memberSpecs: [{ orgIdentity: true }, { orgIdentity: true }],
      approverDistinctness: "org_identity",
    });
    const result = await execute(bundle, {
      requiredApprovals: 2,
      requireOrgIdentity: true,
    });
    expect(result.allow).toBe(true);
  });
});

describe("verifyBeforeExecute - refus fermés", () => {
  it("refuse une preuve de refus valide", async () => {
    const replay = new MemoryReplayGuard();
    const result = await execute(makeProof({ decision: "denied" }), {}, replay);
    expect(result.allow).toBe(false);
    if (result.allow) throw new Error("unexpected allow");
    expect(result.codes).toContain("NOT_APPROVED");
    expect(replay.calls).toHaveLength(0);
  });

  it("refuse une preuve valide d'un tenant étranger", async () => {
    const result = await execute(makeProof({ tenantId: FOREIGN_TENANT }));
    expect(result.allow).toBe(false);
    if (result.allow) throw new Error("unexpected allow");
    expect(result.codes).toContain("TENANT_MISMATCH");
  });

  it("refuse le rejeu d'une preuve déjà consommée", async () => {
    const proof = makeProof();
    const replay = new MemoryReplayGuard();
    const first = await execute(proof, {}, replay);
    const second = await execute(proof, {}, replay);
    expect(first.allow).toBe(true);
    expect(second.allow).toBe(false);
    if (second.allow) throw new Error("unexpected allow");
    expect(second.codes).toEqual(["ALREADY_USED"]);
    expect(replay.calls).toHaveLength(2);
  });

  it("refuse une enveloppe v4 seule, même correctement signée", async () => {
    const bundle = makeBundle({});
    const replay = new MemoryReplayGuard();
    const result = await execute(
      bundle.envelope,
      { requiredApprovals: 2 },
      replay,
    );
    expect(result.allow).toBe(false);
    if (result.allow) throw new Error("unexpected allow");
    expect(result.codes).toContain("ENVELOPE_ONLY");
    expect(replay.calls).toHaveLength(0);
  });

  it("refuse une preuve plus ancienne que maxAgeSeconds", async () => {
    const proof = makeProof({
      issuedAt: "2026-05-31T23:54:59Z",
      expiresAt: EXPIRES_AT,
    });
    const result = await execute(proof);
    expect(result.allow).toBe(false);
    if (result.allow) throw new Error("unexpected allow");
    expect(result.codes).toContain("PROOF_TOO_OLD");
  });

  it("refuse une preuve authentique dont la fenêtre est close avant tout rejeu", async () => {
    const replay = new MemoryReplayGuard();
    const result = await verifyBeforeExecute(makeProof(), baseExpect(), {
      keyset,
      expectedKeysetSha256: KEYSET_PIN,
      replay,
      now: new Date("2026-06-01T01:00:01Z"),
    });
    expect(result.allow).toBe(false);
    if (result.allow) throw new Error("unexpected allow");
    expect(result.codes).toContain("PROOF_EXPIRED");
    expect(result.report.authentic).toBe(true);
    expect(result.report.execution_window.state).toBe("closed");
    expect(replay.calls).toHaveLength(0);
  });

  it("refuse une preuve émise dans le futur au-delà du décalage toléré", async () => {
    const proof = makeProof({
      issuedAt: "2026-06-01T00:01:01Z",
      expiresAt: "2026-06-01T02:00:00Z",
    });
    const result = await execute(proof);
    expect(result.allow).toBe(false);
    if (result.allow) throw new Error("unexpected allow");
    expect(result.codes).toContain("ISSUED_IN_FUTURE");
  });

  it("accepte une preuve émise dans le décalage d'horloge toléré", async () => {
    const proof = makeProof({
      issuedAt: "2026-06-01T00:00:30Z",
      expiresAt: "2026-06-01T02:00:00Z",
    });
    const result = await execute(proof);
    expect(result.allow).toBe(true);
  });

  it("refuse un bundle même valide quand la politique n'exige qu'une approbation", async () => {
    const result = await execute(makeBundle({}), { requiredApprovals: 1 });
    expect(result.allow).toBe(false);
    if (result.allow) throw new Error("unexpected allow");
    expect(result.codes).toContain("QUORUM_NOT_MET");
  });

  it("convertit une erreur du ReplayGuard en refus REPLAY_GUARD_ERROR", async () => {
    const replay: ReplayGuard = {
      consumeOnce: () => Promise.reject(new Error("database unavailable")),
    };
    const result = await execute(makeProof(), {}, replay);
    expect(result.allow).toBe(false);
    if (result.allow) throw new Error("unexpected allow");
    expect(result.codes).toEqual(["REPLAY_GUARD_ERROR"]);
  });

  it("refuse un membre seul d'un lot de 2 quand requiredApprovals vaut 2", async () => {
    const bundle = makeBundle({});
    const result = await execute(bundle.members[0], { requiredApprovals: 2 });
    expect(result.allow).toBe(false);
    if (result.allow) throw new Error("unexpected allow");
    expect(result.codes).toContain("QUORUM_NOT_MET");
  });

  it("refuse un bundle dont un membre signé appartient à un autre tenant", async () => {
    const bundle = makeBundle({
      memberSpecs: [{}, { tenantId: FOREIGN_TENANT }],
    });
    const result = await execute(bundle, { requiredApprovals: 2 });
    expect(result.allow).toBe(false);
    if (result.allow) throw new Error("unexpected allow");
    expect(result.codes).toContain("MEMBER_TENANT_MISMATCH");
  });

  it("refuse un bundle dont un membre signé est un refus", async () => {
    const bundle = makeBundle({
      memberSpecs: [{}, { decision: "denied" }],
    });
    const replay = new MemoryReplayGuard();
    const result = await execute(bundle, { requiredApprovals: 2 }, replay);
    expect(result.allow).toBe(false);
    if (result.allow) throw new Error("unexpected allow");
    expect(result.codes).toContain("MEMBER_DECISION_MISMATCH");
    expect(replay.calls).toHaveLength(0);
  });

  it("n'appelle pas consumeOnce quand la liaison du texte échoue", async () => {
    const replay = new MemoryReplayGuard();
    const result = await execute(makeProof(), { displayText: "other" }, replay);
    expect(result.allow).toBe(false);
    if (result.allow) throw new Error("unexpected allow");
    expect(result.codes).toContain("DISPLAY_MISMATCH");
    expect(replay.calls).toHaveLength(0);
  });

  it("refuse un contexte différent avant toute consommation", async () => {
    const replay = new MemoryReplayGuard();
    const result = await execute(
      makeProof(),
      { context: { room: "vault-8", ticket: 42 } },
      replay,
    );
    expect(result.allow).toBe(false);
    if (result.allow) throw new Error("unexpected allow");
    expect(result.codes).toContain("CONTEXT_MISMATCH");
    expect(replay.calls).toHaveLength(0);
  });

  it("rejette un appel sans épinglage du jeu de clés", async () => {
    await expect(
      verifyBeforeExecute(makeProof(), baseExpect(), {
        keyset,
        expectedKeysetSha256: undefined as unknown as string,
        replay: new MemoryReplayGuard(),
        now: NOW,
      }),
    ).rejects.toThrow("expectedKeysetSha256");
  });

  it("refuse un jeu de clés dont l'empreinte ne correspond pas", async () => {
    const replay = new MemoryReplayGuard();
    const result = await verifyBeforeExecute(makeProof(), baseExpect(), {
      keyset,
      expectedKeysetSha256: "0".repeat(64),
      replay,
      now: NOW,
    });
    expect(result.allow).toBe(false);
    if (result.allow) throw new Error("unexpected allow");
    expect(result.codes).toContain("KEYSET_PIN_MISMATCH");
    expect(replay.calls).toHaveLength(0);
  });

  it("refuse un bundle credential quand org_identity est exigé", async () => {
    const result = await execute(makeBundle({}), {
      requiredApprovals: 2,
      requireOrgIdentity: true,
    });
    expect(result.allow).toBe(false);
    if (result.allow) throw new Error("unexpected allow");
    expect(result.codes).toContain("ORG_IDENTITY_REQUIRED");
  });

  it("refuse un document invalide sans lever d'exception", async () => {
    const result = await execute({ v: 1, proof_id: "broken" });
    expect(result.allow).toBe(false);
    if (result.allow) throw new Error("unexpected allow");
    expect(result.codes.length).toBeGreaterThan(0);
  });
});

describe("verifyBeforeExecute - paramètres d'appel", () => {
  it("rejette les quorum et âges invalides comme erreurs de programmation", async () => {
    for (const requiredApprovals of [0, 6, 1.5]) {
      await expect(execute(makeProof(), { requiredApprovals })).rejects.toThrow(
        "requiredApprovals",
      );
    }
    for (const maxAgeSeconds of [0, -1, 3601, Number.NaN]) {
      await expect(execute(makeProof(), { maxAgeSeconds })).rejects.toThrow(
        "maxAgeSeconds",
      );
    }
  });
});
