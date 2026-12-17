import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import {
  canonicalBytes,
  checkBatchAttestation,
  inSigningPeriod,
  proofFingerprint,
  verifyBatchSignature,
  verifyBeforeExecute,
  verifyBundleMembers,
  verifyDocument,
  verifyMerkleInclusion,
  verifyProof,
  verifyProofV4,
  type Proof,
  type ProofV4,
  type UnsignedProofV3,
  type UnsignedProofV4,
} from "../src/index.js";
import { verifyBundleMembersDetailed } from "../src/bundle.js";
import { makeLinkageBundle, linkageKeyset } from "./helpers/v4-linkage.js";
import {
  makeSeededTestSigners,
  signTestProof,
  signTestProofV4,
} from "./helpers/signer.js";

const proof = JSON.parse(
  readFileSync("test/vectors/proof-v1-valid.json", "utf8"),
) as Proof;
const proofKeyset = JSON.parse(
  readFileSync("test/vectors/keys-test.json", "utf8"),
) as unknown;
const bundle = makeLinkageBundle();
const invalidNowValues = [
  new Date(Number.NaN),
  "2026-01-01T00:00:00Z",
] as const;

function expectInvalidNow(
  functionName: string,
  call: (now: Date) => unknown,
): void {
  for (const value of invalidNowValues) {
    expect(() => call(value as Date)).toThrow(TypeError);
    expect(() => call(value as Date)).toThrow(
      `${functionName}: now must be a valid Date`,
    );
  }
}

describe("sécurité 2.4.3 — dates de référence invalides", () => {
  it("verifyProof rejette un now non-Date ou NaN au lieu de sauter PROOF_EXPIRED", () => {
    expectInvalidNow("verifyProof", (now) =>
      verifyProof(proof, proofKeyset, { now }),
    );
  });

  it("verifyProofV4 rejette un now non-Date ou NaN", () => {
    expectInvalidNow("verifyProofV4", (now) =>
      verifyProofV4(bundle.envelope, linkageKeyset, { now }),
    );
  });

  it("verifyBundleMembers rejette un now non-Date ou NaN", () => {
    expectInvalidNow("verifyBundleMembers", (now) =>
      verifyBundleMembers(bundle.envelope, bundle.members, linkageKeyset, {
        now,
      }),
    );
  });

  it("verifyBundleMembersDetailed rejette un now non-Date ou NaN", () => {
    expectInvalidNow("verifyBundleMembersDetailed", (now) =>
      verifyBundleMembersDetailed(
        bundle.envelope,
        bundle.members,
        linkageKeyset,
        { now },
      ),
    );
  });

  it("verifyBatchSignature rejette un now non-Date ou NaN", () => {
    expectInvalidNow("verifyBatchSignature", (now) =>
      verifyBatchSignature({}, [], undefined, { now }),
    );
  });

  it("verifyBeforeExecute rejette un now non-Date ou NaN avec le message uniforme", async () => {
    const expectInput = {
      tenantId: "tenant",
      action: "action",
      context: {},
      displayText: "display",
      requiredApprovals: 1,
      maxAgeSeconds: 60,
    };
    const options = {
      keyset: proofKeyset,
      expectedKeysetSha256: "0".repeat(64),
      replay: { consumeOnce: () => Promise.resolve(true) },
    };
    for (const value of invalidNowValues) {
      await expect(
        verifyBeforeExecute(null, expectInput, {
          ...options,
          now: value as Date,
        }),
      ).rejects.toThrow("verifyBeforeExecute: now must be a valid Date");
    }
  });

  it("verifyDocument conserve le message uniforme déjà présent", () => {
    expectInvalidNow("verifyDocument", (now) =>
      verifyDocument(proof, proofKeyset, { now }),
    );
  });
});

describe("sécurité 2.4.3 — autres entrées publiques de politique", () => {
  it("inSigningPeriod rejette periods non tableau et timeMs non fini", () => {
    for (const periods of [{}, null, "periods", 1]) {
      expect(() => inSigningPeriod(periods as never, 0)).toThrow(TypeError);
      expect(() => inSigningPeriod(periods as never, 0)).toThrow(
        "inSigningPeriod: periods must be an array",
      );
    }
    for (const timeMs of [Number.NaN, Number.POSITIVE_INFINITY, "0"]) {
      expect(() => inSigningPeriod([], timeMs as number)).toThrow(TypeError);
      expect(() => inSigningPeriod([], timeMs as number)).toThrow(
        "inSigningPeriod: timeMs must be a finite number",
      );
    }
  });

  it("checkBatchAttestation classe une clé publique non binaire sans exception", () => {
    const attestation = {
      format: "hcs-witness-batch-attestation/v1",
      batch_id: "anb_test",
      merkle_root: "0".repeat(64),
      created_at: "2026-12-01T10:05:00.000Z",
      sig: { alg: "SLH-DSA-SHA2-192s", kid: "kid", value: "A" },
    } as const;
    for (const publicKey of [null, undefined, {}, "key"]) {
      const result = checkBatchAttestation(
        attestation,
        publicKey as Uint8Array,
      );
      expect(result).toEqual({ verdict: "key_malformed", schemaValid: true });
    }
  });
});

describe("sécurité 2.4.3 — primitives de vérification de mauvais type", () => {
  it("verifyMerkleInclusion rejette leaf/root/path non binaires sans exception ni confusion de type", () => {
    const leaf = new Uint8Array(32).fill(1);
    expect(verifyMerkleInclusion(leaf, 0, 1, [], leaf)).toBe(true);

    const forgedBytes = {
      length: 0,
      every: () => true,
    } as unknown as Uint8Array;
    expect(verifyMerkleInclusion(forgedBytes, 0, 1, [], forgedBytes)).toBe(
      false,
    );

    const sibling = new Uint8Array(32).fill(2);
    for (const path of [{}, "path", [sibling, {}], [sibling, "not-bytes"]]) {
      expect(verifyMerkleInclusion(leaf, 0, 2, path as never, leaf)).toBe(
        false,
      );
    }
  });
});

describe("sécurité 2.4.3 — tableaux et durées de mauvais type", () => {
  it("members non tableau : valid false avec exactement MEMBER_COUNT_MISMATCH, sans exception", () => {
    for (const members of [{}, null, "members", 1]) {
      const result = verifyBundleMembers(
        bundle.envelope,
        members as never,
        linkageKeyset,
      );
      expect(result.valid).toBe(false);
      expect(result.errors).toEqual(["MEMBER_COUNT_MISMATCH"]);

      const detailed = verifyBundleMembersDetailed(
        bundle.envelope,
        members as never,
        linkageKeyset,
      );
      expect(detailed.valid).toBe(false);
      expect(detailed.errors).toEqual(["MEMBER_COUNT_MISMATCH"]);
    }
  });

  it("attestations non tableau dans verifyBatchSignature : TypeError claire", () => {
    for (const attestations of [{}, null, "attestations", 1]) {
      expect(() =>
        verifyBatchSignature({}, attestations as never, undefined),
      ).toThrow(TypeError);
      expect(() =>
        verifyBatchSignature({}, attestations as never, undefined),
      ).toThrow("verifyBatchSignature: attestations must be an array");
    }
  });

  it.each(["graceMs", "otsPastToleranceMs", "otsFutureToleranceMs"] as const)(
    "verifyBatchSignature rejette %s non fini ou négatif",
    (name) => {
      for (const value of [Number.NaN, Number.POSITIVE_INFINITY, -1]) {
        expect(() =>
          verifyBatchSignature({}, [], undefined, {
            [name]: value,
          }),
        ).toThrow(TypeError);
        expect(() =>
          verifyBatchSignature({}, [], undefined, {
            [name]: value,
          }),
        ).toThrow(
          `verifyBatchSignature: ${name} must be a finite non-negative number`,
        );
      }
    },
  );

  it("verifyDocument rejette batchSigGraceMs non fini ou négatif", () => {
    for (const value of [Number.NaN, Number.POSITIVE_INFINITY, -1]) {
      expect(() =>
        verifyDocument(proof, proofKeyset, { batchSigGraceMs: value }),
      ).toThrow(TypeError);
      expect(() =>
        verifyDocument(proof, proofKeyset, { batchSigGraceMs: value }),
      ).toThrow(
        "verifyDocument: batchSigGraceMs must be a finite non-negative number",
      );
    }
  });
});

/* Le contrôle d'identité d'organisation compare volontairement le seul
 * pseudonyme : il dérive déjà du type de sujet et de l'émetteur côté
 * plateforme. Ces tests figent ce choix — le triplet complet ne doit pas
 * être requis pour détecter le même pseudonyme. */
const orgSigners = makeSeededTestSigners(
  new TextEncoder().encode("security-243-org-identity"),
);
const orgKeyset = orgSigners.keyset();
const ORG_ACTION = "armoury.firearm.release";
const ORG_CONTEXT = { room: "vault-7", ticket: 42 } as const;
const ORG_DISPLAY = "Release firearm to operator-42";
const ORG_CONTEXT_SHA256 = createHash("sha256")
  .update(canonicalBytes(ORG_CONTEXT))
  .digest("hex");
const ORG_DISPLAY_SHA256 = createHash("sha256")
  .update(new TextEncoder().encode(ORG_DISPLAY.normalize("NFC")))
  .digest("hex");

function orgMember(
  index: number,
  orgIdentity: {
    subject_kind: "entra_oid" | "oidc_sub";
    idp_iss_sha256: string;
    pseudonym: string;
  },
): Proof {
  const unsigned: UnsignedProofV3 = {
    v: 3,
    proof_id: `ggp_01ARZ3NDEKTSV4RRFFQ69G5E${String(index + 1).padStart(2, "0")}`,
    tenant_id: "tnt_01ARZ3NDEKTSV4RRFFQ69G5FAW",
    approval_id: `apr_01ARZ3NDEKTSV4RRFFQ69G5E${String(index + 1).padStart(2, "0")}`,
    action: ORG_ACTION,
    subject_ref: `org-approver-${String(index)}`,
    context_sha256: ORG_CONTEXT_SHA256,
    display_sha256: ORG_DISPLAY_SHA256,
    decision: "approved",
    human_factor: {
      method: "webauthn",
      user_verified: true,
      credential_id_sha256: String(index + 1).repeat(64),
      authenticator_aaguid: "3f6b0f42-3d5a-4b8e-9c1d-2e4f5a6b7c8d",
      enrolled_at: "2026-01-01T09:00:00Z",
      confirmed_at: "2026-01-01T09:12:00Z",
      invited_by_ref: null,
      confirmed_by_ref: null,
      self_confirmed: false,
      enrollment_code_verified: true,
      org_identity: {
        v: 1,
        key_v: 1,
        subject_kind: orgIdentity.subject_kind,
        idp_iss_sha256: orgIdentity.idp_iss_sha256,
        pseudonym: orgIdentity.pseudonym,
        bound_at: "2026-01-01T09:30:00Z",
      },
    },
    assurance: {
      level: "N2",
      controls: [
        "passkey_uv",
        "enrollment_code_verified",
        "enrollment_confirmed",
      ],
    },
    issued_at: "2026-12-01T10:00:00.000Z",
    expires_at: "2026-12-01T11:00:00.000Z",
  };
  return signTestProof(unsigned, orgSigners);
}

function makeOrgBundle(secondIdentity: {
  subject_kind: "entra_oid" | "oidc_sub";
  idp_iss_sha256: string;
  pseudonym: string;
}): {
  type: "hcs-witness-bundle";
  version: 1;
  envelope: ProofV4;
  members: Proof[];
} {
  const firstIdentity = {
    subject_kind: "entra_oid" as const,
    idp_iss_sha256: "4".repeat(64),
    pseudonym: "a".repeat(64),
  };
  const members = [orgMember(0, firstIdentity), orgMember(1, secondIdentity)];
  const unsignedEnvelope: UnsignedProofV4 = {
    v: 4,
    proof_id: "ggp_01ARZ3NDEKTSV4RRFFQ69G5E99",
    tenant_id: "tnt_01ARZ3NDEKTSV4RRFFQ69G5FAW",
    batch_id: "bat_security_243_org",
    action: ORG_ACTION,
    subject_refs: members.map((member) => member.subject_ref),
    context_sha256: ORG_CONTEXT_SHA256,
    display_sha256: ORG_DISPLAY_SHA256,
    decision: "approved",
    required_approvals: 2,
    approver_distinctness: "org_identity",
    approvals: members.map((member) => ({
      approval_id: member.approval_id,
      proof_id: member.proof_id,
      sha256: proofFingerprint(member),
    })),
    issued_at: "2026-12-01T10:05:00.000Z",
    expires_at: "2026-12-01T11:00:00.000Z",
  };
  return {
    type: "hcs-witness-bundle",
    version: 1,
    envelope: signTestProofV4(unsignedEnvelope, orgSigners),
    members,
  };
}

describe("sécurité 2.4.3 — identité d'organisation", () => {
  it("même pseudonym avec idp_iss_sha256 différent : MEMBER_DUPLICATE_ORG_IDENTITY", () => {
    const report = verifyDocument(
      makeOrgBundle({
        subject_kind: "entra_oid",
        idp_iss_sha256: "5".repeat(64),
        pseudonym: "a".repeat(64),
      }),
      orgKeyset,
      { now: new Date("2026-12-01T10:30:00.000Z") },
    );
    expect(report.verdict).toBe("INVALID");
    expect(report.errors).toEqual(["MEMBER_DUPLICATE_ORG_IDENTITY"]);
  });

  it("même pseudonym avec subject_kind différent : MEMBER_DUPLICATE_ORG_IDENTITY", () => {
    const report = verifyDocument(
      makeOrgBundle({
        subject_kind: "oidc_sub",
        idp_iss_sha256: "4".repeat(64),
        pseudonym: "a".repeat(64),
      }),
      orgKeyset,
      { now: new Date("2026-12-01T10:30:00.000Z") },
    );
    expect(report.verdict).toBe("INVALID");
    expect(report.errors).toEqual(["MEMBER_DUPLICATE_ORG_IDENTITY"]);
  });

  it("deux pseudonymes distincts restent valides", () => {
    const report = verifyDocument(
      makeOrgBundle({
        subject_kind: "oidc_sub",
        idp_iss_sha256: "5".repeat(64),
        pseudonym: "b".repeat(64),
      }),
      orgKeyset,
      { now: new Date("2026-12-01T10:30:00.000Z") },
    );
    expect(report.verdict).toBe("VALID");
    expect(report.errors).toEqual([]);
  });
});
