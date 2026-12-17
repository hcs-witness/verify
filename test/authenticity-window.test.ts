import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import {
  b64urlToBytes,
  bytesToB64url,
  canonicalBytes,
  merkleLeafHash,
  merkleRoot,
  proofFingerprint,
  signedPayload,
  verifyBundle,
  verifyBundleMembers,
  verifyDocument,
  verifyProofV4,
  type Proof,
  type ProofV4,
  type UnsignedProofV1,
  type UnsignedProofV4,
  type VerificationReport,
} from "../src/index.js";
import {
  makeSeededTestSigners,
  signTestProof,
  signTestProofV4,
} from "./helpers/signer.js";

const ACTION = "armoury.firearm.release";
const CONTEXT = { room: "vault-7", ticket: 42 } as const;
const DISPLAY = "Release firearm to operator-42";
const ISSUED_AT = "2026-06-01T00:00:00Z";
const EXPIRES_AT = "2026-06-01T01:00:00Z";
const OPEN_AT = new Date("2026-06-01T00:30:00Z");
const CLOSED_AT = new Date("2026-06-01T01:00:01Z");

const signers = makeSeededTestSigners(
  new TextEncoder().encode("authenticity-window-test"),
);
const keyset = signers.keyset();

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

const CONTEXT_SHA256 = sha256Hex(canonicalBytes(CONTEXT));
const DISPLAY_SHA256 = sha256Hex(
  new TextEncoder().encode(DISPLAY.normalize("NFC")),
);
const P256_ORDER =
  0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

interface ProofOptions {
  readonly issuedAt?: string;
  readonly proofId?: string;
  readonly approvalId?: string;
  readonly subjectRef?: string;
  readonly credentialId?: string;
  readonly expiresAt?: string;
}

function makeProof(options: ProofOptions = {}): Proof {
  const unsigned: UnsignedProofV1 = {
    v: 1,
    proof_id: options.proofId ?? "ggp_01ARZ3NDEKTSV4RRFFQ69G5FAV",
    tenant_id: "tnt_01ARZ3NDEKTSV4RRFFQ69G5FAW",
    approval_id: options.approvalId ?? "apr_01ARZ3NDEKTSV4RRFFQ69G5FAX",
    action: ACTION,
    subject_ref: options.subjectRef ?? "operator-42",
    context_sha256: CONTEXT_SHA256,
    display_sha256: DISPLAY_SHA256,
    decision: "approved",
    human_factor: {
      method: "webauthn",
      user_verified: true,
      credential_id_sha256: options.credentialId ?? "b".repeat(64),
      authenticator_aaguid: "3f6b0f42-3d5a-4b8e-9c1d-2e4f5a6b7c8d",
    },
    issued_at: options.issuedAt ?? ISSUED_AT,
    expires_at: options.expiresAt ?? EXPIRES_AT,
  };
  return signTestProof(unsigned, signers);
}

function makeMember(index: number, expiresAt = EXPIRES_AT): Proof {
  return makeProof({
    proofId: `ggp_01ARZ3NDEKTSV4RRFFQ69G5FA${String(index + 1)}`,
    approvalId: `apr_01ARZ3NDEKTSV4RRFFQ69G5FA${String(index + 1)}`,
    subjectRef: `approver-${String(index)}`,
    credentialId: String(index + 1).repeat(64),
    expiresAt,
  });
}

function makeBundle(memberExpiresAt = EXPIRES_AT): {
  type: "hcs-witness-bundle";
  version: 1;
  envelope: ProofV4;
  members: Proof[];
} {
  const members = [makeMember(0, memberExpiresAt), makeMember(1)];
  const unsignedEnvelope: UnsignedProofV4 = {
    v: 4,
    proof_id: "ggp_01ARZ3NDEKTSV4RRFFQ69G5FA9",
    tenant_id: "tnt_01ARZ3NDEKTSV4RRFFQ69G5FAW",
    batch_id: "bat_authenticity_window_test",
    action: ACTION,
    subject_refs: members.map((member) => member.subject_ref),
    context_sha256: CONTEXT_SHA256,
    display_sha256: DISPLAY_SHA256,
    decision: "approved",
    required_approvals: 2,
    approver_distinctness: "credential",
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

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

function pendingAnchor(document: Proof) {
  const leaf = merkleLeafHash(signedPayload(document));
  return {
    batch_id: "apb_authenticity_test",
    merkle_root: hex(merkleRoot([leaf])),
    leaf_index: 0,
    leaf_count: 1,
    path: [],
  };
}

describe("ADR 0073 - fenêtre d'exécution", () => {
  it("fenêtre ouverte : execution_window open avec le closes_at signé", () => {
    const report = verifyDocument(makeProof(), keyset, { now: OPEN_AT });
    expect(report.verdict).toBe("VALID");
    expect(report.authentic).toBe(true);
    expect(report.execution_window).toEqual({
      state: "open",
      closes_at: EXPIRES_AT,
    });
  });

  it("à l'instant exact de closes_at, la fenêtre reste ouverte comme en 2.1.0", () => {
    const report = verifyDocument(makeProof(), keyset, {
      now: new Date(EXPIRES_AT),
    });
    expect(report.errors).toEqual([]);
    expect(report.execution_window.state).toBe("open");
  });

  it("fenêtre close : PROOF_EXPIRED reste dans errors mais authentic reste true", () => {
    const report = verifyDocument(makeProof(), keyset, { now: CLOSED_AT });
    expect(report.verdict).toBe("INVALID");
    expect(report.errors).toEqual(["PROOF_EXPIRED"]);
    expect(report.authentic).toBe(true);
    expect(report.execution_window).toEqual({
      state: "closed",
      closes_at: EXPIRES_AT,
    });
  });

  it("sans now, le verdict historique ne change pas et la fenêtre utilise l'horloge", () => {
    const proof = makeProof({ expiresAt: "2099-01-01T00:00:00Z" });
    const report = verifyDocument(proof, keyset);
    expect(report.verdict).toBe("VALID");
    expect(report.errors).toEqual([]);
    expect(report.execution_window).toEqual({
      state: "open",
      closes_at: "2099-01-01T00:00:00Z",
    });
  });

  it("sans now, une preuve échue garde le verdict historique mais sa fenêtre est close", () => {
    const proof = makeProof({
      issuedAt: "2020-01-01T00:00:00Z",
      expiresAt: "2020-01-01T01:00:00Z",
    });
    const report = verifyDocument(proof, keyset);
    expect(report.verdict).toBe("VALID");
    expect(report.errors).toEqual([]);
    expect(report.authentic).toBe(true);
    expect(report.execution_window).toEqual({
      state: "closed",
      closes_at: "2020-01-01T01:00:00Z",
    });
  });

  it("document sans expires_at lisible : fenêtre fermée par précaution, closes_at null", () => {
    const report = verifyDocument({}, keyset, { now: OPEN_AT });
    expect(report.verdict).toBe("INVALID");
    expect(report.authentic).toBe(false);
    expect(report.execution_window).toEqual({
      state: "closed",
      closes_at: null,
    });
  });

  it("expires_at non datable : fenêtre fermée par précaution, valeur non affichable masquée", () => {
    const report = verifyDocument({ expires_at: "not-a-date" }, keyset, {
      now: OPEN_AT,
    });
    expect(report.verdict).toBe("INVALID");
    expect(report.execution_window).toEqual({
      state: "closed",
      closes_at: null,
    });
  });
});

describe("ADR 0073 - trois états d'authenticité", () => {
  it("Authentique : preuve valide, même lorsque la fenêtre est close", () => {
    const report = verifyDocument(makeProof(), keyset, { now: CLOSED_AT });
    expect(report.authentic).toBe(true);
    expect(report.execution_window.state).toBe("closed");
  });

  it("Authenticité en cours de confirmation : ancre pending, signatures valides", () => {
    const proof = makeProof();
    const anchored = { ...proof, anchor: pendingAnchor(proof) };
    const report = verifyDocument(anchored, keyset, { now: OPEN_AT });
    expect(report.verdict).toBe("INCONCLUSIVE");
    expect(report.inconclusive).toEqual(["ANCHOR_UNCONFIRMED"]);
    expect(report.anchor.status).toBe("pending");
    expect(report.authentic).toBe(true);
  });

  it("Authenticité en cours de confirmation conserve authentic true même avec requireAnchor", () => {
    const proof = makeProof();
    const anchored = { ...proof, anchor: pendingAnchor(proof) };
    const report = verifyDocument(anchored, keyset, {
      now: OPEN_AT,
      requireAnchor: true,
    });
    expect(report.verdict).toBe("INVALID");
    expect(report.errors).toContain("ANCHOR_UNCONFIRMED");
    expect(report.authentic).toBe(true);
  });

  it("une ancre absente exigée par requireAnchor est un défaut d'authenticité", () => {
    const report = verifyDocument(makeProof(), keyset, {
      now: OPEN_AT,
      requireAnchor: true,
    });
    expect(report.verdict).toBe("INVALID");
    expect(report.errors).toContain("ANCHOR_REQUIRED");
    expect(report.authentic).toBe(false);
  });

  it("Non authentique - catégorie signature : ECDSA high-S refusé", () => {
    const proof = makeProof();
    const corrupted = structuredClone(proof);
    const signature = b64urlToBytes(corrupted.sig.es256.value);
    if (signature === null) throw new Error("fixture signature is invalid");
    const s = BigInt(
      `0x${Buffer.from(signature.subarray(32)).toString("hex")}`,
    );
    const highS = P256_ORDER - s;
    const highSSignature = Uint8Array.from(
      Buffer.concat([
        Buffer.from(signature.subarray(0, 32)),
        Buffer.from(highS.toString(16).padStart(64, "0"), "hex"),
      ]),
    );
    corrupted.sig.es256.value = bytesToB64url(highSSignature);
    const report = verifyDocument(corrupted, keyset, { now: OPEN_AT });
    expect(report.errors).toContain("ES256_HIGH_S");
    expect(report.authentic).toBe(false);
  });

  it("Non authentique - catégorie clé inconnue : les kid sont absents du jeu", () => {
    const unknownKeyset = {
      keys: keyset.keys.map((key) => ({
        ...key,
        kid: `unknown-${String(key.kid)}`,
      })),
    };
    const report = verifyDocument(makeProof(), unknownKeyset, {
      now: OPEN_AT,
    });
    expect(report.errors).toContain("ES256_KID_UNKNOWN");
    expect(report.errors).toContain("MLDSA_KID_UNKNOWN");
    expect(report.authentic).toBe(false);
  });

  it("Non authentique - catégorie contenu modifié : le sujet signé est altéré", () => {
    const altered = structuredClone(makeProof());
    altered.subject_ref = "operator-99";
    const report = verifyDocument(altered, keyset, { now: OPEN_AT });
    expect(report.errors).toContain("ES256_SIG_INVALID");
    expect(report.authentic).toBe(false);
  });

  it("Non authentique - catégorie liaison de l'action : action différente", () => {
    const report = verifyDocument(makeProof(), keyset, {
      now: OPEN_AT,
      binding: {
        action: "armoury.firearm.seize",
        context: CONTEXT,
        displayText: DISPLAY,
      },
    });
    expect(report.errors).toContain("ACTION_MISMATCH");
    expect(report.authentic).toBe(false);
  });

  it("Non authentique : ancre présente mais incohérente", () => {
    const proof = makeProof();
    const anchored = {
      ...proof,
      anchor: {
        ...pendingAnchor(proof),
        merkle_root: "0".repeat(64),
      },
    };
    const report = verifyDocument(anchored, keyset, { now: OPEN_AT });
    expect(report.errors).toContain("ANCHOR_INVALID");
    expect(report.authentic).toBe(false);
  });
});

describe("ADR 0073 - enveloppes et bundles v4", () => {
  it("bundle valide : authentic true et fenêtre de l'enveloppe ouverte", () => {
    const report = verifyDocument(makeBundle(), keyset, { now: OPEN_AT });
    expect(report.verdict).toBe("VALID");
    expect(report.authentic).toBe(true);
    expect(report.execution_window).toEqual({
      state: "open",
      closes_at: EXPIRES_AT,
    });
  });

  it("enveloppe seule : authentic true même si le verdict reste INCONCLUSIVE", () => {
    const bundle = makeBundle();
    const report = verifyDocument(bundle.envelope, keyset, { now: OPEN_AT });
    expect(report.verdict).toBe("INCONCLUSIVE");
    expect(report.inconclusive).toContain("MEMBERS_REQUIRED");
    expect(report.authentic).toBe(true);
  });

  it("enveloppe expirée : PROOF_EXPIRED est une fenêtre close, pas un défaut d'authenticité", () => {
    const report = verifyDocument(makeBundle(), keyset, { now: CLOSED_AT });
    expect(report.errors).toContain("PROOF_EXPIRED");
    expect(report.authentic).toBe(true);
    expect(report.execution_window.state).toBe("closed");
  });

  it("membre seul expiré : MEMBER_PROOF_INVALID reste inchangé, authentic true et fenêtre close à sa date", () => {
    const bundle = makeBundle("2026-06-01T00:15:00Z");
    const report = verifyDocument(bundle, keyset, { now: OPEN_AT });
    expect(report.verdict).toBe("INVALID");
    expect(report.errors).toContain("MEMBER_PROOF_INVALID");
    expect(report.errors).not.toContain("PROOF_EXPIRED");
    expect(report.authentic).toBe(true);
    expect(report.execution_window).toEqual({
      state: "closed",
      closes_at: "2026-06-01T00:15:00Z",
    });
  });

  it("membre dont la signature est invalide : authentic false", () => {
    const invalidBundle = JSON.parse(
      readFileSync("test/vectors/v4/invalid-member-sig.json", "utf8"),
    ) as unknown;
    const vectorKeyset = JSON.parse(
      readFileSync("test/vectors/v4/keys-v4-test.json", "utf8"),
    ) as unknown;
    const report = verifyDocument(invalidBundle, vectorKeyset, {
      now: new Date("2026-12-01T10:30:00.000Z"),
    });
    expect(report.errors).toContain("MEMBER_PROOF_INVALID");
    expect(report.authentic).toBe(false);
  });
});

describe("non-régression des points d'entrée publics", () => {
  it("verifyBundle reste une convenance exacte de verifyDocument", () => {
    const bundle = makeBundle();
    expect(verifyBundle(bundle, keyset, { now: OPEN_AT })).toEqual(
      verifyDocument(bundle, keyset, { now: OPEN_AT }),
    );
  });

  it("verifyBundleMembers garde son contrat public historique", () => {
    const bundle = makeBundle();
    expect(
      verifyBundleMembers(bundle.envelope, bundle.members, keyset, {
        now: OPEN_AT,
      }),
    ).toEqual({ valid: true, errors: [] });
  });

  it("une version de bundle future reste refusée sans changement de code", () => {
    const bundle = makeBundle();
    const future = { ...bundle, version: 2 };
    const report = verifyDocument(future, keyset, { now: OPEN_AT });
    expect(report.errors).toContain("UNSUPPORTED_VERSION");
    expect(report.errors).toContain("SCHEMA_INVALID");
    expect(report.authentic).toBe(false);
  });

  it("verifyProofV4 refuse directement une version d'enveloppe inconnue", () => {
    const envelope = makeBundle().envelope;
    const result = verifyProofV4({ ...envelope, v: 5 }, keyset);
    expect(result.valid).toBe(false);
    expect(result.errors).toEqual(["UNSUPPORTED_VERSION"]);
  });

  it("verifyProofV4 refuse une date signée non datable malgré la forme RFC 3339", () => {
    const envelope = makeBundle().envelope;
    const result = verifyProofV4(
      { ...envelope, issued_at: "2026-13-01T00:00:00Z" },
      keyset,
    );
    expect(result.valid).toBe(false);
    expect(result.errors).toContain("SCHEMA_INVALID");
  });
});

/* ------------------------------------------------------------------ */
/* Non-régression 2.1.0 : seuls authentic et execution_window sont     */
/* ajoutés ; tous les champs historiques sont comparés à une empreinte */
/* complète produite par la version 2.1.0 avant ce lot.                */
/* ------------------------------------------------------------------ */

const baseline = JSON.parse(
  readFileSync("test/vectors/report-v2.1-baseline.json", "utf8"),
) as { cases: Record<string, { report: unknown }> };

function readVector(path: string): unknown {
  return JSON.parse(readFileSync(path, "utf8"));
}

const vectorKeys = readVector("test/vectors/v4/keys-v4-test.json");
const vectorNow = new Date("2026-12-01T10:30:00.000Z");
const validVectorBundle = readVector(
  "test/vectors/v4/valid-approved-2of2.json",
) as { envelope: unknown };

function legacyCompatibilityReport(name: string): unknown {
  switch (name) {
    case "v1-valid-no-now":
      return verifyDocument(
        readVector("test/vectors/proof-v1-valid.json"),
        readVector("test/vectors/keys-test.json"),
      );
    case "v1-valid-before-expiry":
      return verifyDocument(
        readVector("test/vectors/proof-v1-valid.json"),
        readVector("test/vectors/keys-test.json"),
        { now: new Date("2026-01-01T00:00:00Z") },
      );
    case "v1-expired":
      return verifyDocument(
        readVector("test/vectors/proof-v1-valid.json"),
        readVector("test/vectors/keys-test.json"),
        { now: new Date("2026-06-01T00:00:01Z") },
      );
    case "v2-anchored-no-now":
      return verifyDocument(
        readVector("test/vectors/proof-v2-anchored.json"),
        readVector("test/vectors/keys-local.json"),
      );
    case "v3-valid-no-now":
      return verifyDocument(
        readVector("test/vectors/proof-v3-valid.json"),
        readVector("test/vectors/keys-v3-test.json"),
      );
    case "v4-envelope-alone":
      return verifyDocument(validVectorBundle.envelope, vectorKeys, {
        now: vectorNow,
      });
    case "v4-envelope-only":
      return verifyDocument(
        readVector("test/vectors/v4/valid-approved-2of2.json"),
        vectorKeys,
        {
          now: vectorNow,
          envelopeOnly: true,
        },
      );
    case "v4-require-anchor-absent":
      return verifyDocument(
        readVector("test/vectors/v4/valid-approved-2of2.json"),
        vectorKeys,
        {
          now: vectorNow,
          requireAnchor: true,
        },
      );
    case "v4-binding-mismatch":
      return verifyDocument(
        readVector("test/vectors/v4/valid-approved-2of2.json"),
        vectorKeys,
        {
          now: vectorNow,
          binding: {
            action: "other.action",
            context: {},
            displayText: "other",
          },
        },
      );
    case "v4-expired":
      return verifyDocument(
        readVector("test/vectors/v4/valid-approved-2of2.json"),
        vectorKeys,
        {
          now: new Date("2026-12-01T11:00:01.000Z"),
        },
      );
    case "malformed-empty":
      return verifyDocument({}, vectorKeys, { now: vectorNow });
    default:
      if (name.startsWith("v4-")) {
        return verifyDocument(
          readVector(`test/vectors/v4/${name.slice(3)}.json`),
          vectorKeys,
          { now: vectorNow },
        );
      }
      throw new Error(`missing compatibility case ${name}`);
  }
}

function withoutAdditiveFields(report: unknown): unknown {
  const copy = { ...(report as Record<string, unknown>) };
  delete copy.authentic;
  delete copy.execution_window;
  // ADR 0078 : champs additifs du rapport introduits par la signature
  // de lot SLH-DSA — le retrait suit la même convention que les champs
  // additifs précédents.
  delete copy.batch_signature;
  delete copy.keys;
  delete copy.warnings;
  return copy;
}

/* 2.4.2 ajoute des erreurs d'authenticité de liaison v4. Elles sont
 * volontaires et précises ; la comparaison à la baseline 2.1.0 les retire
 * uniquement pour les vecteurs historiques qui les déclenchent réellement,
 * après avoir vérifié leur présence. */
const SECURITY_242_ADDED_ERRORS: Record<string, readonly string[]> = {
  "v4-invalid-member-order": ["MEMBER_APPROVAL_MISMATCH"],
  "v4-invalid-envelope-altered": ["MEMBER_TENANT_MISMATCH"],
};

function withoutSecurity242AddedErrors(name: string, report: unknown): unknown {
  const copy = report as Record<string, unknown>;
  const added = SECURITY_242_ADDED_ERRORS[name] ?? [];
  if (added.length === 0) return copy;
  for (const code of added) {
    expect((copy.errors as string[]).includes(code)).toBe(true);
  }
  return {
    ...copy,
    errors: (copy.errors as string[]).filter((code) => !added.includes(code)),
  };
}

/* Le complément 2.4.2 impose l'unicité de chaque code dans errors. La
 * comparaison historique déduplique donc des deux côtés : elle continue de
 * vérifier la présence et l'ordre des premières occurrences, sans réintroduire
 * l'ancien défaut de duplication. */
function dedupedErrors(report: unknown): unknown {
  const copy = report as Record<string, unknown>;
  return { ...copy, errors: [...new Set(copy.errors as string[])] };
}

describe("non-régression 2.1.0 - champs historiques inchangés", () => {
  it.each(Object.keys(baseline.cases))("%s", (name) => {
    const current = legacyCompatibilityReport(name) as VerificationReport;
    expect(current.authentic).toBeDefined();
    expect(current.execution_window).toBeDefined();
    const historical = withoutSecurity242AddedErrors(
      name,
      withoutAdditiveFields(current),
    );
    expect(dedupedErrors(historical)).toEqual(
      dedupedErrors(baseline.cases[name]?.report),
    );
  });
});
