import { describe, expect, it } from "vitest";

/**
 * Les attestations SLH-DSA de ce fichier sont relues du cache commité.
 * Les racines sont déterministes ; seule la première création d'une
 * fixture nouvelle doit être enregistrée avec SLH_FIXTURE_RECORD=1.
 */
function itSlow(name: string, fn: () => void | Promise<void>): void {
  it(name, { timeout: 60_000 }, fn);
}

import {
  anchorKeysetSha256,
  keysetSha256,
  merkleLeafHash,
  merklePath,
  merkleRoot,
  signedPayload,
  verifyBatchSignature,
  verifyDocument,
  type AnchorKeyset,
  type ProofV4,
  type UnsignedProofV4,
} from "../src/index.js";
import {
  anchorKeyset,
  hex,
  makeSlhKey,
  signAttestation,
} from "./helpers/slh.js";
import {
  linkageKeyset,
  linkageSigners,
  makeLinkageBundle,
} from "./helpers/v4-linkage.js";
import { signTestProofV4 } from "./helpers/signer.js";

const NOW = new Date("2026-12-01T10:30:00.000Z");
const BATCH_ID = "anb_inclusion";
const MEMBER_BATCH_ID = "anb_member_inclusion";
const key = makeSlhKey();

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function payloadOf(document: Record<string, unknown>) {
  return signedPayload(
    document as unknown as Parameters<typeof signedPayload>[0],
  );
}

function twoLeafAnchor(document: Record<string, unknown>, batchId: string) {
  const leaf = merkleLeafHash(payloadOf(document));
  const sibling = merkleLeafHash(new TextEncoder().encode("inclusion sibling"));
  const leaves = [leaf, sibling];
  return {
    batch_id: batchId,
    merkle_root: hex(merkleRoot(leaves)),
    leaf_index: 0,
    leaf_count: 2,
    path: merklePath(leaves, 0).map(hex),
  };
}

const baseBundle = makeLinkageBundle();
const envelopeIssuedAt = baseBundle.envelope.issued_at;
const memberIssuedAt = baseBundle.members[0]?.issued_at;
if (envelopeIssuedAt !== "2026-12-01T10:05:00.000Z") {
  throw new Error("fixture envelope issued_at changed");
}
if (memberIssuedAt !== "2026-12-01T10:05:00.000Z") {
  throw new Error("fixture member issued_at changed");
}
const periodStart = new Date(Date.parse(envelopeIssuedAt) - 24 * 3600 * 1000)
  .toISOString()
  .replace(/\.\d{3}Z$/, "Z");
const keysOpen: AnchorKeyset = anchorKeyset(key, [{ start: periodStart }]);
const keysFuture: AnchorKeyset = anchorKeyset(key, [
  { start: "2027-01-01T00:00:00Z" },
]);

function deterministicEnvelope(changes: Record<string, unknown> = {}): ProofV4 {
  const unsigned = clone(baseBundle.envelope) as unknown as Record<
    string,
    unknown
  >;
  delete unsigned.sig;
  delete unsigned.anchor;
  // Les signatures ECDSA des membres sont aléatoires ; leurs empreintes ne
  // doivent donc pas entrer dans cette fixture. Les identifiants restent ceux
  // du lot, mais les empreintes sont des constantes : la racine attestée est
  // stable et l'attestation SLH-DSA peut être relue du cache commité.
  unsigned.approvals = (
    unsigned.approvals as readonly Record<string, unknown>[]
  ).map((entry, index) => ({
    ...entry,
    sha256: String(index + 1).repeat(64),
  }));
  Object.assign(unsigned, changes);
  return signTestProofV4(
    unsigned as unknown as UnsignedProofV4,
    linkageSigners,
  );
}

function honestEnvelopeCase() {
  const signed = deterministicEnvelope();
  const anchor = twoLeafAnchor(
    signed as unknown as Record<string, unknown>,
    BATCH_ID,
  );
  const document = {
    ...(signed as unknown as Record<string, unknown>),
    anchor,
  };
  const attestation = signAttestation(key, {
    batch_id: BATCH_ID,
    merkle_root: anchor.merkle_root,
    created_at: envelopeIssuedAt,
  });
  return { document, anchor, attestation };
}

function tamperedActionCase() {
  const honest = honestEnvelopeCase();
  const tampered = deterministicEnvelope({
    action: "armoury.firearm.release.tampered",
  });
  return {
    ...honest,
    document: {
      ...(tampered as unknown as Record<string, unknown>),
      anchor: honest.anchor,
    },
  };
}

function mutatedAnchorCase(
  mutate: (anchor: Record<string, unknown>) => Record<string, unknown>,
) {
  const honest = honestEnvelopeCase();
  return {
    ...honest,
    document: {
      ...(honest.document as Record<string, unknown>),
      anchor: mutate(clone(honest.anchor)),
    },
  };
}

function documentOptions(strict: boolean) {
  return {
    now: NOW,
    strict,
    expectedKeysetSha256: keysetSha256(linkageKeyset),
    expectedAnchorKeysetSha256: anchorKeysetSha256(keysOpen),
  };
}

describe("sécurité 2.4.3 — le document attesté doit être dans le lot", () => {
  itSlow(
    "document honnête : verified sans erreur, strict et non strict",
    () => {
      const { document, attestation } = honestEnvelopeCase();
      for (const strict of [false, true]) {
        const result = verifyBatchSignature(document, [attestation], keysOpen, {
          now: NOW,
          strict,
        });
        expect(result.status).toBe("verified");
        expect(result.detail).toBe("verified");
        expect(result.errors).toEqual([]);
        expect(result.warnings).toEqual([]);
        expect(result.inPeriod).toBe(true);

        const report = verifyDocument(document, linkageKeyset, {
          ...documentOptions(strict),
          attestations: [attestation],
          anchorKeys: keysOpen,
        });
        expect(report.errors).toEqual([]);
        expect(report.batch_signature.status).toBe("verified");
        expect(report.batch_signature.detail).toBe("verified");
      }
    },
  );

  itSlow(
    "attestation valide ou invalide : le rapport n'expose aucune clé interne",
    () => {
      const { document, attestation } = honestEnvelopeCase();
      const invalidAttestation = clone(attestation);
      invalidAttestation.sig.value = "A".repeat(attestation.sig.value.length);
      const validResult = verifyBatchSignature(
        document,
        [attestation],
        keysOpen,
        { now: NOW },
      );
      const invalidResult = verifyBatchSignature(
        document,
        [invalidAttestation],
        keysOpen,
        { now: NOW },
      );
      expect(validResult.status).toBe("verified");
      expect(invalidResult.status).toBe("invalid");
      for (const result of [validResult, invalidResult]) {
        expect(Object.keys(result)).toEqual([
          "status",
          "anchored",
          "attestationPresent",
          "batchId",
          "detail",
          "signedAtMs",
          "inPeriod",
          "errors",
          "warnings",
        ]);
      }
    },
  );

  itSlow(
    "action modifiée avec ancre conservée : document_not_in_batch, strict et non strict",
    () => {
      const { document, attestation } = tamperedActionCase();
      for (const strict of [false, true]) {
        const result = verifyBatchSignature(document, [attestation], keysOpen, {
          now: NOW,
          strict,
        });
        expect(result.status).toBe("invalid");
        expect(result.detail).toBe("document_not_in_batch");
        expect(result.errors).toEqual(["BATCH_SIG_INVALID"]);
        expect(result.warnings).toEqual([]);

        const report = verifyDocument(document, linkageKeyset, {
          ...documentOptions(strict),
          attestations: [attestation],
          anchorKeys: keysOpen,
        });
        expect(report.errors).toEqual(["ANCHOR_INVALID", "BATCH_SIG_INVALID"]);
        expect(report.batch_signature.status).toBe("invalid");
        expect(report.batch_signature.detail).toBe("document_not_in_batch");
      }
    },
  );

  it.each([
    [
      "leaf_index",
      (anchor: Record<string, unknown>) => ({ ...anchor, leaf_index: 1 }),
    ],
    [
      "leaf_count",
      (anchor: Record<string, unknown>) => ({ ...anchor, leaf_count: 3 }),
    ],
    [
      "path",
      (anchor: Record<string, unknown>) => ({
        ...anchor,
        path: ["00".repeat(32)],
      }),
    ],
  ] as const)(
    "%s incohérent : document_not_in_batch en appel direct et via verifyDocument",
    (_name, mutate) => {
      const { document, attestation } = mutatedAnchorCase(mutate);
      for (const strict of [false, true]) {
        const result = verifyBatchSignature(document, [attestation], keysOpen, {
          now: NOW,
          strict,
        });
        expect(result.status).toBe("invalid");
        expect(result.detail).toBe("document_not_in_batch");
        expect(result.errors).toEqual(["BATCH_SIG_INVALID"]);
        expect(result.warnings).toEqual([]);

        const report = verifyDocument(document, linkageKeyset, {
          ...documentOptions(strict),
          attestations: [attestation],
          anchorKeys: keysOpen,
        });
        expect(report.errors).toEqual(["ANCHOR_INVALID", "BATCH_SIG_INVALID"]);
        expect(report.batch_signature.status).toBe("invalid");
        expect(report.batch_signature.detail).toBe("document_not_in_batch");
      }
    },
  );

  itSlow(
    "membre v4 dont l'ancre ne l'inclut pas : BATCH_SIG_INVALID est remonté",
    () => {
      const full = clone(baseBundle);
      const member = full.members[0] as unknown as Record<string, unknown>;
      const anchor = twoLeafAnchor(member, MEMBER_BATCH_ID);
      member.anchor = { ...anchor, leaf_index: 1 };
      const attestation = signAttestation(key, {
        batch_id: MEMBER_BATCH_ID,
        merkle_root: anchor.merkle_root,
        created_at: memberIssuedAt,
      });
      for (const strict of [false, true]) {
        const report = verifyDocument(full, linkageKeyset, {
          ...documentOptions(strict),
          attestations: [attestation],
          anchorKeys: keysOpen,
        });
        expect(report.errors).toEqual([
          "MEMBER_ANCHOR_INVALID",
          "BATCH_SIG_INVALID",
        ]);
      }
    },
  );

  itSlow(
    "choix de règle figé : hors strict, une attestation valide hors période reste verified avec inPeriod false",
    () => {
      const { document, attestation } = honestEnvelopeCase();
      const result = verifyBatchSignature(document, [attestation], keysFuture, {
        now: NOW,
      });
      expect(result.status).toBe("verified");
      expect(result.errors).toEqual([]);
      expect(result.warnings).toEqual([]);
      expect(result.inPeriod).toBe(false);
    },
  );
});
