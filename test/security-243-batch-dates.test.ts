import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

/**
 * SLH-DSA-SHA2-192s signe en plusieurs secondes en JavaScript pur :
 * ces tests lisent des attestations précalculées du cache commité,
 * mais un contenu nouveau peut coûter une signature lors de l'ajout
 * initial de la fixture.
 */
function itSlow(name: string, fn: () => void | Promise<void>): void {
  it(name, { timeout: 60_000 }, fn);
}

import {
  merkleLeafHash,
  merkleRoot,
  signedPayload,
  verifyBatchSignature,
  verifyDocument,
  type AnchorKeyset,
  type Keyset,
} from "../src/index.js";
import {
  anchorKeyset,
  hex,
  makeSlhKey,
  signAttestation,
} from "./helpers/slh.js";

function readVector(name: string): never {
  return JSON.parse(readFileSync(`test/vectors/v4/${name}`, "utf8")) as never;
}

const keyset = readVector("keys-v4-test.json") as Keyset;
const NOW = new Date(
  (readVector("verification-context.json") as { now: string }).now,
);
const bundle = readVector("valid-approved-2of2.json") as {
  envelope: Record<string, unknown>;
  members: Record<string, unknown>[];
};

const key = makeSlhKey();

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function payloadOf(document: Record<string, unknown>) {
  return signedPayload(
    document as unknown as Parameters<typeof signedPayload>[0],
  );
}

function anchoredEnvelope() {
  const envelope = clone(bundle.envelope);
  const leaf = merkleLeafHash(payloadOf(envelope));
  const root = merkleRoot([leaf]);
  return {
    ...envelope,
    anchor: {
      batch_id: "anb_doc",
      merkle_root: hex(root),
      leaf_index: 0,
      leaf_count: 1,
      path: [],
    },
  };
}

function attestationFor(doc: Record<string, unknown>, createdAt: string) {
  return signAttestation(key, {
    batch_id: "anb_doc",
    merkle_root: (doc.anchor as { merkle_root: string }).merkle_root,
    created_at: createdAt,
  });
}

function bundleWithAnchoredMember() {
  const full = clone(bundle);
  const member = full.members[0]!;
  const leaf = merkleLeafHash(payloadOf(member));
  const root = merkleRoot([leaf]);
  member.anchor = {
    batch_id: "anb_member",
    merkle_root: hex(root),
    leaf_index: 0,
    leaf_count: 1,
    path: [],
  };
  return full;
}

function memberAttestation(createdAt: string) {
  const full = bundleWithAnchoredMember();
  const member = full.members[0]!;
  return signAttestation(key, {
    batch_id: "anb_member",
    merkle_root: (member.anchor as { merkle_root: string }).merkle_root,
    created_at: createdAt,
  });
}

const envelopeIssuedAt = bundle.envelope.issued_at as string;
if (envelopeIssuedAt !== "2026-12-01T10:05:00.000Z") {
  throw new Error("fixture envelope issued_at changed; refresh boundaries");
}
const memberIssuedAt = bundle.members[0]?.issued_at as string;
if (memberIssuedAt !== "2026-12-01T10:00:00.000Z") {
  throw new Error("fixture member issued_at changed; refresh boundaries");
}

const periodStart = new Date(Date.parse(envelopeIssuedAt) - 24 * 3600 * 1000)
  .toISOString()
  .replace(/\.\d{3}Z$/, "Z");
const keysOpen: AnchorKeyset = anchorKeyset(key, [{ start: periodStart }]);
const keysFuture: AnchorKeyset = anchorKeyset(key, [
  { start: "2027-01-01T00:00:00Z" },
]);

describe("sécurité 2.4.3 — cohérence des dates d'attestation de lot", () => {
  itSlow("created_at exactement 60 s avant issued_at est accepté", () => {
    const doc = anchoredEnvelope();
    const att = attestationFor(doc, "2026-12-01T10:04:00.000Z");
    const result = verifyBatchSignature(doc, [att], keysOpen, { now: NOW });
    expect(result.status).toBe("verified");
    expect(result.detail).toBe("verified");
    expect(result.errors).toEqual([]);
    expect(result.warnings).toEqual([]);
  });

  itSlow(
    "created_at 60,001 s avant issued_at est invalide dans tous les modes",
    () => {
      const doc = anchoredEnvelope();
      const att = attestationFor(doc, "2026-12-01T10:03:59.999Z");
      for (const strict of [false, true]) {
        const result = verifyBatchSignature(doc, [att], keysOpen, {
          now: NOW,
          strict,
        });
        expect(result.status).toBe("invalid");
        expect(result.detail).toBe("attestation_predates_document");
        expect(result.errors).toEqual(["BATCH_SIG_INVALID"]);
        expect(result.warnings).toEqual([]);
      }
    },
  );

  itSlow(
    "created_at exactement graceMs après issued_at ne prévient pas",
    () => {
      const doc = anchoredEnvelope();
      const att = attestationFor(doc, "2026-12-02T10:05:00.000Z");
      const result = verifyBatchSignature(doc, [att], keysOpen, { now: NOW });
      expect(result.status).toBe("verified");
      expect(result.errors).toEqual([]);
      expect(result.warnings).toEqual([]);
    },
  );

  itSlow(
    "created_at graceMs + 1 ms après issued_at produit BATCH_SIG_LATE sans changer le verdict",
    () => {
      const doc = anchoredEnvelope();
      const att = attestationFor(doc, "2026-12-02T10:05:00.001Z");
      for (const strict of [false, true]) {
        const result = verifyBatchSignature(doc, [att], keysOpen, {
          now: NOW,
          strict,
        });
        expect(result.status).toBe("verified");
        expect(result.detail).toBe("verified");
        expect(result.errors).toEqual([]);
        expect(result.warnings).toEqual(["BATCH_SIG_LATE"]);
      }
    },
  );

  itSlow(
    "strict hors période : une attestation valide ne dispense plus du contrôle d'ancrage",
    () => {
      const doc = anchoredEnvelope();
      const att = attestationFor(doc, envelopeIssuedAt);
      const result = verifyBatchSignature(doc, [att], keysFuture, {
        now: NOW,
        strict: true,
      });
      expect(result.status).toBe("verified");
      expect(result.detail).toBe("verified");
      expect(result.errors).toEqual(["ANCHOR_UNCONFIRMED"]);
      expect(result.warnings).toEqual([]);
    },
  );

  itSlow("strict hors période : une attestation invalide reste invalid", () => {
    const doc = anchoredEnvelope();
    const att = attestationFor(doc, envelopeIssuedAt);
    att.sig.value = `${att.sig.value.slice(0, -8)}AAAAAAAA`;
    const result = verifyBatchSignature(doc, [att], keysFuture, {
      now: NOW,
      strict: true,
    });
    expect(result.status).toBe("invalid");
    expect(result.errors).toEqual(["BATCH_SIG_INVALID"]);
  });

  itSlow(
    "hors strict hors période : une attestation valide reste verified sans erreur",
    () => {
      const doc = anchoredEnvelope();
      const att = attestationFor(doc, envelopeIssuedAt);
      const result = verifyBatchSignature(doc, [att], keysFuture, {
        now: NOW,
      });
      expect(result.status).toBe("verified");
      expect(result.errors).toEqual([]);
      expect(result.warnings).toEqual([]);
    },
  );

  itSlow(
    "la règle d'antériorité est aussi appliquée aux membres d'un lot v4",
    () => {
      const full = bundleWithAnchoredMember();
      const att = memberAttestation("2026-12-01T09:58:59.999Z");
      const report = verifyDocument(full, keyset, {
        now: NOW,
        attestations: [att],
        anchorKeys: keysOpen,
      });
      expect(report.verdict).toBe("INVALID");
      expect(report.errors).toEqual(["BATCH_SIG_INVALID"]);
    },
  );

  itSlow(
    "BATCH_SIG_LATE est aussi remonté pour les membres d'un lot v4",
    () => {
      const full = bundleWithAnchoredMember();
      const att = memberAttestation("2026-12-02T10:00:00.001Z");
      const report = verifyDocument(full, keyset, {
        now: NOW,
        attestations: [att],
        anchorKeys: keysOpen,
      });
      expect(report.errors).toEqual([]);
      expect(report.warnings).toEqual(["BATCH_SIG_LATE"]);
    },
  );
});
