import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

/**
 * SLH-DSA-SHA2-192s signe en plusieurs secondes en JavaScript pur :
 * les tests qui déclenchent une signature nouvelle (non mémoïsée)
 * reçoivent un timeout large, contenu à ces fichiers — le schéma
 * testé est lent par construction, le timeout global reste inchangé.
 */
function itSlow(name: string, fn: () => void | Promise<void>): void {
  it(name, { timeout: 60_000 }, fn);
}

import {
  anchorKeysetSha256,
  keysetSha256,
  merkleLeafHash,
  merkleRoot,
  signedPayload,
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

function hexOf(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

/** Enveloppe v4 valide, ancrée dans un lot d'une feuille. */
function anchoredEnvelope() {
  const env = clone(bundle.envelope);
  const leaf = merkleLeafHash(
    signedPayload(env as unknown as Parameters<typeof signedPayload>[0]),
  );
  const root = merkleRoot([leaf]);
  return {
    ...env,
    anchor: {
      batch_id: "anb_doc",
      merkle_root: hexOf(root),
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

// La date signée de l'enveloppe v4 de test est couverte par une période
// ouverte en deçà — NOW est le temps de référence des fixtures.
const envIssuedAt = (bundle.envelope as { issued_at: string }).issued_at;
const periodStart = new Date(Date.parse(envIssuedAt) - 24 * 3600 * 1000)
  .toISOString()
  .replace(/\.\d{3}Z$/, "Z");
const keysOpen: AnchorKeyset = anchorKeyset(key, [{ start: periodStart }]);

describe("verifyDocument — signature de lot, rapport", () => {
  itSlow(
    "sans attestations ni clés : section non évaluée, verdict inchangé",
    () => {
      const report = verifyDocument(clone(bundle.envelope), keyset, {
        now: NOW,
      });
      expect(report.batch_signature.evaluated).toBe(false);
      expect(report.batch_signature.status).toBe("not_evaluated");
      expect(report.keys.proof_keyset_origin).toBe("undeclared");
      expect(report.keys.anchor_keyset_origin).toBe("absent");
      expect(report.warnings).toEqual([]);
      // Le comportement sans les nouvelles options est strictement celui d'avant.
      expect(report.errors).toEqual([]);
    },
  );

  itSlow("attestation valide : status verified dans le rapport", () => {
    const doc = anchoredEnvelope();
    const att = attestationFor(doc, envIssuedAt);
    const report = verifyDocument(doc, keyset, {
      now: NOW,
      attestations: [att],
      anchorKeys: keysOpen,
    });
    expect(report.errors).toEqual([]);
    expect(report.batch_signature.status).toBe("verified");
    expect(report.batch_signature.attestation_present).toBe(true);
    expect(report.batch_signature.batch_id).toBe("anb_doc");
  });

  itSlow("attestation invalide : verdict INVALID + BATCH_SIG_INVALID", () => {
    const doc = anchoredEnvelope();
    const att = attestationFor(doc, envIssuedAt);
    att.sig.value = att.sig.value.slice(0, -8) + "AAAAAAAA";
    const report = verifyDocument(doc, keyset, {
      now: NOW,
      attestations: [att],
      anchorKeys: keysOpen,
    });
    expect(report.verdict).toBe("INVALID");
    expect(report.errors).toContain("BATCH_SIG_INVALID");
  });

  itSlow(
    "délai écoulé sans attestation, non strict : avertissement porté au rapport",
    () => {
      const doc = anchoredEnvelope();
      // graceMs à 1 ms : le délai est écoulé sans déplacer l'instant de
      // référence au-delà de l'expiration des preuves de test.
      const report = verifyDocument(doc, keyset, {
        now: NOW,
        attestations: [],
        anchorKeys: keysOpen,
        batchSigGraceMs: 1,
      });
      expect(report.batch_signature.status).toBe("overdue");
      expect(report.warnings).toContain("BATCH_SIG_OVERDUE");
      expect(report.errors).toEqual([]);
    },
  );

  itSlow("mode strict sans attestation : INVALID + BATCH_SIG_REQUIRED", () => {
    const doc = anchoredEnvelope();
    const report = verifyDocument(doc, keyset, {
      now: NOW,
      attestations: [],
      anchorKeys: keysOpen,
      strict: true,
      batchSigGraceMs: 1,
      keyOrigin: "pinned",
      anchorKeyOrigin: "pinned",
      expectedKeysetSha256: keysetSha256(keyset),
      expectedAnchorKeysetSha256: anchorKeysetSha256(keysOpen),
    });
    expect(report.verdict).toBe("INVALID");
    expect(report.errors).toContain("BATCH_SIG_REQUIRED");
  });

  itSlow(
    "mode strict avec attestation valide et clés épinglées : pas d'erreur batch",
    () => {
      const doc = anchoredEnvelope();
      const att = attestationFor(doc, envIssuedAt);
      const report = verifyDocument(doc, keyset, {
        now: NOW,
        attestations: [att],
        anchorKeys: keysOpen,
        strict: true,
        expectedKeysetSha256: keysetSha256(keyset),
        expectedAnchorKeysetSha256: anchorKeysetSha256(keysOpen),
      });
      expect(report.errors).toEqual([]);
      expect(report.batch_signature.status).toBe("verified");
    },
  );
});

describe("verifyDocument — confiance des clés (D6)", () => {
  itSlow(
    "strict sans épinglage ni comparaison : KEY_ORIGIN_INSUFFICIENT",
    () => {
      const doc = anchoredEnvelope();
      const att = attestationFor(doc, envIssuedAt);
      const report = verifyDocument(doc, keyset, {
        now: NOW,
        attestations: [att],
        anchorKeys: keysOpen,
        strict: true,
        keyOrigin: "export_snapshot",
        anchorKeyOrigin: "export_snapshot",
      });
      expect(report.errors).toContain("KEY_ORIGIN_INSUFFICIENT");
      expect(report.keys.proof_keyset_origin).toBe("export_snapshot");
    },
  );

  itSlow("strict avec comparaison conforme : pas d'erreur d'origine", () => {
    const doc = anchoredEnvelope();
    const att = attestationFor(doc, envIssuedAt);
    const report = verifyDocument(doc, keyset, {
      now: NOW,
      attestations: [att],
      anchorKeys: keysOpen,
      strict: true,
      comparisonKeyset: clone(keyset),
      comparisonAnchorKeyset: clone(keysOpen),
    });
    expect(report.errors).toEqual([]);
    expect(report.keys.comparison).toBe("match");
  });

  itSlow(
    "comparaison divergente : KEY_COMPARISON_MISMATCH même hors strict",
    () => {
      const doc = anchoredEnvelope();
      const att = attestationFor(doc, envIssuedAt);
      const divergent = clone(keysOpen);
      divergent.signing_periods = [{ start: "2030-01-01T00:00:00Z" }];
      const report = verifyDocument(doc, keyset, {
        now: NOW,
        attestations: [att],
        anchorKeys: keysOpen,
        comparisonAnchorKeyset: divergent,
      });
      expect(report.errors).toContain("KEY_COMPARISON_MISMATCH");
      expect(report.keys.comparison).toBe("mismatch");
    },
  );

  itSlow("document de clés d'ancrage malformé : ANCHOR_KEYS_INVALID", () => {
    const report = verifyDocument(clone(bundle.envelope), keyset, {
      now: NOW,
      anchorKeys: { format: "hcs-witness-anchor-keys/v1" },
    });
    expect(report.errors).toContain("ANCHOR_KEYS_INVALID");
  });

  itSlow("épinglage d'ancrage divergent : ANCHOR_KEYS_PIN_MISMATCH", () => {
    const report = verifyDocument(clone(bundle.envelope), keyset, {
      now: NOW,
      anchorKeys: keysOpen,
      expectedAnchorKeysetSha256: "00".repeat(32),
    });
    expect(report.errors).toContain("ANCHOR_KEYS_PIN_MISMATCH");
  });
});

describe("verifyDocument — membres d'un bundle", () => {
  itSlow(
    "une attestation invalide sur le lot d'un membre est rattrapée",
    () => {
      const full = clone(bundle);
      const member = full.members[0] as Record<string, unknown>;
      const leaf = merkleLeafHash(
        signedPayload(member as unknown as Parameters<typeof signedPayload>[0]),
      );
      const root = merkleRoot([leaf]);
      member.anchor = {
        batch_id: "anb_member",
        merkle_root: hexOf(root),
        leaf_index: 0,
        leaf_count: 1,
        path: [],
      };
      const att = signAttestation(key, {
        batch_id: "anb_member",
        merkle_root: hexOf(root),
        created_at: envIssuedAt,
      });
      att.sig.value = att.sig.value.slice(0, -8) + "AAAAAAAA";
      const report = verifyDocument(full, keyset, {
        now: NOW,
        attestations: [att],
        anchorKeys: keysOpen,
      });
      expect(report.errors).toContain("BATCH_SIG_INVALID");
    },
  );
});

describe("verifyDocument — hex helper sanity", () => {
  itSlow("hex produit 64 caractères pour une racine", () => {
    expect(hex(merkleRoot([merkleLeafHash(new Uint8Array([1]))]))).toHaveLength(
      64,
    );
  });
});
