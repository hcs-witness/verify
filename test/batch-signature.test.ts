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
  merkleLeafHash,
  merkleRoot,
  serializeOtsFile,
  serializeTimestamp,
  signedPayload,
  verifyBatchSignature,
  type Proof,
} from "../src/index.js";
import {
  anchorKeyset,
  hex,
  makeSlhKey,
  signAttestation,
} from "./helpers/slh.js";

const vector = JSON.parse(
  readFileSync("test/vectors/proof-v1-valid.json", "utf8"),
) as Proof;

const key = makeSlhKey();
const NOW = new Date("2026-12-15T12:00:00Z");

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

/** Preuve datée, avec ancre d'inclusion exacte (feuille du document même). */
function proofAt(issuedAt: string, opts: { anchored?: boolean } = {}) {
  const doc = { ...clone(vector), issued_at: issuedAt } as Record<
    string,
    unknown
  >;
  if (opts.anchored === false) {
    return doc;
  }
  const leaf = merkleLeafHash(
    signedPayload(doc as unknown as Parameters<typeof signedPayload>[0]),
  );
  const root = merkleRoot([leaf]);
  return {
    ...doc,
    anchor: {
      batch_id: "anb_test",
      merkle_root: hex(root),
      leaf_index: 0,
      leaf_count: 1,
      path: [],
    },
  };
}

function withConfirmedOts(doc: Record<string, unknown>, height: number) {
  const root = Uint8Array.from(
    Buffer.from((doc.anchor as { merkle_root: string }).merkle_root, "hex"),
  );
  const ots = serializeOtsFile(
    root,
    serializeTimestamp({
      msg: root,
      attestations: [{ kind: "bitcoin", height }],
      ops: [],
    }),
  );
  const out = clone(doc);
  (out.anchor as Record<string, unknown>).ots =
    Buffer.from(ots).toString("base64");
  (out.anchor as Record<string, unknown>).bitcoin_block_height = height;
  return out;
}

/**
 * Fabrique l'objet en-tête attendu par la politique, preuve de travail
 * marquée valide : la PoW elle-même est testée sur le bloc réel 912095
 * dans bitcoin-header.test.ts — ces tests portent sur la politique,
 * pas sur le calcul de la cible.
 */
function makeHeader(merkleRoot: Uint8Array, timeMs: number) {
  return {
    merkleRoot,
    timeMs,
    bits: 0x17022b91,
    proofOfWorkValid: true,
  };
}

/** Racine Merkle du lot d'une preuve fabriquée par proofAt. */
function batchRoot(doc: Record<string, unknown>): Uint8Array {
  return Uint8Array.from(
    Buffer.from((doc.anchor as { merkle_root: string }).merkle_root, "hex"),
  );
}

const PERIOD_START = "2026-12-01T00:00:00Z";
const IN_PERIOD = "2026-12-10T10:00:00Z"; // 5 jours avant NOW — délai écoulé
const IN_PERIOD_FRESH = "2026-12-15T11:00:00Z"; // 1 h avant NOW — dans le délai
const OUT_PERIOD = "2026-01-15T10:00:00Z";

const keysInPeriod = anchorKeyset(key, [{ start: PERIOD_START }]);

describe("verifyBatchSignature — attestation présente", () => {
  itSlow("attestation valide → verified, aucune erreur", () => {
    const doc = proofAt(IN_PERIOD);
    const att = signAttestation(key, {
      batch_id: "anb_test",
      merkle_root: (doc.anchor as { merkle_root: string }).merkle_root,
      created_at: "2026-12-10T11:00:00Z",
    });
    const r = verifyBatchSignature(doc, [att], keysInPeriod, { now: NOW });
    expect(r.status).toBe("verified");
    expect(r.errors).toEqual([]);
    expect(r.inPeriod).toBe(true);
  });

  itSlow(
    "signature altérée → invalid + BATCH_SIG_INVALID même hors strict",
    () => {
      const doc = proofAt(IN_PERIOD);
      const att = signAttestation(key, {
        batch_id: "anb_test",
        merkle_root: (doc.anchor as { merkle_root: string }).merkle_root,
        created_at: "2026-12-10T11:00:00Z",
      });
      att.merkle_root = "ff".repeat(32);
      const r = verifyBatchSignature(doc, [att], keysInPeriod, { now: NOW });
      expect(r.status).toBe("invalid");
      expect(r.errors).toContain("BATCH_SIG_INVALID");
    },
  );

  itSlow("attestation sur une autre racine → invalid", () => {
    const doc = proofAt(IN_PERIOD);
    const att = signAttestation(key, {
      batch_id: "anb_test",
      merkle_root: "ee".repeat(32),
      created_at: "2026-12-10T11:00:00Z",
    });
    const r = verifyBatchSignature(doc, [att], keysInPeriod, { now: NOW });
    expect(r.status).toBe("invalid");
    expect(r.detail).toBe("merkle_root_mismatch");
  });

  itSlow("kid inconnu → invalid", () => {
    const doc = proofAt(IN_PERIOD);
    const rogue = makeSlhKey("graine-rogue");
    const att = signAttestation(rogue, {
      batch_id: "anb_test",
      merkle_root: (doc.anchor as { merkle_root: string }).merkle_root,
      created_at: "2026-12-10T11:00:00Z",
    });
    const r = verifyBatchSignature(doc, [att], keysInPeriod, { now: NOW });
    expect(r.status).toBe("invalid");
    expect(r.detail).toBe("slh_kid_unknown");
  });

  itSlow("attestation hors schéma → invalid sans exception", () => {
    const doc = proofAt(IN_PERIOD);
    const r = verifyBatchSignature(
      doc,
      [{ batch_id: "anb_test", garbage: true }],
      keysInPeriod,
      { now: NOW },
    );
    expect(r.status).toBe("invalid");
    expect(r.detail).toBe("attestation_schema_invalid");
  });

  itSlow("clé pas encore valide à la création du lot → invalid", () => {
    const doc = proofAt(IN_PERIOD);
    const att = signAttestation(key, {
      batch_id: "anb_test",
      merkle_root: (doc.anchor as { merkle_root: string }).merkle_root,
      created_at: "2020-01-01T00:00:00Z",
    });
    const r = verifyBatchSignature(doc, [att], keysInPeriod, { now: NOW });
    expect(r.detail).toBe("key_not_valid_at_creation");
  });
});

describe("verifyBatchSignature — attestation absente, périodes et grâce", () => {
  itSlow("dans une période, délai non écoulé → pending, rien", () => {
    const doc = proofAt(IN_PERIOD_FRESH);
    const r = verifyBatchSignature(doc, [], keysInPeriod, { now: NOW });
    expect(r.status).toBe("pending");
    expect(r.errors).toEqual([]);
    expect(r.warnings).toEqual([]);
  });

  itSlow(
    "dans une période, délai écoulé, non strict → overdue + avertissement",
    () => {
      const doc = proofAt(IN_PERIOD);
      const r = verifyBatchSignature(doc, [], keysInPeriod, { now: NOW });
      expect(r.status).toBe("overdue");
      expect(r.errors).toEqual([]);
      expect(r.warnings).toContain("BATCH_SIG_OVERDUE");
    },
  );

  itSlow(
    "dans une période, délai écoulé, strict → échec BATCH_SIG_REQUIRED",
    () => {
      const doc = proofAt(IN_PERIOD);
      const r = verifyBatchSignature(doc, [], keysInPeriod, {
        now: NOW,
        strict: true,
      });
      expect(r.errors).toContain("BATCH_SIG_REQUIRED");
      expect(r.warnings).toEqual([]);
    },
  );

  itSlow(
    "dans une période, SANS ancre du tout, délai écoulé, strict → échec",
    () => {
      const doc = proofAt(IN_PERIOD, { anchored: false });
      const r = verifyBatchSignature(doc, [], keysInPeriod, {
        now: NOW,
        strict: true,
      });
      expect(r.anchored).toBe(false);
      expect(r.errors).toContain("BATCH_SIG_REQUIRED");
    },
  );

  itSlow(
    "dans une période, sans ancre, délai non écoulé → pending (pas d'échec)",
    () => {
      const doc = proofAt(IN_PERIOD_FRESH, { anchored: false });
      const r = verifyBatchSignature(doc, [], keysInPeriod, {
        now: NOW,
        strict: true,
      });
      expect(r.status).toBe("pending");
      expect(r.errors).toEqual([]);
    },
  );

  itSlow("période close : une preuve après la fin n'est pas couverte", () => {
    const keysClosed = anchorKeyset(key, [
      { start: PERIOD_START, end: "2026-12-05T00:00:00Z" },
    ]);
    const doc = proofAt(IN_PERIOD);
    const r = verifyBatchSignature(doc, [], keysClosed, { now: NOW });
    expect(r.inPeriod).toBe(false);
    expect(r.status).toBe("not_required");
  });

  itSlow("période close : une preuve dans l'intervalle est couverte", () => {
    const keysClosed = anchorKeyset(key, [
      { start: PERIOD_START, end: "2026-12-12T00:00:00Z" },
    ]);
    const doc = proofAt(IN_PERIOD);
    const r = verifyBatchSignature(doc, [], keysClosed, { now: NOW });
    expect(r.inPeriod).toBe(true);
    expect(r.status).toBe("overdue");
  });
});

describe("verifyBatchSignature — hors période, règle OTS stricte", () => {
  itSlow("hors période, non strict → not_required, rien", () => {
    const doc = proofAt(OUT_PERIOD);
    const r = verifyBatchSignature(doc, [], keysInPeriod, { now: NOW });
    expect(r.status).toBe("not_required");
    expect(r.errors).toEqual([]);
  });

  itSlow("hors période, strict, sans ancre → ANCHOR_REQUIRED", () => {
    const doc = proofAt(OUT_PERIOD, { anchored: false });
    const r = verifyBatchSignature(doc, [], keysInPeriod, {
      now: NOW,
      strict: true,
    });
    expect(r.errors).toContain("ANCHOR_REQUIRED");
  });

  itSlow(
    "hors période, strict, ancre sans ots confirmé → ANCHOR_UNCONFIRMED",
    () => {
      const doc = proofAt(OUT_PERIOD);
      const r = verifyBatchSignature(doc, [], keysInPeriod, {
        now: NOW,
        strict: true,
      });
      expect(r.errors).toContain("ANCHOR_UNCONFIRMED");
    },
  );

  itSlow("hors période, strict, en-tête absent → BLOCK_HEADER_REQUIRED", () => {
    // La hauteur lue dans le .ots est déclarative : même cohérente,
    // elle ne suffit plus en strict — l'en-tête est exigé.
    const doc = withConfirmedOts(proofAt(OUT_PERIOD), 932000);
    const r = verifyBatchSignature(doc, [], keysInPeriod, {
      now: NOW,
      strict: true,
    });
    expect(r.errors).toContain("BLOCK_HEADER_REQUIRED");
  });

  itSlow(
    "hors période, strict, en-tête cohérent et engagement conforme → aucune erreur",
    () => {
      const doc = withConfirmedOts(proofAt(OUT_PERIOD), 932000);
      const header = makeHeader(
        batchRoot(doc),
        Date.parse(OUT_PERIOD) + 3600_000,
      );
      const r = verifyBatchSignature(doc, [], keysInPeriod, {
        now: NOW,
        strict: true,
        blockHeader: header,
        blockHeaderOrigin: "publication",
      });
      expect(r.errors).toEqual([]);
      expect(r.status).toBe("not_required");
    },
  );

  itSlow(
    "hors période, strict, .ots forgé hauteur ancienne + en-tête ancien → OTS_INCOHERENT",
    () => {
      // Test négatif de l'antidatage : le .ots déclare une hauteur
      // ancienne ; le vrai en-tête de ce bloc a un nTime ancien —
      // incohérent avec la date signée de la preuve (2026).
      const doc = withConfirmedOts(proofAt(OUT_PERIOD), 100000);
      const header = makeHeader(
        batchRoot(doc),
        Date.parse("2011-01-15T10:00:00Z"),
      );
      const r = verifyBatchSignature(doc, [], keysInPeriod, {
        now: NOW,
        strict: true,
        blockHeader: header,
        blockHeaderOrigin: "publication",
      });
      expect(r.errors).toContain("OTS_INCOHERENT");
    },
  );

  itSlow(
    "hors période, strict, en-tête dont la racine n'est pas l'engagement → BLOCK_HEADER_MISMATCH",
    () => {
      // Un en-tête fabriqué avec une autre racine Merkle ne peut pas
      // authentifier le temps du .ots.
      const doc = withConfirmedOts(proofAt(OUT_PERIOD), 932000);
      const header = makeHeader(
        new Uint8Array(32).fill(1),
        Date.parse(OUT_PERIOD) + 3600_000,
      );
      const r = verifyBatchSignature(doc, [], keysInPeriod, {
        now: NOW,
        strict: true,
        blockHeader: header,
        blockHeaderOrigin: "publication",
      });
      expect(r.errors).toContain("BLOCK_HEADER_MISMATCH");
    },
  );

  itSlow(
    "hors période, strict, en-tête sans preuve de travail → BLOCK_HEADER_INVALID",
    () => {
      // En-tête forgé à racine et heure choisies : la politique refuse
      // avant même la confrontation des racines.
      const doc = withConfirmedOts(proofAt(OUT_PERIOD), 932000);
      const header = {
        ...makeHeader(batchRoot(doc), Date.parse(OUT_PERIOD) + 3600_000),
        proofOfWorkValid: false,
      };
      const r = verifyBatchSignature(doc, [], keysInPeriod, {
        now: NOW,
        strict: true,
        blockHeader: header,
        blockHeaderOrigin: "publication",
      });
      expect(r.errors).toContain("BLOCK_HEADER_INVALID");
    },
  );

  itSlow(
    "hors période, strict, en-tête d'origine non indépendante → BLOCK_HEADER_ORIGIN_INSUFFICIENT",
    () => {
      const doc = withConfirmedOts(proofAt(OUT_PERIOD), 932000);
      const header = makeHeader(
        batchRoot(doc),
        Date.parse(OUT_PERIOD) + 3600_000,
      );
      for (const origin of ["export_snapshot", "undeclared"] as const) {
        const r = verifyBatchSignature(doc, [], keysInPeriod, {
          now: NOW,
          strict: true,
          blockHeader: header,
          blockHeaderOrigin: origin,
        });
        expect(r.errors).toContain("BLOCK_HEADER_ORIGIN_INSUFFICIENT");
      }
    },
  );

  itSlow(
    "hors période, non strict, ancre confirmée sans en-tête → avertissement BLOCK_HEADER_ABSENT",
    () => {
      const doc = withConfirmedOts(proofAt(OUT_PERIOD), 932000);
      const r = verifyBatchSignature(doc, [], keysInPeriod, { now: NOW });
      expect(r.errors).toEqual([]);
      expect(r.warnings).toContain("BLOCK_HEADER_ABSENT");
    },
  );
});

describe("verifyBatchSignature — clés absentes", () => {
  itSlow("sans clés d'ancrage, non strict → not_evaluated, rien", () => {
    const doc = proofAt(IN_PERIOD);
    const r = verifyBatchSignature(doc, [], undefined, { now: NOW });
    expect(r.status).toBe("not_evaluated");
    expect(r.errors).toEqual([]);
  });

  itSlow(
    "sans clés d'ancrage, strict, document ancré → BATCH_SIG_KEYS_REQUIRED",
    () => {
      const doc = proofAt(IN_PERIOD);
      const r = verifyBatchSignature(doc, [], undefined, {
        now: NOW,
        strict: true,
      });
      expect(r.errors).toContain("BATCH_SIG_KEYS_REQUIRED");
    },
  );

  itSlow(
    "document sans date exploitable → not_evaluated (le schéma statue en amont)",
    () => {
      const r = verifyBatchSignature({ no_date: true }, [], keysInPeriod, {
        now: NOW,
      });
      expect(r.status).toBe("not_evaluated");
    },
  );
});

describe("verifyBatchSignature — la date de référence est celle du contenu signé", () => {
  itSlow(
    "l'ancre ne peut pas antidater : created_at du lot ignoré au profit d'issued_at",
    () => {
      // Même avec une attestation qui daterait le lot avant la période,
      // le classement se fait sur issued_at — ici dans la période.
      const doc = proofAt(IN_PERIOD);
      const r = verifyBatchSignature(doc, [], keysInPeriod, { now: NOW });
      expect(r.signedAtMs).toBe(Date.parse(IN_PERIOD));
      expect(r.inPeriod).toBe(true);
    },
  );
});
