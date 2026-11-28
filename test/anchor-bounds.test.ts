import { readFileSync } from "node:fs";

import { describe, expect, it, vi } from "vitest";

/* Compteur de travail : le module de hachage est espionné pour la
 *  vérification d'ancre. Compte à partir de l'armement ; au-delà de
 *  10 000 appels, lève « budget dépassé » — sur le code non borné
 *  d'origine, la recherche explose ce budget en quelques millisecondes
 *  (rouge reproductible et rapide) ; sur le code corrigé, une entrée
 *  hors bornes est rejetée AVANT tout calcul : zéro appel. Le timeout
 *  explicite garantit qu'une régression échoue au lieu de bloquer. */
const meter = vi.hoisted(() => ({ armed: false, count: 0 }));

vi.mock("../src/hash.js", async (importOriginal) => {
  const original = await importOriginal<typeof import("../src/hash.js")>();
  return {
    ...original,
    sha256: (data: Uint8Array): Uint8Array => {
      if (meter.armed) {
        meter.count += 1;
        if (meter.count > 10_000) {
          throw new Error("budget dépassé");
        }
      }
      return original.sha256(data);
    },
  };
});

import {
  merkleLeafHash,
  merklePath,
  merkleRoot,
  signedPayload,
  verifyAnchor,
  type Proof,
} from "../src/index.js";

function hex(b: Uint8Array): string {
  return Buffer.from(b).toString("hex");
}

const vector = JSON.parse(
  readFileSync("test/vectors/proof-v1-valid.json", "utf8"),
) as Proof;

function anchoredProof(root: Uint8Array, index: number, path: Uint8Array[]) {
  return {
    ...vector,
    anchor: {
      batch_id: "anb_test",
      merkle_root: hex(root),
      leaf_index: index,
      path: path.map(hex),
    },
  };
}

function batchOf5() {
  const leaf = merkleLeafHash(signedPayload(vector));
  const leaves = [
    merkleLeafHash(new Uint8Array([1])),
    merkleLeafHash(new Uint8Array([2])),
    leaf,
    merkleLeafHash(new Uint8Array([3])),
    merkleLeafHash(new Uint8Array([4])),
  ];
  return { root: merkleRoot(leaves), path: merklePath(leaves, 2) };
}

/** Mesure les appels de hachage de fn — laisse remonter « budget
 *  dépassé » : c'est le rouge recherché sur le code d'origine. */
function countHashes(fn: () => void): number {
  meter.count = 0;
  meter.armed = true;
  try {
    fn();
  } finally {
    meter.armed = false;
  }
  return meter.count;
}

const T = { timeout: 2000 };

describe("verifyAnchor — rejet hors bornes sans aucun calcul", () => {
  it(
    "profondeur de chemin 25 : zéro appel de hachage, inclusion false",
    T,
    () => {
      /* Le compteur est pré-armé à la limite du budget : le PREMIER
       *  hachage le fait dépasser. Sur le code d'origine, verifyAnchor
       *  hache la feuille avant la recherche — hors de tout catch
       *  interne — l'erreur « budget dépassé » s'échappe en
       *  millisecondes : rouge rapide et reproductible. Sur le code
       *  corrigé, le rejet précède tout calcul : aucun hachage, le
       *  budget n'est jamais atteint. Le timeout est le filet de
       *  sécurité si une régression réintroduisait une boucle. */
      /* Construction AVANT l'armement : le premier hachage mesuré
       *  est celui que verifyAnchor ferait sur l'entrée hostile. */
      const proof = anchoredProof(
        merkleRoot([merkleLeafHash(signedPayload(vector))]),
        0,
        Array.from({ length: 25 }, () => new Uint8Array(32).fill(7)),
      );
      meter.count = 10_000;
      meter.armed = true;
      let r: ReturnType<typeof verifyAnchor> | undefined;
      try {
        r = verifyAnchor(proof);
      } finally {
        meter.armed = false;
      }
      expect(meter.count).toBe(10_000);
      expect(r.present).toBe(true);
      expect(r.inclusion).toBe(false);
    },
  );

  it("leaf_index >= 2^24 : zéro appel de hachage, inclusion false", T, () => {
    const { root, path } = batchOf5();
    const proof = anchoredProof(root, 2, path);
    (proof.anchor as { leaf_index: number }).leaf_index = 2 ** 24;
    let r: ReturnType<typeof verifyAnchor> | undefined;
    const n = countHashes(() => {
      r = verifyAnchor(proof);
    });
    expect(n).toBe(0);
    expect(r?.present).toBe(true);
    expect(r?.inclusion).toBe(false);
  });

  it(
    "leaf_count hors bornes : zéro appel de hachage, inclusion false",
    T,
    () => {
      const { root, path } = batchOf5();
      for (const bad of [2, 2 ** 24 + 1]) {
        const proof = anchoredProof(root, 2, path);
        (proof.anchor as Record<string, unknown>).leaf_count = bad;
        let r: ReturnType<typeof verifyAnchor> | undefined;
        const n = countHashes(() => {
          r = verifyAnchor(proof);
        });
        expect(n).toBe(0);
        expect(r?.present).toBe(true);
        expect(r?.inclusion).toBe(false);
      }
    },
  );

  it("témoin : une entrée dans les bornes effectue bien du travail", T, () => {
    /* Sans ce témoin, les assertions « zéro appel » seraient vacues —
     *  le compteur observe ici un nombre non nul de hachages et la
     *  recherche bornée aboutit. */
    const { root, path } = batchOf5();
    const proof = anchoredProof(root, 2, path);
    let r: ReturnType<typeof verifyAnchor> | undefined;
    const n = countHashes(() => {
      r = verifyAnchor(proof);
    });
    expect(n).toBeGreaterThan(0);
    expect(r?.inclusion).toBe(true);
  });
});
