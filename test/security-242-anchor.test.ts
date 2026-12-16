import { describe, expect, it } from "vitest";

import {
  merkleLeafHash,
  merkleNodeHash,
  signedPayload,
  verifyAnchor,
  type UnsignedProofV1,
} from "../src/index.js";

const proofBase = { v: 1 } as UnsignedProofV1;

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

function splitK(n: number): number {
  let k = 1;
  while (k * 2 < n) {
    k *= 2;
  }
  return k;
}

interface TestMerkleNode {
  readonly hash: Uint8Array;
  readonly count: number;
  readonly left?: TestMerkleNode;
  readonly right?: TestMerkleNode;
}

function buildTestTree(leaves: readonly Uint8Array[]): TestMerkleNode {
  if (leaves.length === 1) {
    return { hash: leaves[0]!, count: 1 };
  }
  const k = splitK(leaves.length);
  const left = buildTestTree(leaves.slice(0, k));
  const right = buildTestTree(leaves.slice(k));
  return {
    hash: merkleNodeHash(left.hash, right.hash),
    count: leaves.length,
    left,
    right,
  };
}

function replaceLeaf(
  node: TestMerkleNode,
  index: number,
  leaf: Uint8Array,
): { hash: Uint8Array; path: Uint8Array[] } {
  if (node.left === undefined || node.right === undefined) {
    return { hash: leaf, path: [] };
  }
  if (index < node.left.count) {
    const child = replaceLeaf(node.left, index, leaf);
    return {
      hash: merkleNodeHash(child.hash, node.right.hash),
      path: [...child.path, node.right.hash],
    };
  }
  const child = replaceLeaf(node.right, index - node.left.count, leaf);
  return {
    hash: merkleNodeHash(node.left.hash, child.hash),
    path: [...child.path, node.left.hash],
  };
}

describe("sécurité 2.4.2 — leaf_count absent sans recherche exponentielle", () => {
  it("path hostile de 24 éléments : refus en moins d'une seconde", () => {
    const proof = {
      ...proofBase,
      anchor: {
        batch_id: "anb_hostile",
        merkle_root: "00".repeat(32),
        leaf_index: 0,
        path: Array.from({ length: 24 }, () => "00".repeat(32)),
      },
    };
    const started = performance.now();
    const result = verifyAnchor(proof);
    const elapsedMs = performance.now() - started;
    expect(result.inclusion).toBe(false);
    expect(elapsedMs).toBeLessThan(1000);
  });

  it(
    "tous les arbres de 1 à 300 feuilles et tous les index gardent l'inclusion",
    { timeout: 30_000 },
    () => {
      const actualLeaf = merkleLeafHash(signedPayload(proofBase));
      const filler = Array.from({ length: 300 }, (_, i) =>
        merkleLeafHash(new Uint8Array([i % 256, Math.floor(i / 256)])),
      );
      for (let count = 1; count <= 300; count += 1) {
        const tree = buildTestTree(filler.slice(0, count));
        for (let index = 0; index < count; index += 1) {
          const replaced = replaceLeaf(tree, index, actualLeaf);
          const proof = {
            ...proofBase,
            anchor: {
              batch_id: "anb_test",
              merkle_root: hex(replaced.hash),
              leaf_index: index,
              path: replaced.path.map(hex),
            },
          };
          expect(
            verifyAnchor(proof).inclusion,
            `tree ${String(count)} leaf ${String(index)}`,
          ).toBe(true);
        }
      }
    },
  );
});
