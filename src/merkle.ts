import { sha256 } from "./hash.js";

/**
 * Arbre de Merkle de type RFC 6962 (Certificate Transparency) avec
 * séparation de domaine :
 *   feuille = SHA-256(0x00 ‖ SHA-256(signedPayload))
 *   nœud    = SHA-256(0x01 ‖ gauche ‖ droite)
 * Nombre impair de feuilles : la dernière est promue (règle DTR, le
 * plus grand k = 2^m < n), jamais dupliquée.
 */

export function merkleLeafHash(signedPayload: Uint8Array): Uint8Array {
  return sha256(Uint8Array.from([0x00, ...sha256(signedPayload)]));
}

export function merkleNodeHash(
  left: Uint8Array,
  right: Uint8Array,
): Uint8Array {
  return sha256(Uint8Array.from([0x01, ...left, ...right]));
}

function bytesEq(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b.at(i));
}

/** Plus grande puissance de 2 strictement inférieure à n (n > 1). */
function splitK(n: number): number {
  let k = 1;
  while (k * 2 < n) {
    k *= 2;
  }
  return k;
}

/** Hash d'un sous-arbre DTR sur des feuilles déjà hachées. */
function subtreeHash(leaves: readonly Uint8Array[]): Uint8Array {
  const n = leaves.length;
  if (n === 0) {
    throw new Error("empty subtree");
  }
  if (n === 1) {
    const leaf = leaves[0];
    if (leaf === undefined) {
      throw new Error("missing leaf");
    }
    return leaf;
  }
  const k = splitK(n);
  return merkleNodeHash(
    subtreeHash(leaves.slice(0, k)),
    subtreeHash(leaves.slice(k)),
  );
}

/** Racine Merkle d'une liste de feuilles déjà hachées (merkleLeafHash). */
export function merkleRoot(leaves: readonly Uint8Array[]): Uint8Array {
  return subtreeHash(leaves);
}

/**
 * Chemin d'inclusion (audit path) de la feuille `index`, dans l'ordre
 * de remontée vers la racine : PATH(m, D[n]) = PATH(m, D[0:k]) : MTH(D[k:n])
 * pour m < k (RFC 6962 §2.1.1).
 */
export function merklePath(
  leaves: readonly Uint8Array[],
  index: number,
): Uint8Array[] {
  const n = leaves.length;
  if (index < 0 || index >= n) {
    throw new Error("leaf index out of range");
  }
  const path: Uint8Array[] = [];
  const walk = (lo: number, count: number, idx: number): void => {
    if (count === 1) {
      return;
    }
    const k = splitK(count);
    if (idx < k) {
      walk(lo, k, idx);
      path.push(subtreeHash(leaves.slice(lo + k, lo + count)));
    } else {
      walk(lo + k, count - k, idx - k);
      path.push(subtreeHash(leaves.slice(lo, lo + k)));
    }
  };
  walk(0, n, index);
  return path;
}

/**
 * Vérification hors ligne : la feuille `leaf` (déjà hachée par
 * merkleLeafHash) remonte-t-elle à `root` via `path` ? Miroir exact de
 * merklePath : chaque entrée du chemin est consommée une fois, dans
 * l'ordre.
 */
export function verifyMerkleInclusion(
  leaf: Uint8Array,
  index: number,
  leafCount: number,
  path: readonly Uint8Array[],
  root: Uint8Array,
): boolean {
  const pathList: readonly Uint8Array[] = path;
  if (
    !(leaf instanceof Uint8Array) ||
    !(root instanceof Uint8Array) ||
    !Array.isArray(path) ||
    pathList.some((step) => !(step instanceof Uint8Array)) ||
    !Number.isSafeInteger(leafCount) ||
    !Number.isSafeInteger(index) ||
    leafCount < 1 ||
    index < 0 ||
    index >= leafCount
  ) {
    return false;
  }
  let consumed = 0;
  const walk = (count: number, idx: number): Uint8Array | undefined => {
    if (count === 1) {
      return leaf;
    }
    const k = splitK(count);
    // Miroir de merklePath : le sous-arbre porteur d'abord (il consomme
    // les entrées profondes), puis le sibling de CE niveau. Un chemin
    // tronqué ou creux est une entrée invalide, jamais une exception.
    let current: Uint8Array | undefined;
    let sibling: Uint8Array | undefined;
    if (idx < k) {
      current = walk(k, idx);
      if (current === undefined) return undefined;
      sibling = pathList.at(consumed);
      if (sibling === undefined) return undefined;
      consumed += 1;
      return merkleNodeHash(current, sibling);
    }
    current = walk(count - k, idx - k);
    if (current === undefined) return undefined;
    sibling = pathList.at(consumed);
    if (sibling === undefined) return undefined;
    consumed += 1;
    return merkleNodeHash(sibling, current);
  };
  const computed = walk(leafCount, index);
  return (
    computed !== undefined &&
    consumed === pathList.length &&
    bytesEq(computed, root)
  );
}
