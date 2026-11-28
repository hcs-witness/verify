import { merkleLeafHash, verifyMerkleInclusion } from "./merkle.js";
import { allAttestations, bitcoinBlockHeight, parseOtsFile } from "./ots.js";
import { isProof, signedPayload, type Proof } from "./schema.js";

export interface AnchorResult {
  /** La preuve porte un champ anchor bien formé. */
  readonly present: boolean;
  /** Inclusion Merkle feuille → racine vérifiée hors ligne. */
  readonly inclusion: boolean;
  /** Le fichier .ots atteste bien la racine Merkle. */
  readonly otsMatchesRoot: boolean | undefined;
  /** Hauteur de bloc attestée par l'attestation Bitcoin du .ots. */
  readonly bitcoinBlockHeight: number | undefined;
  /** URIs des calendriers en attestation « pending ». */
  readonly pendingCalendars: readonly string[];
}

function b64ToBytes(b64: string): Uint8Array | undefined {
  try {
    return Uint8Array.from(Buffer.from(b64, "base64"));
  } catch {
    return undefined;
  }
}

function hexToBytes(hex: string): Uint8Array {
  return Uint8Array.from(hex.match(/../g) ?? [], (pair) =>
    Number.parseInt(pair, 16),
  );
}

function bytesEq(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b.at(i));
}

/**
 * Vérifie hors ligne l'ancrage d'une preuve : inclusion Merkle de la
 * feuille (SHA-256(0x00‖SHA-256(signedPayload))) vers merkle_root, puis
 * lecture du fichier .ots embarqué : sa racine attestée doit égaler
 * merkle_root ; la hauteur de bloc en est extraite. Aucun réseau.
 */
/** Borne sur l'index de feuille et la taille de lot candidate : les
 *  valeurs viennent du document vérifié — sans borne, une entrée
 *  hostile y déposerait des valeurs astronomiques et la recherche de
 *  la taille du lot ne terminerait pas en temps utile. Ces bornes
 *  excèdent largement toute taille de lot réelle. */
const MAX_LEAF_COUNT = 2 ** 24;
/** Borne sur la profondeur du chemin : 2^24 feuilles au maximum. */
const MAX_PATH_DEPTH = 24;

export function verifyAnchor(proof: unknown): AnchorResult {
  const empty: AnchorResult = {
    present: false,
    inclusion: false,
    otsMatchesRoot: undefined,
    bitcoinBlockHeight: undefined,
    pendingCalendars: [],
  };
  if (!isProof(proof)) {
    return empty;
  }
  const p: Proof = proof;
  const anchor = p.anchor;
  if (anchor === undefined) {
    return empty;
  }
  /* Rejet AVANT tout calcul pour les entrées hors bornes : ancrage
   *  présent mais incohérent — inclusion non vérifiable. */
  const rejected: AnchorResult = { ...empty, present: true };
  if (
    !Number.isInteger(anchor.leaf_index) ||
    anchor.leaf_index < 0 ||
    anchor.leaf_index >= MAX_LEAF_COUNT ||
    anchor.path.length > MAX_PATH_DEPTH ||
    (anchor.leaf_count !== undefined &&
      (!Number.isInteger(anchor.leaf_count) ||
        anchor.leaf_count <= anchor.leaf_index ||
        anchor.leaf_count > MAX_LEAF_COUNT))
  ) {
    return rejected;
  }
  const root = hexToBytes(anchor.merkle_root);
  const leaf = merkleLeafHash(signedPayload(p));
  const path = anchor.path.map(hexToBytes);

  /* leaf_count transporté (nouveaux ancrages) : vérification directe,
   *  sans recherche — sa cohérence est validée plus haut, jamais de
   *  repli sur la recherche. Absente (anciens ancrages), la recherche
   *  bornée prend le relais : un chemin de longueur L ne peut couvrir
   *  qu'un lot dont la taille est dans ]index, index+2^L] et la
   *  vérification n'aboutit que pour la vraie. */
  let inclusion = false;
  if (anchor.leaf_count !== undefined) {
    inclusion = verifyMerkleInclusion(
      leaf,
      anchor.leaf_index,
      anchor.leaf_count,
      path,
      root,
    );
  } else {
    const maxCount = Math.min(
      anchor.leaf_index + 2 ** path.length,
      MAX_LEAF_COUNT,
    );
    for (let count = anchor.leaf_index + 1; count <= maxCount; count += 1) {
      if (verifyMerkleInclusion(leaf, anchor.leaf_index, count, path, root)) {
        inclusion = true;
        break;
      }
    }
  }

  let otsMatchesRoot: boolean | undefined;
  let height: number | undefined;
  const pending: string[] = [];
  if (anchor.ots !== undefined) {
    const bytes = b64ToBytes(anchor.ots);
    try {
      if (bytes === undefined) throw new Error("bad base64");
      const ots = parseOtsFile(bytes);
      otsMatchesRoot = bytesEq(ots.fileDigest, root);
      height = bitcoinBlockHeight(ots.timestamp);
      for (const { attestation } of allAttestations(ots.timestamp)) {
        if (attestation.kind === "pending" && attestation.uri !== undefined) {
          pending.push(attestation.uri);
        }
      }
    } catch {
      otsMatchesRoot = false;
    }
  }

  return {
    present: true,
    inclusion,
    otsMatchesRoot,
    bitcoinBlockHeight: height,
    pendingCalendars: pending,
  };
}
