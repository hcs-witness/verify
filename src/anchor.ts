import { canonicalBytes, NonJsonValueError } from "./jcs.js";
import { merkleLeafHash, verifyMerkleInclusion } from "./merkle.js";
import {
  allAttestations,
  bitcoinBlockHeight,
  OtsError,
  parseOtsFile,
} from "./ots.js";

export type AnchorStatus = "absent" | "invalid" | "pending" | "confirmed";

export interface AnchorResult {
  /** La preuve porte un champ anchor. */
  readonly present: boolean;
  /** Inclusion Merkle feuille → racine vérifiée hors ligne. */
  readonly inclusion: boolean;
  /** Le fichier .ots atteste bien la racine Merkle. */
  readonly otsMatchesRoot: boolean | undefined;
  /** Hauteur de bloc attestée par l'attestation Bitcoin du .ots. */
  readonly bitcoinBlockHeight: number | undefined;
  /**
   * Message attesté par l'attestation Bitcoin du .ots — le repli final
   * de ses opérations (txid de la transaction d'engagement, ou racine
   * Merkle du bloc pour une preuve étendue). undefined hors attestation
   * Bitcoin confirmée.
   */
  readonly bitcoinCommitment: Uint8Array | undefined;
  /** URIs des calendriers en attestation « pending ». */
  readonly pendingCalendars: readonly string[];
  /** Verdict d'ancrage exploitable par verifyDocument. */
  readonly status: AnchorStatus;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hexToBytes(hex: unknown): Uint8Array | undefined {
  if (typeof hex !== "string" || !/^[0-9a-f]{64}$/.test(hex)) {
    return undefined;
  }
  return Uint8Array.from(hex.match(/../g) ?? [], (pair) =>
    Number.parseInt(pair, 16),
  );
}

function bytesEq(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b.at(i));
}

/** Bornes contre les valeurs hostiles non bornées. */
const MAX_LEAF_COUNT = 2 ** 24;
const MAX_PATH_DEPTH = 24;

function result(
  status: AnchorStatus,
  values: Partial<Omit<AnchorResult, "status">> = {},
): AnchorResult {
  return {
    present: status !== "absent",
    inclusion: false,
    otsMatchesRoot: undefined,
    bitcoinBlockHeight: undefined,
    bitcoinCommitment: undefined,
    pendingCalendars: [],
    ...values,
    status,
  };
}

/**
 * Vérifie hors ligne l'ancrage d'une preuve v1-v4 : inclusion Merkle de
 * la feuille (SHA-256(0x00‖SHA-256(signedPayload))) vers merkle_root,
 * puis cohérence du fichier .ots embarqué avec cette racine. Aucun
 * réseau. Les erreurs OtsError attendues sur entrée malformée donnent
 * une ancre invalide ; les exceptions internes ne sont pas masquées.
 */
export function verifyAnchor(proof: unknown): AnchorResult {
  if (!isObject(proof) || proof.anchor === undefined) {
    return result("absent");
  }
  const invalid = result("invalid");
  const anchor = proof.anchor;
  if (!isObject(anchor)) {
    return invalid;
  }
  const root = hexToBytes(anchor.merkle_root);
  if (root === undefined) {
    return invalid;
  }
  if (
    typeof anchor.leaf_index !== "number" ||
    !Number.isInteger(anchor.leaf_index) ||
    anchor.leaf_index < 0 ||
    anchor.leaf_index >= MAX_LEAF_COUNT
  ) {
    return invalid;
  }
  if (!Array.isArray(anchor.path) || anchor.path.length > MAX_PATH_DEPTH) {
    return invalid;
  }
  const path: Uint8Array[] = [];
  for (const step of anchor.path) {
    const bytes = hexToBytes(step);
    if (bytes === undefined) {
      return invalid;
    }
    path.push(bytes);
  }
  if (
    anchor.leaf_count !== undefined &&
    (typeof anchor.leaf_count !== "number" ||
      !Number.isInteger(anchor.leaf_count) ||
      anchor.leaf_count <= anchor.leaf_index ||
      anchor.leaf_count > MAX_LEAF_COUNT)
  ) {
    return invalid;
  }

  const unsigned = { ...proof };
  delete unsigned.sig;
  delete unsigned.anchor;
  let payload: Uint8Array;
  try {
    payload = canonicalBytes(unsigned);
  } catch (error) {
    if (error instanceof NonJsonValueError) {
      return invalid;
    }
    throw error;
  }
  const leaf = merkleLeafHash(payload);

  /* leaf_count transporté (nouveaux ancrages) : vérification directe.
   * Absent (anciens ancrages), recherche bornée de la taille du lot. */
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
  if (!inclusion) {
    return invalid;
  }

  if (anchor.ots === undefined) {
    return result("pending", { inclusion: true });
  }
  if (typeof anchor.ots !== "string") {
    return invalid;
  }

  let otsMatchesRoot: boolean;
  let height: number | undefined;
  let commitment: Uint8Array | undefined;
  const pending: string[] = [];
  try {
    const bytes = Uint8Array.from(Buffer.from(anchor.ots, "base64"));
    const ots = parseOtsFile(bytes);
    otsMatchesRoot = bytesEq(ots.fileDigest, root);
    if (otsMatchesRoot) {
      height = bitcoinBlockHeight(ots.timestamp);
      for (const { msg, attestation } of allAttestations(ots.timestamp)) {
        if (attestation.kind === "pending" && attestation.uri !== undefined) {
          pending.push(attestation.uri);
        }
        if (
          attestation.kind === "bitcoin" &&
          attestation.height === height &&
          commitment === undefined
        ) {
          commitment = msg;
        }
      }
    }
  } catch (error) {
    if (error instanceof OtsError) {
      return result("invalid", { inclusion: true, otsMatchesRoot: false });
    }
    throw error;
  }
  if (!otsMatchesRoot) {
    return result("invalid", { inclusion: true, otsMatchesRoot: false });
  }
  if (height === undefined) {
    return result("pending", {
      inclusion: true,
      otsMatchesRoot: true,
      pendingCalendars: pending,
    });
  }
  return result("confirmed", {
    inclusion: true,
    otsMatchesRoot: true,
    bitcoinBlockHeight: height,
    bitcoinCommitment: commitment,
    pendingCalendars: pending,
  });
}
