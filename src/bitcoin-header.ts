/**
 * En-tête de bloc Bitcoin (80 octets), fourni par l'appelant — la
 * bibliothèque reste sans réseau (ADR 0078, D9). La hauteur lue dans
 * le fichier .ots est déclarative : en mode strict, l'en-tête est la
 * seule source de temps et d'engagement retenue.
 *
 * Sémantique de l'engagement (python-opentimestamps, notary.py,
 * BitcoinBlockHeaderAttestation) : le message attesté par
 * l'attestation Bitcoin du .ots — le repli final de ses opérations —
 * est la racine Merkle de l'en-tête du bloc, car la chaîne
 * d'opérations du .ots inclut le chemin Merkle intra-bloc jusqu'à la
 * racine.
 *
 * Un en-tête étant falsifiable à coût nul hors preuve de travail, le
 * haché double SHA-256 de l'en-tête est vérifié contre la cible
 * compacte nBits, avec une difficulté plancher documentée adaptée à
 * la période : le plancher est le QUART de la difficulté du bloc
 * mainnet 912095 (août 2025), calcul ci-dessous — jamais la
 * difficulté exacte du bloc, qui refuserait un en-tête réel après
 * toute baisse de difficulté. La valeur est un paramètre pour les
 * usages sur d'autres périodes.
 */
import { createHash } from "node:crypto";

export interface BitcoinBlockHeader {
  /** Racine Merkle des transactions du bloc, ordre interne du protocole. */
  readonly merkleRoot: Uint8Array;
  /** Champ nTime de l'en-tête, en millisecondes Unix. */
  readonly timeMs: number;
  /** Champ nBits brut (4 octets, ordre de l'en-tête). */
  readonly bits: number;
}

/**
 * nBits du bloc mainnet 912095 (2025-08-28) : RÉFÉRENCE du plancher
 * de difficulté pour les en-têtes présentés comme postérieurs à cette
 * période.
 */
export const DIFFICULTY_FLOOR_REFERENCE_BITS = 0x17022b91;

/**
 * Diviseur du plancher : la difficulté plancher est la difficulté du
 * bloc de référence DIVISÉE par cette valeur — la cible plancher est
 * donc la cible de référence multipliée par 4. Calcul : la difficulté
 * est inversement proportionnelle à la cible, un quart de difficulté
 * vaut donc une cible quatre fois plus large.
 *
 * Raison. Le plancher n'est pas la difficulté exacte du bloc de
 * référence : la difficulté Bitcoin peut baisser (ajustements tous
 * les 2016 blocs), et un plancher sans marge refuserait des en-têtes
 * réels postérieurs à toute baisse. Le protocole borne chaque
 * ajustement à un facteur 4 ; une baisse de 75 % d'un coup n'a
 * jamais été observée (dernière forte baisse : −11,16 % au bloc
 * 935424, février 2026), le quart laisse donc une marge réaliste.
 * Le plancher ne sert qu'à interdire les en-têtes forgés à coût nul
 * (difficulté 1 ou symbolique) ; la garde principale contre un
 * en-tête choisi reste l'exigence d'une origine indépendante en mode
 * strict (D9), le coût d'une difficulté crédible dépassant de toute
 * façon les moyens d'un faussaire d'export.
 */
export const DIFFICULTY_FLOOR_DIVISOR = 4n;

/** Cible plancher : cible de référence multipliée par le diviseur. */
export function difficultyFloorTarget(
  referenceBits: number = DIFFICULTY_FLOOR_REFERENCE_BITS,
): bigint {
  return targetFromBits(referenceBits) * DIFFICULTY_FLOOR_DIVISOR;
}

function sha256(data: Uint8Array): Uint8Array {
  return createHash("sha256").update(data).digest();
}

/** Décode la cible compacte nBits en entier 256 bits. */
export function targetFromBits(bits: number): bigint {
  if ((bits & 0x00800000) !== 0) return 0n;
  const exponent = bits >>> 24;
  const mantissa = bits & 0x007fffff;
  if (exponent <= 3) {
    return BigInt(mantissa >>> (8 * (3 - exponent)));
  }
  return BigInt(mantissa) << BigInt(8 * (exponent - 3));
}

/** Haché de bloc (double SHA-256) comme entier, ordre interne petit-boutien. */
function headerHashInt(bytes: Uint8Array): bigint {
  const hash = sha256(sha256(bytes));
  let out = 0n;
  for (let i = hash.length - 1; i >= 0; i -= 1) {
    out = (out << 8n) | BigInt(hash.at(i) ?? 0);
  }
  return out;
}

export interface ParsedHeaderOptions {
  /** nBits de référence du plancher — défaut
   *  DIFFICULTY_FLOOR_REFERENCE_BITS ; la cible plancher est sa cible
   *  multipliée par DIFFICULTY_FLOOR_DIVISOR. */
  readonly difficultyFloorReferenceBits?: number;
  /** Ne pas vérifier la preuve de travail (tests de structure seule). */
  readonly skipProofOfWork?: boolean;
}

export interface BitcoinBlockHeaderCheck extends BitcoinBlockHeader {
  /** Le haché double SHA-256 vérifie la cible nBits et le plancher. */
  readonly proofOfWorkValid: boolean;
}

/**
 * Parse un en-tête de 80 octets et vérifie sa preuve de travail :
 * haché double SHA-256 sous la cible compacte nBits, elle-même au
 * moins aussi dure que le plancher documenté. Aucune validation de
 * chaîne (chaînage, médiane temporelle) — hors de portée hors ligne.
 */
export function parseBitcoinBlockHeader(
  bytes: Uint8Array,
  opts: ParsedHeaderOptions = {},
): BitcoinBlockHeaderCheck | undefined {
  if (bytes.length !== 80) {
    return undefined;
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const merkleRoot = bytes.slice(36, 68);
  const timeMs = view.getUint32(68, true) * 1000;
  const bits = view.getUint32(72, true);
  // Fenêtre de sanité : le champ nTime est un uint32 non nul, et les
  // blocs n'existent pas avant le bloc genesis (2009-01-03).
  if (timeMs < 1231006505000) {
    return undefined;
  }
  let proofOfWorkValid = false;
  if (opts.skipProofOfWork !== true) {
    const target = targetFromBits(bits);
    const floorTarget = difficultyFloorTarget(
      opts.difficultyFloorReferenceBits ?? DIFFICULTY_FLOOR_REFERENCE_BITS,
    );
    // Cible au moins aussi dure que le plancher, haché sous la cible,
    // et cible strictement positive.
    proofOfWorkValid =
      target > 0n && target <= floorTarget && headerHashInt(bytes) <= target;
  }
  return { merkleRoot, timeMs, bits, proofOfWorkValid };
}

/** Parse un en-tête encodé en hexadécimal (160 caractères). */
export function parseBitcoinBlockHeaderHex(
  hex: string,
  opts: ParsedHeaderOptions = {},
): BitcoinBlockHeaderCheck | undefined {
  if (!/^[0-9a-fA-F]{160}$/.test(hex)) {
    return undefined;
  }
  const bytes = Uint8Array.from(hex.match(/../g) ?? [], (pair) =>
    Number.parseInt(pair, 16),
  );
  return parseBitcoinBlockHeader(bytes, opts);
}
