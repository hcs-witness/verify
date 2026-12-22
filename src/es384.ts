import {
  createHash,
  createPublicKey,
  verify as cryptoVerify,
} from "node:crypto";

import { b64urlToBytes, bytesToB64url } from "./base64.js";
import { canonicalBytes } from "./jcs.js";

const ES384_SIG_BYTES = 96;
const COORD_BYTES = 48;

/** Constantes publiques NIST de P-384 (secp384r1) : p, b et ordre n. */
const P =
  0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffffn;
const B =
  0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn;
const N =
  0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n;
/** Partie entière inférieure de n/2 : plus grand s admis (low-S). */
const HALF_N = N / 2n;

export type Es384Outcome = "ok" | "high_s" | "invalid";

function toBigInt(bytes: Uint8Array): bigint {
  return BigInt(`0x${Buffer.from(bytes).toString("hex")}`);
}

/** Vrai si (x, y) est un point affine de P-384, coordonnées réduites. */
export function isP384Point(x: string, y: string): boolean {
  const xBytes = b64urlToBytes(x);
  const yBytes = b64urlToBytes(y);
  if (xBytes?.length !== COORD_BYTES || yBytes?.length !== COORD_BYTES) {
    return false;
  }
  const xi = toBigInt(xBytes);
  const yi = toBigInt(yBytes);
  if (xi >= P || yi >= P) return false;
  return (yi * yi - (xi * xi * xi - 3n * xi + B)) % P === 0n;
}

/** Empreinte RFC 7638 d'une clé publique P-384. */
export function es384Kid(x: string, y: string): string {
  const thumbprint = canonicalBytes({ crv: "P-384", kty: "EC", x, y });
  return bytesToB64url(createHash("sha256").update(thumbprint).digest());
}

/**
 * ECDSA P-384 sur SHA-384(payload), signature brute r‖s de 96 octets.
 * Ordre des contrôles fixé par le contrat : longueur et bornes de r et
 * s, puis low-S, puis vérification. DER et toute autre forme refusées.
 */
export function verifyEs384(
  signature: string,
  payload: Uint8Array,
  key: { readonly x: string; readonly y: string },
): Es384Outcome {
  return verifyEs384Core(signature, payload, key, true);
}

/**
 * Variante sans l'exigence low-S : réservée au jeton BrowserGuard des
 * preuves v7, signé par jose sans normalisation. Les signatures Witness
 * passent toujours par verifyEs384, strictement low-S. Retourne
 * uniquement "ok" ou "invalid" : les deux formes de s sont acceptées.
 */
export function verifyEs384AnyS(
  signature: string,
  payload: Uint8Array,
  key: { readonly x: string; readonly y: string },
): "ok" | "invalid" {
  const outcome = verifyEs384Core(signature, payload, key, false);
  return outcome === "ok" ? "ok" : "invalid";
}

function verifyEs384Core(
  signature: string,
  payload: Uint8Array,
  key: { readonly x: string; readonly y: string },
  enforceLowS: boolean,
): Es384Outcome {
  const sig = b64urlToBytes(signature);
  if (sig?.length !== ES384_SIG_BYTES) return "invalid";
  const r = toBigInt(sig.subarray(0, COORD_BYTES));
  const s = toBigInt(sig.subarray(COORD_BYTES));
  if (r < 1n || r >= N || s < 1n || s >= N) return "invalid";
  if (enforceLowS && s > HALF_N) return "high_s";
  try {
    const pub = createPublicKey({
      key: { kty: "EC", crv: "P-384", x: key.x, y: key.y },
      format: "jwk",
    });
    return cryptoVerify(
      "sha384",
      payload,
      { key: pub, dsaEncoding: "ieee-p1363" },
      sig,
    )
      ? "ok"
      : "invalid";
  } catch {
    return "invalid";
  }
}
