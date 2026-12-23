/**
 * Émetteur BrowserGuard de test : clé ES384 dérivée d'une graine,
 * jetons JWT compacts signés en ieee-p1363 SANS normalisation low-S —
 * comme l'émetteur réel (jose sur node:crypto). La forme haute ou
 * basse de s est choisie explicitement par le test.
 */
import {
  createECDH,
  createHash,
  createPrivateKey,
  sign as nodeSign,
} from "node:crypto";

import {
  approvalNonce,
  bytesToB64url,
  type BrowserGuardPresence,
} from "../../src/index.js";
import { P384_ORDER, withS } from "./signer-v2.js";

export interface BrowserGuardEmitter {
  readonly kid: string;
  readonly jwk: {
    kty: "EC";
    crv: "P-384";
    x: string;
    y: string;
    kid: string;
    use: "sig";
    alg: "ES384";
  };
  /** Signe un jeton ; highS force la forme haute de s (n - s). */
  signToken(
    payload: Record<string, unknown>,
    opts?: {
      highS?: boolean;
      headerOverrides?: Record<string, unknown>;
      signingInputOverride?: string;
    },
  ): string;
}

export function makeEmitter(seed: string): BrowserGuardEmitter {
  const d = createHash("sha384").update(`${seed}|bg-es384`).digest();
  d[0] = 0;
  const ecdh = createECDH("secp384r1");
  ecdh.setPrivateKey(d);
  const pub = ecdh.getPublicKey(null, "uncompressed");
  const x = pub.subarray(1, 49).toString("base64url");
  const y = pub.subarray(49).toString("base64url");
  const key = createPrivateKey({
    key: { kty: "EC", crv: "P-384", x, y, d: d.toString("base64url") },
    format: "jwk",
  });
  const kid = createHash("sha256")
    .update(JSON.stringify({ crv: "P-384", kty: "EC", x, y }))
    .digest()
    .toString("base64url");
  const jwk = {
    kty: "EC" as const,
    crv: "P-384" as const,
    x,
    y,
    kid,
    use: "sig" as const,
    alg: "ES384" as const,
  };
  return {
    kid,
    jwk,
    signToken(payload, opts = {}) {
      const header = {
        alg: "ES384",
        typ: "JWT",
        kid,
        ...(opts.headerOverrides ?? {}),
      };
      const segment = (value: unknown) =>
        Buffer.from(JSON.stringify(value)).toString("base64url");
      const signingInput =
        opts.signingInputOverride ?? `${segment(header)}.${segment(payload)}`;
      const sig = nodeSign("sha384", new TextEncoder().encode(signingInput), {
        key,
        dsaEncoding: "ieee-p1363",
      });
      const s = BigInt(`0x${sig.subarray(48).toString("hex")}`);
      const isHigh = s > P384_ORDER / 2n;
      let finalSig: Uint8Array = sig;
      if (opts.highS === true && !isHigh) {
        finalSig = withS(sig, P384_ORDER - s);
      }
      if (opts.highS !== true && isHigh) {
        finalSig = withS(sig, P384_ORDER - s);
      }
      return `${signingInput}.${bytesToB64url(finalSig)}`;
    },
  };
}

/** approval_id de unsignedV5(1) dans signer-v2 : la quasi-totalité
 *  des preuves de test le portent. */
export const DEFAULT_APPROVAL_ID = "apr_00000000000000000000000001";

/** Sel fixe des tests, base64url canonique de 32 octets : le vecteur
 *  du contrat est calculé avec lui (voir browserguard-binding-v7). */
export const DEFAULT_NONCE_SALT = "t_PcJ-AQnAMWv7AITHjMTomxSR0AiXXBFAMyF7mmWAM";

/** Claims conformes à la forme relue dans la route de l'émetteur :
 *  les cinq claims inscrits dans la preuve, plus `iss`, `aud` et
 *  `nonce` que le jeton porte sans être inscrits. Le nonce est la
 *  liaison recomposable : base64url(SHA-256(JCS([domaine, approval_id,
 *  sel]))), calculé par approvalNonce de la bibliothèque. */
export function emitterClaims(
  overrides: Record<string, unknown> = {},
  approvalId: string = DEFAULT_APPROVAL_ID,
  salt: string = DEFAULT_NONCE_SALT,
): Record<string, unknown> {
  return {
    iss: "https://api.hcs-u7.com/hv",
    aud: "https://witness.hcs-u7.com",
    sub: `pi1_${"a".repeat(43)}`,
    iat: 1782000000,
    exp: 1782000300,
    jti: "3f6f0b16-ee2f-4a6d-8f2f-9a1d6a2c0f4e",
    nonce: approvalNonce(approvalId, salt),
    presence: {
      v: 1,
      behavioral_since: 1781999000000,
      active_since: 1781999400000,
      last_evidence_at: 1781999980000,
      coverage_bps_30m: 9333,
      window_minutes: 30,
      idle_gap_count: 2,
      epoch: 3,
      generation: 1,
    },
    ...overrides,
  };
}

/** Claims inscrits dans la preuve : exactement les cinq vérifiés. */
export function proofClaims(payload: Record<string, unknown>): {
  sub: string;
  presence: unknown;
  iat: number;
  exp: number;
  jti: string;
} {
  return {
    sub: payload.sub as string,
    presence: payload.presence,
    iat: payload.iat as number,
    exp: payload.exp as number,
    jti: payload.jti as string,
  };
}

/* iat par défaut = 2026-06-21T00:00:00Z, exp +300 s ; la consommation
 *  par défaut, 00:02:30Z, est dans la fenêtre. Les cas négatifs passent
 *  leurs propres instants. */
export function makeBrowserGuardPresence(
  emitter: BrowserGuardEmitter,
  payloadOverrides: Record<string, unknown> = {},
  signOpts: Parameters<BrowserGuardEmitter["signToken"]>[1] = {},
  consumedAt = "2026-06-21T00:02:30Z",
  binding: { approvalId?: string; salt?: string } = {},
): BrowserGuardPresence {
  const approvalId = binding.approvalId ?? DEFAULT_APPROVAL_ID;
  const salt = binding.salt ?? DEFAULT_NONCE_SALT;
  const payload = emitterClaims(payloadOverrides, approvalId, salt);
  return {
    token: emitter.signToken(payload, signOpts),
    jwk: emitter.jwk,
    claims: proofClaims(payload) as BrowserGuardPresence["claims"],
    consumed_at: consumedAt,
    nonce_salt: salt,
  };
}
