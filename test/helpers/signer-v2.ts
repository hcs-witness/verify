/**
 * Signataire de test v5/v6 : ES384 (r‖s, low-S) et ML-DSA-65 avec le
 * contexte v2. Clés dérivées d'une graine, jamais utilisées ailleurs.
 */
import {
  createECDH,
  createHash,
  createPrivateKey,
  sign as nodeSign,
} from "node:crypto";

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

import {
  bytesToB64url,
  canonicalBytes,
  es384Kid,
  ML_DSA_CONTEXT_V2,
  proofFingerprint,
  type ProofV5,
  type ProofV6,
  type UnsignedProofV5,
  type UnsignedProofV6,
} from "../../src/index.js";

export const P384_ORDER =
  0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n;

const sha = (data: Uint8Array | string) =>
  createHash("sha256").update(data).digest();

export interface TestSignersV2 {
  readonly es384: {
    readonly kid: string;
    readonly jwk: Record<string, unknown>;
    sign(message: Uint8Array): Uint8Array;
  };
  readonly mldsa65: {
    readonly kid: string;
    readonly jwk: Record<string, unknown>;
    sign(message: Uint8Array, context?: Uint8Array): Uint8Array;
  };
  keyset(overrides?: Record<string, unknown>): {
    keys: Record<string, unknown>[];
  };
}

export function makeSignersV2(seed: string): TestSignersV2 {
  const d = createHash("sha384").update(`${seed}|es384`).digest();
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
  const esKid = es384Kid(x, y);
  const ml = ml_dsa65.keygen(sha(`${seed}|mldsa65`));
  const mlKid = bytesToB64url(sha(ml.publicKey));
  const esJwk = {
    kty: "EC",
    crv: "P-384",
    x,
    y,
    alg: "ES384",
    use: "sig",
    kid: esKid,
  };
  const mlJwk = {
    kty: "AKP",
    alg: "ML-DSA-65",
    pub: bytesToB64url(ml.publicKey),
    use: "sig",
    kid: mlKid,
  };
  return {
    es384: {
      kid: esKid,
      jwk: esJwk,
      sign(message) {
        const sig = nodeSign("sha384", message, {
          key,
          dsaEncoding: "ieee-p1363",
        });
        const s = BigInt(`0x${sig.subarray(48).toString("hex")}`);
        return s <= P384_ORDER / 2n ? sig : withS(sig, P384_ORDER - s);
      },
    },
    mldsa65: {
      kid: mlKid,
      jwk: mlJwk,
      sign: (message, context = ML_DSA_CONTEXT_V2) =>
        ml_dsa65.sign(message, ml.secretKey, { context }),
    },
    keyset: (overrides = {}) => ({
      keys: [esJwk, mlJwk].map((jwk) => ({
        ...jwk,
        status: "active",
        not_before: "2026-01-01T00:00:00Z",
        ...overrides,
      })),
    }),
  };
}

const half = (value: bigint) =>
  Buffer.from(value.toString(16).padStart(96, "0"), "hex");

export function withR(sig: Uint8Array, r: bigint): Uint8Array {
  return Buffer.concat([half(r), sig.subarray(48)]);
}

export function withS(sig: Uint8Array, s: bigint): Uint8Array {
  return Buffer.concat([sig.subarray(0, 48), half(s)]);
}

/** Signe n'importe quel contenu, y compris fautif : les tests de schéma
 *  doivent échouer sur le schéma, jamais sur une signature périmée. */
export function signV2<T extends object>(unsigned: T, s: TestSignersV2) {
  const payload = canonicalBytes(unsigned);
  return {
    ...unsigned,
    sig: {
      es384: { kid: s.es384.kid, value: bytesToB64url(s.es384.sign(payload)) },
      mldsa65: {
        kid: s.mldsa65.kid,
        value: bytesToB64url(s.mldsa65.sign(payload)),
      },
    },
  };
}

const hex = (label: string) => sha(label).toString("hex");
const ulid = (prefix: string, n: number) =>
  `${prefix}_${String(n).padStart(26, "0")}`;

export const DISPLAY = "Payer 25 000 USDC à une nouvelle adresse";
export const CONTEXT = { amount: "25000", currency: "USDC" };

export function unsignedV5(
  n = 1,
  overrides: Partial<UnsignedProofV5> = {},
): UnsignedProofV5 {
  return {
    v: 5,
    proof_id: ulid("ggp", n),
    tenant_id: ulid("tnt", 1),
    approval_id: ulid("apr", n),
    action: "treasury.payment.release",
    subject_ref: `approver-${String(n)}`,
    context_sha256: sha(canonicalBytes(CONTEXT)).toString("hex"),
    display_sha256: hex(DISPLAY),
    decision: "approved",
    human_factor: {
      method: "webauthn",
      user_verified: true,
      credential_id_sha256: hex(`credential-${String(n)}`),
      authenticator_aaguid: "00000000-0000-0000-0000-000000000000",
      enrolled_at: "2026-06-01T08:00:00Z",
      confirmed_at: "2026-06-01T09:00:00Z",
      invited_by_ref: null,
      confirmed_by_ref: null,
      self_confirmed: false,
      enrollment_code_verified: true,
    },
    assurance: {
      level: "N2",
      controls: ["passkey_uv", "enrollment_code_verified"],
    },
    signals: { behavior: { v: 2, sha256: hex("behavior") } },
    presence: {
      model: "presence-observed-v1",
      calibrated: false,
      band: "unrated",
      level: "standard",
      trials: 15,
      completed: true,
      signals: "trusted",
      automation_indicators: 0,
      profile_sha256: null,
      rotation: { tw: 1, ok: true, replayed: false },
      flags: ["synced_passkey"],
    },
    issued_at: "2026-12-20T10:00:00Z",
    expires_at: "2026-12-20T10:15:00Z",
    ...overrides,
  };
}

export function bundleV6(
  s: TestSignersV2,
  overrides: Partial<UnsignedProofV6> = {},
  members: unknown[] = [signV2(unsignedV5(1), s), signV2(unsignedV5(2), s)],
) {
  const base = unsignedV5();
  const list = members as ProofV5[];
  const envelope: ProofV6 = signV2<UnsignedProofV6>(
    {
      v: 6,
      proof_id: ulid("ggp", 9),
      tenant_id: base.tenant_id,
      batch_id: ulid("apb", 1),
      action: base.action,
      subject_refs: list.map((m) => m.subject_ref),
      context_sha256: base.context_sha256,
      display_sha256: base.display_sha256,
      decision: "approved",
      required_approvals: 2,
      approver_distinctness: "credential",
      approvals: list.map((m) => ({
        approval_id: m.approval_id,
        proof_id: m.proof_id,
        sha256: proofFingerprint(m),
      })),
      issued_at: "2026-12-20T10:05:00Z",
      expires_at: "2026-12-20T10:15:00Z",
      ...overrides,
    },
    s,
  );
  return { type: "hcs-witness-bundle", version: 2, envelope, members };
}
