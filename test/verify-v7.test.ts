import { describe, expect, it } from "vitest";

import {
  browserguardPresenceReasons,
  isProofV5,
  isProofV7,
  isUnsignedProofV7,
  verifyDocument,
  verifyProofV5,
  verifyProofV7,
  type BrowserGuardPresence,
  type ProofV7,
  type UnsignedProofV7,
} from "../src/index.js";
import {
  DEFAULT_APPROVAL_ID,
  DEFAULT_NONCE_SALT,
  emitterClaims,
  makeBrowserGuardPresence,
  makeEmitter,
  proofClaims,
} from "./helpers/browserguard.js";
import {
  bundleV6,
  makeSignersV2,
  signV2,
  unsignedV5,
  withS,
  P384_ORDER,
} from "./helpers/signer-v2.js";
import { b64urlToBytes, bytesToB64url } from "../src/base64.js";

const signers = makeSignersV2("verify-v7-suite");
const keyset = signers.keyset();
const emitter = makeEmitter("verify-v7-emitter");

function unsignedV7(
  n = 1,
  overrides: Partial<UnsignedProofV7> = {},
): UnsignedProofV7 {
  const base = unsignedV5(n);
  return { ...base, v: 7, ...overrides };
}

function proofV7(n = 1, overrides: Partial<UnsignedProofV7> = {}): ProofV7 {
  return signV2(unsignedV7(n, overrides), signers);
}

function validPresence(): BrowserGuardPresence {
  return makeBrowserGuardPresence(emitter);
}

/* L'attestation est liée à l'approbation qui la porte : pour une
 *  preuve de numéro n, le nonce est dérivé de l'approval_id de cette
 *  preuve (ulid("apr", n) dans signer-v2). */
function validPresenceFor(n: number): BrowserGuardPresence {
  return makeBrowserGuardPresence(emitter, {}, {}, undefined, {
    approvalId: `apr_${String(n).padStart(26, "0")}`,
  });
}

describe("schéma v7", () => {
  it("une preuve v7 sans attestation est conforme et vérifie", () => {
    const p = proofV7();
    expect(isProofV7(p)).toBe(true);
    expect(isUnsignedProofV7(unsignedV7())).toBe(true);
    const result = verifyProofV7(p, keyset, {
      now: new Date("2026-12-20T10:05:00Z"),
    });
    expect(result).toMatchObject({ valid: true, errors: [] });
  });

  it("une preuve v7 avec attestation conforme est acceptée par le schéma", () => {
    const p = proofV7(1, { browserguard_presence: validPresence() });
    expect(isProofV7(p)).toBe(true);
  });

  it("une preuve v7 n'est pas une preuve v5 — le schéma est fermé sur v", () => {
    expect(isProofV5(proofV7())).toBe(false);
    const result = verifyProofV5(proofV7(), keyset, {
      now: new Date("2026-12-20T10:05:00Z"),
    });
    expect(result.valid).toBe(false);
    expect(result.errors).toContain("UNSUPPORTED_VERSION");
  });

  it("rejette un champ supplémentaire au niveau de la preuve", () => {
    const p = { ...proofV7(), unexpected: true };
    expect(isProofV7(p)).toBe(false);
  });

  it("rejette browserguard_presence à null ou vide", () => {
    expect(isProofV7({ ...proofV7(), browserguard_presence: null })).toBe(
      false,
    );
    expect(isProofV7({ ...proofV7(), browserguard_presence: {} })).toBe(false);
  });

  it("rejette un champ supplémentaire dans browserguard_presence", () => {
    const bg = { ...validPresence(), extra: 1 };
    expect(isProofV7(proofV7(1, { browserguard_presence: bg }))).toBe(false);
  });

  it("rejette un champ supplémentaire dans claims", () => {
    const bg = validPresence();
    const altered = {
      ...bg,
      claims: { ...bg.claims, iss: "x" },
    } as BrowserGuardPresence;
    expect(isProofV7(proofV7(1, { browserguard_presence: altered }))).toBe(
      false,
    );
  });

  it("rejette un champ supplémentaire dans presence", () => {
    const bg = validPresence();
    const altered = {
      ...bg,
      claims: {
        ...bg.claims,
        presence: { ...bg.claims.presence, extra: 1 },
      },
    } as BrowserGuardPresence;
    expect(isProofV7(proofV7(1, { browserguard_presence: altered }))).toBe(
      false,
    );
  });

  it("rejette un sous non conforme au motif pc1_", () => {
    const bg = validPresence();
    const payload = emitterClaims({ sub: "not-a-pseudonym" });
    const altered: BrowserGuardPresence = {
      ...bg,
      claims: proofClaims(payload) as BrowserGuardPresence["claims"],
    };
    expect(isProofV7(proofV7(1, { browserguard_presence: altered }))).toBe(
      false,
    );
  });
});

describe("vérification v7 — rotation de clé simulée, test central", () => {
  it("vérifie hors ligne contre la clé figée, absente de tout JWKS", () => {
    /* La clé de l'émetteur n'existe dans aucune liste : seule la JWK
     *  figée dans la preuve sert la vérification. */
    const p = proofV7(1, { browserguard_presence: validPresence() });
    const result = verifyProofV7(p, keyset, {
      now: new Date("2026-12-20T10:05:00Z"),
    });
    expect(result).toMatchObject({ valid: true, errors: [] });
  });

  it("vérifie aussi longtemps après l'expiration du jeton — aucun contrôle d'expiration", () => {
    const p = proofV7(1, { browserguard_presence: validPresence() });
    const result = verifyProofV7(p, keyset, {
      now: new Date("2026-12-20T10:05:00Z"),
    });
    expect(result.valid).toBe(true);
  });

  it("accepte un jeton à s haut — interopérabilité jose", () => {
    const bg = makeBrowserGuardPresence(emitter, {}, { highS: true });
    const p = proofV7(1, { browserguard_presence: bg });
    /* Le jeton porte bien un s au-delà de n/2, sinon le test ne prouve rien. */
    const sigBytes = b64urlToBytes(bg.token.split(".")[2] as string);
    expect(sigBytes).not.toBeNull();
    const s = BigInt(
      `0x${Buffer.from((sigBytes as Uint8Array).subarray(48)).toString("hex")}`,
    );
    expect(s > P384_ORDER / 2n).toBe(true);
    const result = verifyProofV7(p, keyset, {
      now: new Date("2026-12-20T10:05:00Z"),
    });
    expect(result).toMatchObject({ valid: true, errors: [] });
  });

  it("la signature Witness reste strictement low-S en v7", () => {
    const signed = proofV7(1, { browserguard_presence: validPresence() });
    /* Force la forme haute de s sur la signature ES384 de la preuve. */
    const rawSig = b64urlToBytes(signed.sig.es384.value) as Uint8Array;
    const s = BigInt(`0x${Buffer.from(rawSig.subarray(48)).toString("hex")}`);
    const highSig = withS(rawSig, P384_ORDER - s);
    const tampered = {
      ...signed,
      sig: {
        ...signed.sig,
        es384: { ...signed.sig.es384, value: bytesToB64url(highSig) },
      },
    };
    const result = verifyProofV7(tampered, keyset, {
      now: new Date("2026-12-20T10:05:00Z"),
    });
    expect(result.valid).toBe(false);
    expect(result.errors).toContain("ES384_HIGH_S");
  });
});

describe("vérification v7 — cas négatifs, un par un", () => {
  const now = { now: new Date("2026-12-20T10:05:00Z") };
  const expectInvalid = (bg: BrowserGuardPresence) => {
    const p = proofV7(1, { browserguard_presence: bg });
    const result = verifyProofV7(p, keyset, now);
    expect(result.valid).toBe(false);
    expect(result.errors).toContain("BROWSERGUARD_ATTESTATION_INVALID");
    return result;
  };

  it("jeton signé par une autre clé", () => {
    /* Le kid de l'en-tête est forcé à celui de la clé figée : seule la
     *  signature est fausse, le contrôle isolé est celui de la
     *  signature. */
    const other = makeEmitter("verify-v7-other-emitter");
    const payload = emitterClaims();
    const bg: BrowserGuardPresence = {
      token: other.signToken(payload, {
        headerOverrides: { kid: emitter.kid },
      }),
      jwk: emitter.jwk,
      claims: proofClaims(payload) as BrowserGuardPresence["claims"],
      consumed_at: "2026-06-21T00:02:30Z",
      nonce_salt: DEFAULT_NONCE_SALT,
    };
    const result = expectInvalid(bg);
    expect(
      result.reasons?.some((r) => r.includes("signature du token invalide")),
    ).toBe(true);
  });

  it("claim altéré après signature — concordance rompue", () => {
    const bg = validPresence();
    const altered: BrowserGuardPresence = {
      ...bg,
      claims: { ...bg.claims, iat: bg.claims.iat + 1 },
    };
    const result = expectInvalid(altered);
    expect(result.reasons?.some((r) => r.includes("iat"))).toBe(true);
  });

  it("presence altérée dans les claims de la preuve", () => {
    const bg = validPresence();
    const altered: BrowserGuardPresence = {
      ...bg,
      claims: {
        ...bg.claims,
        presence: { ...bg.claims.presence, coverage_bps_30m: 1 },
      },
    };
    expectInvalid(altered);
  });

  it("kid de la JWK figée différent de celui du jeton", () => {
    const bg = validPresence();
    const altered: BrowserGuardPresence = {
      ...bg,
      jwk: { ...bg.jwk, kid: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
    };
    expectInvalid(altered);
  });

  it("alg de l'en-tête différent de ES384", () => {
    const payload = emitterClaims();
    const bg: BrowserGuardPresence = {
      token: emitter.signToken(payload, {
        headerOverrides: { alg: "ES256" },
      }),
      jwk: emitter.jwk,
      claims: proofClaims(payload) as BrowserGuardPresence["claims"],
      consumed_at: "2026-06-21T00:02:30Z",
      nonce_salt: DEFAULT_NONCE_SALT,
    };
    expectInvalid(bg);
  });

  it("JWK figée hors courbe", () => {
    const bg = validPresence();
    const altered: BrowserGuardPresence = {
      ...bg,
      jwk: { ...bg.jwk, y: bg.jwk.x },
    };
    expectInvalid(altered);
  });

  it("consumed_at antérieur à iat au-delà de 60 s", () => {
    /* iat = 00:00:00 — 23:58:59 la veille est 61 s avant. */
    const bg = makeBrowserGuardPresence(
      emitter,
      {},
      {},
      "2026-06-20T23:58:59Z",
    );
    expectInvalid(bg);
  });

  it("consumed_at postérieur à exp au-delà de 60 s", () => {
    /* exp = 00:05:00 — 00:06:01 est 61 s après. */
    const bg = makeBrowserGuardPresence(
      emitter,
      {},
      {},
      "2026-06-21T00:06:01Z",
    );
    expectInvalid(bg);
  });

  it("consumed_at dans la tolérance de 60 s est accepté", () => {
    /* exp = 00:05:00 — 00:06:00 est exactement 60 s après. */
    const bg = makeBrowserGuardPresence(
      emitter,
      {},
      {},
      "2026-06-21T00:06:00Z",
    );
    const p = proofV7(1, { browserguard_presence: bg });
    expect(verifyProofV7(p, keyset, now).valid).toBe(true);
    /* iat = 00:00:00 ; 23:59:00 la veille est exactement 60 s avant.
     *  La preuve 2 a son propre approval_id : l'attestation y est liée. */
    const bg2bound = validPresenceFor(2);
    bg2bound.consumed_at = "2026-06-20T23:59:00Z";
    const p2 = proofV7(2, { browserguard_presence: bg2bound });
    expect(verifyProofV7(p2, keyset, now).valid).toBe(true);
  });

  it("iat postérieur ou égal à exp", () => {
    const payload = emitterClaims({ iat: 1782000300, exp: 1782000300 });
    const bg: BrowserGuardPresence = {
      token: emitter.signToken(payload),
      jwk: emitter.jwk,
      claims: proofClaims(payload) as BrowserGuardPresence["claims"],
      consumed_at: "2026-06-21T00:02:30Z",
      nonce_salt: DEFAULT_NONCE_SALT,
    };
    expectInvalid(bg);
  });

  it("un claim inscrit est absent du jeton", () => {
    /* Le jeton ne porte pas jti alors que la preuve l'inscrit : la
     *  concordance est impossible. */
    const full = emitterClaims();
    const withoutJti = { ...full };
    delete withoutJti.jti;
    const bg: BrowserGuardPresence = {
      token: emitter.signToken(withoutJti),
      jwk: emitter.jwk,
      claims: proofClaims(full) as BrowserGuardPresence["claims"],
      consumed_at: "2026-06-21T00:02:30Z",
      nonce_salt: DEFAULT_NONCE_SALT,
    };
    const result = expectInvalid(bg);
    expect(result.reasons?.some((r) => r.includes("jti absent"))).toBe(true);
  });

  it("consumed_at non strictement valide est rejeté par le schéma", () => {
    /* L'évaluateur de schéma applique la validation stricte des dates :
     *  le mois 13 ne passe jamais la porte SCHEMA_INVALID. */
    const bg = makeBrowserGuardPresence(
      emitter,
      {},
      {},
      "2026-06-21T00:02:30Z",
    );
    const altered: BrowserGuardPresence = {
      ...bg,
      consumed_at: "2026-13-21T00:02:30Z",
    };
    const p = proofV7(1, { browserguard_presence: altered });
    expect(verifyProofV7(p, keyset, now).errors).toContain("SCHEMA_INVALID");
    /* Le motif défensif reste testé sur la fonction exportée, joignable
     *  directement sans la porte du schéma. */
    const reasons = browserguardPresenceReasons(altered, {
      approvalId: DEFAULT_APPROVAL_ID,
    });
    expect(reasons.some((r) => r.includes("consumed_at illisible"))).toBe(true);
  });

  it("typ différent de JWT", () => {
    const payload = emitterClaims();
    const bg: BrowserGuardPresence = {
      token: emitter.signToken(payload, { headerOverrides: { typ: "none" } }),
      jwk: emitter.jwk,
      claims: proofClaims(payload) as BrowserGuardPresence["claims"],
      consumed_at: "2026-06-21T00:02:30Z",
      nonce_salt: DEFAULT_NONCE_SALT,
    };
    expectInvalid(bg);
  });
});

describe("dispatch — document, enveloppe et membres", () => {
  const now = { now: new Date("2026-12-20T10:05:00Z") };

  it("verifyDocument vérifie une preuve v7", () => {
    const report = verifyDocument(
      proofV7(1, { browserguard_presence: validPresence() }),
      keyset,
      now,
    );
    expect(report.verdict).toBe("VALID");
    expect(report.input_kind).toBe("proof");
  });

  it("verifyDocument propage l'échec d'attestation", () => {
    const bg = validPresence();
    const altered: BrowserGuardPresence = {
      ...bg,
      claims: { ...bg.claims, exp: bg.claims.exp + 5 },
    };
    const report = verifyDocument(
      proofV7(1, { browserguard_presence: altered }),
      keyset,
      now,
    );
    expect(report.verdict).toBe("INVALID");
    expect(report.errors).toContain("BROWSERGUARD_ATTESTATION_INVALID");
  });

  it("une enveloppe v6 admet des membres v5 et v7", () => {
    const m5 = signV2(unsignedV5(1), signers);
    const m7 = proofV7(2, { browserguard_presence: validPresenceFor(2) });
    const bundle = bundleV6(signers, {}, [m5, m7]);
    const report = verifyDocument(bundle, keyset, now);
    expect(report.errors).toEqual([]);
    expect(report.verdict).not.toBe("INVALID");
  });

  it("une version inconnue reste UNSUPPORTED_VERSION", () => {
    const p = { ...proofV7(), v: 8 };
    const result = verifyProofV7(p, keyset, now);
    expect(result.valid).toBe(false);
    expect(result.errors).toContain("UNSUPPORTED_VERSION");
  });
});
