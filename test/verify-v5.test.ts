import { createPublicKey, verify as nodeVerify } from "node:crypto";
import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import {
  bytesToB64url,
  canonicalBytes,
  isProofV5,
  keysetSha256,
  ML_DSA_CONTEXT,
  verifyBeforeExecute,
  verifyDocument,
  verifyProof,
  verifyProofV5,
  verifyProofV6,
  type UnsignedProof,
} from "../src/index.js";
import { verifyEs384 } from "../src/es384.js";
import { makeTestSigners, signTestProof } from "./helpers/signer.js";
import {
  bundleV6,
  CONTEXT,
  DISPLAY,
  makeSignersV2,
  P384_ORDER,
  signV2,
  unsignedV5,
  withR,
  withS,
} from "./helpers/signer-v2.js";

const s = makeSignersV2("principal");
const other = makeSignersV2("autre");
const keyset = s.keyset();
const unsigned = unsignedV5();
const proof = signV2(unsigned, s);
const payload = canonicalBytes(unsigned);
const esSig = s.es384.sign(payload);

const replaceEs = (value: string, kid = s.es384.kid) => ({
  ...proof,
  sig: { ...proof.sig, es384: { kid, value } },
});
const replaceMl = (value: string, kid = s.mldsa65.kid) => ({
  ...proof,
  sig: { ...proof.sig, mldsa65: { kid, value } },
});
const errorsOf = (doc: unknown, keys: unknown = keyset) =>
  verifyProofV5(doc, keys).errors;

describe("preuve v5", () => {
  it("accepte une preuve ES384 et ML-DSA-65", () => {
    expect(verifyProofV5(proof, keyset)).toEqual({
      valid: true,
      errors: [],
      proof_id: proof.proof_id,
    });
    expect(verifyDocument(proof, keyset).verdict).toBe("VALID");
  });

  it("une seule signature fausse suffit au rejet", () => {
    const es = replaceEs(bytesToB64url(other.es384.sign(payload)));
    const ml = replaceMl(bytesToB64url(other.mldsa65.sign(payload)));
    expect(errorsOf(es)).toEqual(["ES384_SIG_INVALID"]);
    expect(errorsOf(ml)).toEqual(["MLDSA_SIG_INVALID"]);
  });

  it("toute modification du contenu casse les deux signatures", () => {
    expect(errorsOf({ ...proof, decision: "denied" })).toEqual([
      "ES384_SIG_INVALID",
      "MLDSA_SIG_INVALID",
    ]);
  });

  it("refuse une signature ML-DSA faite avec le contexte des v1 à v4", () => {
    const old = s.mldsa65.sign(payload, ML_DSA_CONTEXT);
    expect(errorsOf(replaceMl(bytesToB64url(old)))).toEqual([
      "MLDSA_SIG_INVALID",
    ]);
  });

  const sOf = BigInt(`0x${Buffer.from(esSig.subarray(48)).toString("hex")}`);
  it.each<[string, Uint8Array, string]>([
    ["s haut", withS(esSig, P384_ORDER - sOf), "ES384_HIGH_S"],
    ["r = 0", withR(esSig, 0n), "ES384_SIG_INVALID"],
    ["s = 0", withS(esSig, 0n), "ES384_SIG_INVALID"],
    ["r = n", withR(esSig, P384_ORDER), "ES384_SIG_INVALID"],
    ["s = n", withS(esSig, P384_ORDER), "ES384_SIG_INVALID"],
    ["tronquée", esSig.subarray(0, 95), "ES384_SIG_INVALID"],
    ["64 octets", esSig.subarray(0, 64), "ES384_SIG_INVALID"],
  ])("ES384 %s", (_name, sig, code) => {
    expect(errorsOf(replaceEs(bytesToB64url(sig)))).toEqual([code]);
  });

  it("kid inconnu : un seul code, sans bruit de signature", () => {
    expect(errorsOf(replaceEs(proof.sig.es384.value, other.es384.kid))).toEqual(
      ["ES384_KID_UNKNOWN"],
    );
    expect(
      errorsOf(replaceMl(proof.sig.mldsa65.value, other.mldsa65.kid)),
    ).toEqual(["MLDSA_KID_UNKNOWN"]);
  });

  it.each([0, 1])("fenêtre de la clé %i contrôlée séparément", (index) => {
    const keys = keyset.keys.map((key, i) =>
      i === index ? { ...key, not_before: "2026-12-20T10:00:01Z" } : key,
    );
    expect(errorsOf(proof, { keys })).toEqual(["KEY_NOT_VALID_AT_ISSUANCE"]);
  });

  it("clé retirée : valable jusqu'à not_after inclus, pas après", () => {
    const retired = (not_after: string) =>
      s.keyset({ status: "retired", not_after });
    expect(errorsOf(proof, retired("2026-12-20T10:00:00Z"))).toEqual([]);
    expect(errorsOf(proof, retired("2026-12-20T09:59:59Z"))).toEqual([
      "KEY_NOT_VALID_AT_ISSUANCE",
    ]);
    expect(
      errorsOf(proof, s.keyset({ not_before: "2026-12-20T10:00:00Z" })),
    ).toEqual([]);
  });

  it("épinglage, expiration et cohérence des dates", () => {
    expect(
      verifyProofV5(proof, keyset, { expectedKeysetSha256: "0".repeat(64) })
        .errors,
    ).toEqual(["KEYSET_PIN_MISMATCH"]);
    expect(
      verifyProofV5(proof, keyset, {
        expectedKeysetSha256: keysetSha256(keyset),
        now: new Date("2026-12-20T10:15:01Z"),
      }).errors,
    ).toEqual(["PROOF_EXPIRED"]);
    const reversed = signV2(
      unsignedV5(1, { expires_at: unsigned.issued_at }),
      s,
    );
    expect(errorsOf(reversed)).toEqual(["TIMESTAMPS_INCOHERENT"]);
  });

  it("incohérence d'enrôlement signalée sur un contenu authentique", () => {
    const doc = signV2(
      unsignedV5(1, {
        human_factor: {
          ...unsigned.human_factor,
          enrollment_code_verified: false,
        },
      }),
      s,
    );
    expect(verifyProofV5(doc, keyset)).toMatchObject({
      errors: ["ASSURANCE_INCONSISTENT"],
      reasons: ["enrollment_code_verified_but_flag_false"],
    });
  });
});

describe("schéma v5 : rejet terminal, documents fautifs correctement signés", () => {
  const presence = unsigned.presence ?? {};
  it.each<[string, Record<string, unknown>]>([
    ["champ inconnu", { extra: 1 }],
    ["date impossible", { issued_at: "2026-13-45T10:00:00Z" }],
    ["identifiant invalide", { proof_id: "ggp_x" }],
    [
      "ancien bloc présence",
      { presence: { ...presence, model: "presence-v1" } },
    ],
    ["mode accessible", { presence: { ...presence, flags: ["accessible"] } }],
    ["nature de l'épreuve", { presence: { ...presence, kind: "stroop" } }],
    ["signaux libres", { signals: { behavior: { v: 2 }, autre: 1 } }],
    ["entier au-delà de 2^53", { presence: { ...presence, trials: 2 ** 53 } }],
  ])("%s", (_name, patch) => {
    expect(errorsOf(signV2({ ...unsigned, ...patch }, s))).toEqual([
      "SCHEMA_INVALID",
    ]);
  });

  it.each<[string, unknown]>([
    ["membre es256", { ...proof.sig, es256: proof.sig.es384 }],
    ["une seule signature", { es384: proof.sig.es384 }],
    [
      "remplissage",
      { ...proof.sig, es384: { kid: s.es384.kid, value: "AA==" } },
    ],
    ["bits finaux", { ...proof.sig, es384: { kid: s.es384.kid, value: "AB" } }],
  ])("signature : %s", (_name, sig) => {
    expect(errorsOf({ ...proof, sig })).toEqual(["SCHEMA_INVALID"]);
  });

  it("une valeur de 10 millions de caractères rend un verdict, sans planter", () => {
    expect(errorsOf(replaceEs("A".repeat(10_000_000)))).toEqual([
      "SCHEMA_INVALID",
    ]);
  });

  it("une demi-paire Unicode isolée rend un verdict", () => {
    expect(errorsOf({ ...proof, subject_ref: "\ud800" })).toEqual([
      "SCHEMA_INVALID",
    ]);
  });
});

describe("les deux générations ne se mélangent pas", () => {
  const v1 = makeTestSigners();
  const rest = { ...unsigned, v: 3 } as Record<string, unknown>;
  delete rest.presence;
  delete rest.signals;
  const v3 = signTestProof(rest as unknown as UnsignedProof, v1);

  it("une v3 reste valable avec sa liste, et seulement elle", () => {
    expect(verifyDocument(v3, v1.keyset()).verdict).toBe("VALID");
    expect(verifyDocument(v3, keyset).errors).toContain("KEYSET_INVALID");
  });

  it("une v5 refuse la liste v1, et verifyProof ne l'accepte pas", () => {
    expect(verifyDocument(proof, v1.keyset()).errors).toEqual([
      "KEYSET_INVALID",
    ]);
    expect(verifyProof(proof, keyset).errors).toEqual(["UNSUPPORTED_VERSION"]);
    expect(verifyProofV5(v3, keyset).errors).toEqual(["UNSUPPORTED_VERSION"]);
  });

  it("une v3 renommée v5 n'est pas une v5", () => {
    expect(isProofV5({ ...v3, v: 5 })).toBe(false);
  });

  it("une enveloppe v6 refuse un membre v3 signé", () => {
    const mixed = bundleV6(s, {}, [v3, signV2(unsignedV5(2), s)]);
    const report = verifyDocument(mixed, keyset);
    expect(report.verdict).toBe("INVALID");
    expect(report.errors).toEqual(["MEMBER_PROOF_INVALID"]);
  });
});

describe("double approbation v6", () => {
  const bundle = bundleV6(s);

  it("accepte deux approbateurs", () => {
    const report = verifyDocument(bundle, keyset);
    expect(report).toMatchObject({
      verdict: "VALID",
      input_kind: "v6_bundle",
      members: { checked: true, count: 2 },
    });
  });

  it("une enveloppe seule ne conclut jamais", () => {
    const report = verifyDocument(bundle.envelope, keyset);
    expect(report).toMatchObject({
      verdict: "INCONCLUSIVE",
      input_kind: "v6_envelope",
      inconclusive: ["MEMBERS_REQUIRED"],
    });
    expect(verifyProofV6(bundle.envelope, keyset).valid).toBe(true);
  });

  it("refuse la même passkey deux fois", () => {
    const twice = unsignedV5(2, { human_factor: unsigned.human_factor });
    const doc = bundleV6(s, {}, [proof, signV2(twice, s)]);
    expect(verifyDocument(doc, keyset).errors).toEqual([
      "MEMBER_DUPLICATE_APPROVER",
    ]);
  });

  it("refuse un quorum incomplet ou un membre absent", () => {
    const single = bundleV6(s, {}, [proof]);
    expect(verifyDocument(single, keyset).verdict).toBe("INVALID");
    const missing = { ...bundle, members: bundle.members.slice(0, 1) };
    expect(verifyDocument(missing, keyset).errors).toContain(
      "MEMBER_COUNT_MISMATCH",
    );
  });

  it("refuse une version de bundle qui ne correspond pas à l'enveloppe", () => {
    expect(verifyDocument({ ...bundle, version: 1 }, keyset).verdict).toBe(
      "INVALID",
    );
    expect(verifyDocument({ ...bundle, version: 3 }, keyset).errors).toContain(
      "UNSUPPORTED_VERSION",
    );
  });
});

describe("contrôle avant exécution", () => {
  const expectation = {
    tenantId: unsigned.tenant_id,
    action: unsigned.action,
    context: CONTEXT,
    displayText: DISPLAY,
    requiredApprovals: 1,
    maxAgeSeconds: 600,
  };
  const options = {
    keyset,
    expectedKeysetSha256: keysetSha256(keyset),
    replay: { consumeOnce: () => Promise.resolve(true) },
    now: new Date("2026-12-20T10:06:00Z"),
  };

  it("autorise une v5 et un bundle v6, refuse l'enveloppe seule", async () => {
    const bundle = bundleV6(s);
    const two = { ...expectation, requiredApprovals: 2 };
    expect(
      await verifyBeforeExecute(proof, expectation, options),
    ).toMatchObject({ allow: true });
    expect(await verifyBeforeExecute(bundle, two, options)).toMatchObject({
      allow: true,
    });
    expect(
      await verifyBeforeExecute(bundle.envelope, two, options),
    ).toMatchObject({ allow: false, codes: ["ENVELOPE_ONLY"] });
    expect(await verifyBeforeExecute(proof, two, options)).toMatchObject({
      allow: false,
      codes: ["QUORUM_NOT_MET"],
    });
  });

  it("refuse un texte ou un refus", async () => {
    expect(
      await verifyBeforeExecute(
        proof,
        { ...expectation, displayText: "Payer 1 USDC" },
        options,
      ),
    ).toMatchObject({ allow: false, codes: ["DISPLAY_MISMATCH"] });
    const denied = signV2(unsignedV5(1, { decision: "denied" }), s);
    expect(
      await verifyBeforeExecute(denied, expectation, options),
    ).toMatchObject({ allow: false, codes: ["NOT_APPROVED"] });
  });
});

describe("Wycheproof ECDSA P-384 SHA-384 (P1363)", () => {
  interface Suite {
    testGroups: {
      publicKey: { wx: string; wy: string };
      tests: { tcId: number; msg: string; sig: string; result: string }[];
    }[];
  }
  const suite = JSON.parse(
    readFileSync(
      "test/vectors/ecdsa-p384-sha384-p1363-wycheproof.json",
      "utf8",
    ),
  ) as Suite;
  const coordinate = (v: string) =>
    Buffer.from(v.padStart(96, "0").slice(-96), "hex").toString("base64url");

  it("même verdict que la suite, low-S en plus", () => {
    let checked = 0;
    for (const group of suite.testGroups) {
      const key = {
        x: coordinate(group.publicKey.wx),
        y: coordinate(group.publicKey.wy),
      };
      const pub = createPublicKey({
        key: { kty: "EC", crv: "P-384", ...key },
        format: "jwk",
      });
      for (const t of group.tests) {
        const sig = Buffer.from(t.sig, "hex");
        const msg = Buffer.from(t.msg, "hex");
        const outcome = verifyEs384(sig.toString("base64url"), msg, key);
        if (t.result === "valid") {
          const high =
            BigInt(`0x${sig.subarray(48).toString("hex")}`) > P384_ORDER / 2n;
          expect([t.tcId, outcome]).toEqual([t.tcId, high ? "high_s" : "ok"]);
          expect(
            nodeVerify(
              "sha384",
              msg,
              { key: pub, dsaEncoding: "ieee-p1363" },
              sig,
            ),
          ).toBe(true);
        } else {
          expect([t.tcId, outcome]).not.toEqual([t.tcId, "ok"]);
        }
        checked += 1;
      }
    }
    expect(checked).toBe(280);
  });
});
