import { describe, expect, it } from "vitest";

import { es384Kid, isKeysetV2, retainedKeysV2 } from "../src/index.js";
import { isP384Point } from "../src/es384.js";
import { makeSignersV2 } from "./helpers/signer-v2.js";
import { makeTestSigners } from "./helpers/signer.js";

const a = makeSignersV2("liste-a");
const b = makeSignersV2("liste-b");
const [es, ml] = a.keyset().keys as [
  Record<string, unknown>,
  Record<string, unknown>,
];
const P =
  0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffffn;
const RETIRED = { status: "retired", not_after: "2026-02-01T00:00:00Z" };

describe("liste de clés v2", () => {
  it("retient les clés connues", () => {
    expect(retainedKeysV2({ keys: [es, ml] })).toHaveLength(2);
    expect(isKeysetV2({ _comment: "x", keys: [{ ...es, ...RETIRED }] })).toBe(
      true,
    );
  });

  it("ignore un algorithme inconnu sans invalider la liste", () => {
    const future = { alg: "FN-DSA-512", kid: "futur", pub: ["forme libre"] };
    expect(retainedKeysV2({ keys: [future, es, ml] })).toHaveLength(2);
  });

  const other = b.keyset().keys as [
    Record<string, unknown>,
    Record<string, unknown>,
  ];
  it.each<[string, unknown]>([
    ["pas un objet", null],
    ["membre racine inconnu", { keys: [es], extra: 1 }],
    ["commentaire trop long", { _comment: "x".repeat(1025), keys: [es] }],
    ["plus de 64 entrées", { keys: Array(65).fill({ alg: "X" }) }],
    ["entrée sans alg", { keys: [es, { kid: "x" }] }],
    ["alg trop long", { keys: [{ alg: "X".repeat(65) }] }],
    ["ES256 réintroduit", { keys: [es, { alg: "ES256", kid: "x" }] }],
    ["clé v1 réelle", makeTestSigners().keyset()],
    ["kid en double", { keys: [es, { ...other[0], kid: es.kid }] }],
    ["kid en double, inconnu", { keys: [es, { alg: "X", kid: es.kid }] }],
    ["kid ES384 étranger", { keys: [{ ...es, kid: other[0].kid }] }],
    ["kid ML-DSA étranger", { keys: [{ ...ml, kid: other[1].kid }] }],
    ["retired sans not_after", { keys: [{ ...es, status: "retired" }] }],
    ["not_after = not_before", { keys: [{ ...es, not_after: es.not_before }] }],
    [
      "date impossible",
      { keys: [{ ...es, not_before: "2026-02-30T00:00:00Z" }] },
    ],
    ["use différent", { keys: [{ ...es, use: "enc" }] }],
    ["membre inconnu", { keys: [{ ...ml, extra: 1 }] }],
    ["courbe différente", { keys: [{ ...es, crv: "P-256" }] }],
    [
      "clé publique tronquée",
      { keys: [{ ...ml, pub: String(ml.pub).slice(4) }] },
    ],
  ])("refuse : %s", (_name, value) => {
    expect(isKeysetV2(value)).toBe(false);
  });

  it("refuse un point hors de la courbe, même avec le bon kid", () => {
    const x = String(es.x);
    expect(isKeysetV2({ keys: [{ ...es, y: x, kid: es384Kid(x, x) }] })).toBe(
      false,
    );
  });

  it("refuse une coordonnée non réduite qui désigne pourtant un vrai point", () => {
    const B =
      0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn;
    const pow = (base: bigint, exponent: bigint) => {
      let [r, v, e] = [1n, base % P, exponent];
      for (; e > 0n; e >>= 1n) {
        if (e & 1n) r = (r * v) % P;
        v = (v * v) % P;
      }
      return r;
    };
    const enc = (v: bigint) =>
      Buffer.from(v.toString(16).padStart(96, "0"), "hex").toString(
        "base64url",
      );
    let small = 0n;
    let y = 0n;
    for (; ; small += 1n) {
      const rhs = (((small ** 3n - 3n * small + B) % P) + P) % P;
      y = pow(rhs, (P + 1n) / 4n);
      if ((y * y) % P === rhs) break;
    }
    expect(isP384Point(enc(small), enc(y))).toBe(true);
    const [x2, y2] = [enc(small + P), enc(y)];
    expect(isP384Point(x2, y2)).toBe(false);
    expect(
      isKeysetV2({ keys: [{ ...es, x: x2, y: y2, kid: es384Kid(x2, y2) }] }),
    ).toBe(false);
  });
});
