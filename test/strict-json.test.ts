import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import {
  parseStrictJson,
  DuplicateMemberError,
  StrictJsonError,
} from "../src/strict-json.js";

describe("parseStrictJson — noms de membres uniques (RFC 8785 impose I-JSON, RFC 7493)", () => {
  it("accepte un document sans doublon, identique à JSON.parse", () => {
    const text = readFileSync("test/vectors/proof-v1-valid.json", "utf8");
    expect(parseStrictJson(text)).toEqual(JSON.parse(text));
  });

  it("équivalence avec JSON.parse sur les vecteurs JCS de la RFC 8785", () => {
    // Aucun de ces vecteurs ne contient de doublon : le parseur strict
    // doit produire exactement la même valeur que JSON.parse.
    const raw = readFileSync("test/vectors/jcs-rfc8785.json", "utf8");
    expect(parseStrictJson(raw)).toEqual(JSON.parse(raw));
  });

  it("doublon simple au premier niveau : rejet avec le nom du membre", () => {
    expect(() => parseStrictJson('{"a": 1, "a": 2}')).toThrow(
      DuplicateMemberError,
    );
    try {
      parseStrictJson('{"a": 1, "a": 2}');
      expect.unreachable();
    } catch (error) {
      expect(error).toBeInstanceOf(DuplicateMemberError);
      expect((error as DuplicateMemberError).member).toBe("a");
      expect((error as DuplicateMemberError).code).toBe("DUPLICATE_MEMBER");
    }
  });

  it("doublon même valeur : rejet — l'unicité porte sur le nom, pas le contenu", () => {
    expect(() => parseStrictJson('{"a": 1, "a": 1}')).toThrow(
      DuplicateMemberError,
    );
  });

  it("doublon imbriqué dans un sous-objet", () => {
    expect(() =>
      parseStrictJson('{"sig": {"es256": {"kid": "x", "kid": "y"}}}'),
    ).toThrow(DuplicateMemberError);
  });

  it("doublon masqué par échappement : comparaison APRÈS décodage", () => {
    expect(() =>
      parseStrictJson('{"decision": 1, "dec\\u0069sion": 2}'),
    ).toThrow(DuplicateMemberError);
  });

  it("deux formes échappées distinctes du même nom : doublon", () => {
    expect(() => parseStrictJson('{"\\u0061": 1, "a": 2}')).toThrow(
      DuplicateMemberError,
    );
  });

  it("noms proches mais distincts : acceptés", () => {
    expect(() => parseStrictJson('{"a": 1, "b": 2, "a1": 3}')).not.toThrow();
  });

  it("le même nom dans deux objets DIFFÉRENTS n'est pas un doublon", () => {
    expect(() =>
      parseStrictJson('{"x": {"a": 1}, "y": {"a": 2}}'),
    ).not.toThrow();
  });

  it('"__proto__" est une propriété propre, jamais une pollution de prototype', () => {
    const parsed = parseStrictJson(
      '{"__proto__": {"polluted": true}}',
    ) as Record<string, unknown>;
    expect(Object.prototype).not.toHaveProperty("polluted");
    expect(Object.hasOwn(parsed, "__proto__")).toBe(true);
    expect(
      (parsed as { __proto__: { polluted: boolean } }).__proto__.polluted,
    ).toBe(true);
    // Et l'objet construit reste un objet normal à prototype Object.prototype
    expect(Object.getPrototypeOf(parsed)).toBe(Object.prototype);
  });

  it('doublon "__proto__" : rejet', () => {
    expect(() => parseStrictJson('{"__proto__": 1, "__proto__": 2}')).toThrow(
      DuplicateMemberError,
    );
  });

  it("doublon dans un tableau de membres (bundle)", () => {
    expect(() =>
      parseStrictJson(
        '{"members": [{"a": 1}, {"decision": "x", "decision": "y"}]}',
      ),
    ).toThrow(DuplicateMemberError);
  });

  it("profondeur bornée : rejet au-delà de la limite", () => {
    const deep = `${"[".repeat(300)}${"]".repeat(300)}`;
    expect(() => parseStrictJson(deep)).toThrow(StrictJsonError);
    try {
      parseStrictJson(deep);
      expect.unreachable();
    } catch (error) {
      expect((error as StrictJsonError).code).toBe("TOO_DEEP");
    }
  });

  it("profondeur raisonnable : acceptée", () => {
    const deep = `${"[".repeat(50)}1${"]".repeat(50)}`;
    expect(() => parseStrictJson(deep)).not.toThrow();
  });

  it("taille bornée : rejet au-delà de la limite", () => {
    const big = `{"a": "${"x".repeat(20 * 1024 * 1024)}"}`;
    expect(() => parseStrictJson(big)).toThrow(StrictJsonError);
    try {
      parseStrictJson(big);
      expect.unreachable();
    } catch (error) {
      expect((error as StrictJsonError).code).toBe("TOO_LARGE");
    }
  });

  it("JSON malformé : rejet, jamais de valeur partielle", () => {
    for (const bad of [
      "{",
      '{"a":}',
      '{"a": 1,}',
      "{'a': 1}",
      '{"a" 1}',
      "nul",
      '{"a": 01}',
      '{"a": +1}',
      '{"a": .5}',
      '{"a": 1e}',
    ]) {
      expect(() => parseStrictJson(bad)).toThrow(StrictJsonError);
    }
  });

  it("valeurs litérales et nombres : identiques à JSON.parse", () => {
    for (const text of [
      "null",
      "true",
      "false",
      "0",
      "-0",
      "1.5",
      "1e10",
      "1E-10",
      "-2.5e+3",
      '"abc"',
      '"\\u0041\\u00e9\\ud83d\\ude00"',
      "[]",
      "{}",
      "  {}  ",
      "\t{}\n",
    ]) {
      expect(parseStrictJson(text)).toEqual(JSON.parse(text));
    }
  });

  it("échappements de chaîne : identiques à JSON.parse", () => {
    const text = '"\\"\\\\\\/\\b\\f\\n\\r\\t\\u0000\\u001f"';
    expect(parseStrictJson(text)).toEqual(JSON.parse(text));
  });
});
