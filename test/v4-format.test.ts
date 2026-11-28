import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import {
  bundleSchema,
  canonicalBytes,
  checkSchema,
  isProofV4,
  proofFingerprint,
  proofV4Schema,
} from "../src/index.js";

function read(name: string): never {
  return JSON.parse(readFileSync(`test/vectors/v4/${name}`, "utf8")) as never;
}

const bundle = read("valid-approved-2of2.json") as {
  envelope: Record<string, unknown>;
  members: Record<string, unknown>[];
};

function mutatedEnvelope(mutate: (doc: Record<string, unknown>) => void) {
  const copy = JSON.parse(JSON.stringify(bundle.envelope)) as Record<
    string,
    unknown
  >;
  mutate(copy);
  return copy;
}

describe("format v4 — schéma strict", () => {
  it("accepte l'enveloppe du vecteur valide", () => {
    expect(checkSchema(proofV4Schema, bundle.envelope)).toBe(true);
    expect(isProofV4(bundle.envelope)).toBe(true);
  });

  it("rejette une propriété racine inconnue", () => {
    expect(
      isProofV4(
        mutatedEnvelope((doc) => {
          doc.unknown = true;
        }),
      ),
    ).toBe(false);
  });

  it("rejette une propriété inconnue dans approvals et sig", () => {
    expect(
      isProofV4(
        mutatedEnvelope((doc) => {
          const first = (doc.approvals as Record<string, unknown>[])[0];
          if (first === undefined) throw new Error("missing approval");
          first.unknown = true;
        }),
      ),
    ).toBe(false);
    expect(
      isProofV4(
        mutatedEnvelope((doc) => {
          (doc.sig as Record<string, unknown>).unknown = true;
        }),
      ),
    ).toBe(false);
  });

  it("borne required_approvals dans le schéma", () => {
    for (const value of [1, 6, 2.5, "2"]) {
      expect(
        isProofV4(
          mutatedEnvelope((doc) => {
            doc.required_approvals = value;
          }),
        ),
      ).toBe(false);
    }
  });

  it("exige des horodatages rfc3339 UTC au format v3", () => {
    for (const value of [
      "2026-12-01 10:05:00Z",
      "2026-12-01T10:05:00+00:00",
      "not-a-date",
    ]) {
      expect(
        isProofV4(
          mutatedEnvelope((doc) => {
            doc.issued_at = value;
          }),
        ),
      ).toBe(false);
    }
  });

  it("rejette les variantes hors enum", () => {
    for (const [key, value] of [
      ["decision", "expired"],
      ["approver_distinctness", "person"],
    ] as const) {
      expect(
        isProofV4(
          mutatedEnvelope((doc) => {
            doc[key] = value;
          }),
        ),
      ).toBe(false);
    }
  });
});

describe("format bundle — schéma strict de racine", () => {
  it("accepte le bundle du vecteur valide", () => {
    expect(checkSchema(bundleSchema, bundle)).toBe(true);
  });

  it("rejette type/version incorrects et propriété inconnue", () => {
    expect(checkSchema(bundleSchema, { ...bundle, type: "other" })).toBe(false);
    expect(checkSchema(bundleSchema, { ...bundle, version: 2 })).toBe(false);
    expect(checkSchema(bundleSchema, { ...bundle, extra: true })).toBe(false);
  });
});

describe("proofFingerprint", () => {
  it("égale sha256(JCS(document complet sans anchor))", () => {
    const member = bundle.members[0];
    const expected = createHash("sha256")
      .update(canonicalBytes(member))
      .digest("hex");
    expect(proofFingerprint(member)).toBe(expected);
  });

  it("exclut anchor mais inclut les signatures", () => {
    const member = bundle.members[0];
    const anchored = {
      ...member,
      anchor: {
        batch_id: "apb_test",
        merkle_root: "0".repeat(64),
        leaf_index: 0,
        path: [],
      },
    };
    expect(proofFingerprint(anchored)).toBe(proofFingerprint(member));
    const altered = JSON.parse(JSON.stringify(member)) as {
      sig: { es256: { value: string } };
    };
    altered.sig.es256.value = altered.sig.es256.value.replace(/.$/, "A");
    expect(proofFingerprint(altered)).not.toBe(proofFingerprint(member));
  });
});
