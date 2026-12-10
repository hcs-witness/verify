import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import {
  bytesToB64url,
  isPresenceBenchKeyset,
  presenceBenchProductionKeyset,
} from "../src/index.js";

function sha256HexFile(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

describe("empreintes des fichiers versés du contrat presencebench:report:v1", () => {
  it.each([
    [
      "docs/contracts/report-v1/rapport-banc-v1.md",
      "becbf8066d957ab0481d03071e75d41db2e982ac75ee98b51755f129c0f78c3d",
    ],
    [
      "src/presencebench/rapport-banc-v1.schema.json",
      "460c4f6f46c0723799fcc1a2f692f5af7663f4ee379a44471cef8de9cead14f4",
    ],
    [
      "src/presencebench/presencebench-keys-v1.schema.json",
      "0522e9d544dabbdb961653848a72a588f7110cd00c3e4fb91ef4abc70fe19630",
    ],
    [
      "test/vectors/report-v1/index.json",
      "fbb0692845c0c2786d02a2dba43b02a4e6fc7a79c16c356977a4b4012cc3e7f1",
    ],
    [
      "src/presencebench/presencebench-keys.json",
      "d0fc6ec2ca10336b555f2f0773589ad8109f202f6db92fcb3ba95fb16c2c8071",
    ],
  ])("%s : empreinte exacte", (path, expected) => {
    expect(sha256HexFile(path)).toBe(expected);
  });
});

describe("contrôle croisé du jeu de clés de production", () => {
  function sha256(bytes: Uint8Array): Uint8Array {
    return new Uint8Array(createHash("sha256").update(bytes).digest());
  }

  function es256Thumbprint(key: { x: string; y: string }): string {
    // RFC 7638 : membres obligatoires dans l'ordre lexicographique.
    const json = JSON.stringify({
      crv: "P-256",
      kty: "EC",
      x: key.x,
      y: key.y,
    });
    return bytesToB64url(sha256(new TextEncoder().encode(json)));
  }

  it("le jeu embarqué est conforme au schéma publié", () => {
    expect(isPresenceBenchKeyset(presenceBenchProductionKeyset)).toBe(true);
    expect(presenceBenchProductionKeyset.keys).toHaveLength(2);
  });

  it("kid ES256 recalculé selon la règle du contrat", () => {
    const es = presenceBenchProductionKeyset.keys.find(
      (k) => k.alg === "ES256",
    );
    if (es === undefined) throw new Error("jeu incomplet");
    expect(es256Thumbprint(es)).toBe(
      "2jCzvyAQBBkXRi_RgA61foN67qdzWHaFckc4jK7p6IQ",
    );
    expect(es.kid).toBe("2jCzvyAQBBkXRi_RgA61foN67qdzWHaFckc4jK7p6IQ");
  });

  it("kid ML-DSA-65 recalculé selon la règle du contrat", () => {
    const ml = presenceBenchProductionKeyset.keys.find(
      (k) => k.alg === "ML-DSA-65",
    );
    if (ml === undefined) throw new Error("jeu incomplet");
    const pub = Buffer.from(ml.pub, "base64url");
    expect(pub).toHaveLength(1952);
    const kid = bytesToB64url(sha256(new Uint8Array(pub)));
    expect(kid).toBe("ZjcMOErAttVRNkM4OO1eFDjTQflbRlWocgB1o9w2DPU");
    expect(ml.kid).toBe("ZjcMOErAttVRNkM4OO1eFDjTQflbRlWocgB1o9w2DPU");
  });

  it("not_before est l'instant annoncé et use vaut sig", () => {
    for (const key of presenceBenchProductionKeyset.keys) {
      expect(key.not_before).toBe("2026-12-09T00:00:00Z");
      expect(key.use).toBe("sig");
      expect(key.status).toBe("active");
    }
  });
});
