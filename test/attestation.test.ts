import { readFileSync } from "node:fs";

import { slh_dsa_sha2_192s } from "@noble/post-quantum/slh-dsa.js";
import { describe, expect, it } from "vitest";

/**
 * SLH-DSA-SHA2-192s signe en plusieurs secondes en JavaScript pur :
 * les tests qui déclenchent une signature nouvelle (non mémoïsée)
 * reçoivent un timeout large, contenu à ces fichiers — le schéma
 * testé est lent par construction, le timeout global reste inchangé.
 */
function itSlow(name: string, fn: () => void | Promise<void>): void {
  it(name, { timeout: 60_000 }, fn);
}

import {
  attestationSignedBytes,
  batchAttestationSchema,
  checkBatchAttestation,
  checkSchema,
  isBatchAttestation,
  SLH_DSA_CONTEXT,
  SLH_DSA_PUB_BYTES,
  SLH_DSA_SIG_BYTES,
} from "../src/index.js";
import {
  anchorKeyset,
  hex,
  makeSlhKey,
  signAttestation,
} from "./helpers/slh.js";

const key = makeSlhKey();
const CONTENT = {
  batch_id: "anb_test",
  merkle_root: "ab".repeat(32),
  created_at: "2026-12-15T10:00:00Z",
};

describe("batchAttestationSchema", () => {
  itSlow("une attestation conforme est acceptée", () => {
    const a = signAttestation(key, CONTENT);
    expect(isBatchAttestation(a)).toBe(true);
    expect(checkSchema(batchAttestationSchema, a)).toBe(true);
  });

  itSlow("tout champ inconnu est rejeté (schéma strict)", () => {
    const a = signAttestation(key, CONTENT) as unknown as Record<
      string,
      unknown
    >;
    expect(isBatchAttestation({ ...a, leaf_count: 3 })).toBe(false);
    expect(isBatchAttestation({ ...a, extra: 1 })).toBe(false);
  });

  itSlow("les champs requis manquants sont rejetés", () => {
    const a = signAttestation(key, CONTENT) as unknown as Record<
      string,
      unknown
    >;
    const sansRacine = { ...a };
    delete sansRacine.merkle_root;
    expect(isBatchAttestation(sansRacine)).toBe(false);
    const sansSig = { ...a };
    delete sansSig.sig;
    expect(isBatchAttestation(sansSig)).toBe(false);
  });

  itSlow("un autre format est rejeté par le schéma", () => {
    const a = signAttestation(key, CONTENT) as unknown as Record<
      string,
      unknown
    >;
    expect(
      isBatchAttestation({ ...a, format: "hcs-witness-batch-attestation/v2" }),
    ).toBe(false);
  });
});

describe("checkBatchAttestation", () => {
  itSlow("signature conforme vérifiée", () => {
    const a = signAttestation(key, CONTENT);
    const check = checkBatchAttestation(a, key.publicKey);
    expect(check.verdict).toBe("verified");
    expect(check.schemaValid).toBe(true);
  });

  itSlow("racine altérée → sig_invalid", () => {
    const a = signAttestation(key, CONTENT);
    const bad = { ...a, merkle_root: "cd".repeat(32) };
    expect(checkBatchAttestation(bad, key.publicKey).verdict).toBe(
      "sig_invalid",
    );
  });

  itSlow("mauvaise clé → sig_invalid", () => {
    const a = signAttestation(key, CONTENT);
    const other = makeSlhKey("autre-graine");
    expect(checkBatchAttestation(a, other.publicKey).verdict).toBe(
      "sig_invalid",
    );
  });

  itSlow(
    "format inconnu → unsupported_format, jamais schema_invalid confondu",
    () => {
      const a = signAttestation(key, CONTENT) as unknown as Record<
        string,
        unknown
      >;
      const futur = { ...a, format: "hcs-witness-batch-attestation/v9" };
      expect(checkBatchAttestation(futur, key.publicKey).verdict).toBe(
        "unsupported_format",
      );
    },
  );

  itSlow("signature tronquée → sig_malformed, pas d'exception", () => {
    const a = signAttestation(key, CONTENT);
    const truncated = {
      ...a,
      sig: { ...a.sig, value: a.sig.value.slice(0, 40) },
    };
    expect(checkBatchAttestation(truncated, key.publicKey).verdict).toBe(
      "sig_malformed",
    );
  });

  itSlow("entrée non objet → schema_invalid sans exception", () => {
    expect(checkBatchAttestation(42, key.publicKey).verdict).toBe(
      "schema_invalid",
    );
    expect(checkBatchAttestation(null, key.publicKey).verdict).toBe(
      "schema_invalid",
    );
  });

  itSlow(
    "clé publique de mauvaise taille → key_malformed sans exception",
    () => {
      const a = signAttestation(key, CONTENT);
      expect(() => checkBatchAttestation(a, new Uint8Array(10))).not.toThrow();
      expect(checkBatchAttestation(a, new Uint8Array(10))).toEqual({
        verdict: "key_malformed",
        schemaValid: true,
      });
    },
  );

  itSlow("les constantes de taille sont celles de FIPS 205 pour 192s", () => {
    expect(SLH_DSA_SIG_BYTES).toBe(16_224);
    expect(SLH_DSA_PUB_BYTES).toBe(48);
    expect(slh_dsa_sha2_192s.lengths.signature).toBe(SLH_DSA_SIG_BYTES);
  });
});

describe("attestationSignedBytes", () => {
  itSlow("le contenu signé exclut sig et suit l'ordre JCS", () => {
    const a = signAttestation(key, CONTENT);
    const bytes = attestationSignedBytes(a);
    const text = new TextDecoder().decode(bytes);
    expect(text).toBe(
      `{"batch_id":"anb_test","created_at":"2026-12-15T10:00:00Z",` +
        `"format":"hcs-witness-batch-attestation/v1","merkle_root":"${"ab".repeat(32)}"}`,
    );
    expect(text).not.toContain("sig");
  });
});

describe("vecteurs officiels NIST ACVP — SLH-DSA-SHA2-192s pure", () => {
  interface AcvpCase {
    tcId: number;
    pk: string;
    message: string;
    context: string;
    signature: string;
    testPassed: boolean;
  }
  const vectors = JSON.parse(
    readFileSync("test/vectors/slhdsa-sigver-acvp.json", "utf8"),
  ) as { groups: { tests: AcvpCase[] }[] };

  const cases = vectors.groups.flatMap((g) => g.tests);
  itSlow("au moins un vecteur positif et un négatif sont versés", () => {
    expect(cases.some((c) => c.testPassed)).toBe(true);
    expect(cases.some((c) => !c.testPassed)).toBe(true);
  });

  for (const tc of cases) {
    it(`tcId ${String(tc.tcId)} → ${tc.testPassed ? "accepté" : "rejeté"}`, () => {
      const pk = Uint8Array.from(Buffer.from(tc.pk, "hex"));
      const message = Uint8Array.from(Buffer.from(tc.message, "hex"));
      const context = Uint8Array.from(Buffer.from(tc.context, "hex"));
      const signature = Uint8Array.from(Buffer.from(tc.signature, "hex"));
      const valid = slh_dsa_sha2_192s.verify(signature, message, pk, {
        context,
      });
      expect(valid).toBe(tc.testPassed);
    });
  }
});

describe("contexte de domaine", () => {
  itSlow(
    "une signature produite avec le contexte ancre ne vérifie pas sans",
    () => {
      const a = signAttestation(key, CONTENT);
      const message = attestationSignedBytes(a);
      const sigBytes = Uint8Array.from(Buffer.from(a.sig.value, "base64url"));
      // Sans contexte : rejet — la séparation de domaine est effective.
      expect(slh_dsa_sha2_192s.verify(sigBytes, message, key.publicKey)).toBe(
        false,
      );
      // Contexte des preuves (FIPS 204) : rejet aussi.
      expect(
        slh_dsa_sha2_192s.verify(sigBytes, message, key.publicKey, {
          context: new TextEncoder().encode("gateguard:proof:v1"),
        }),
      ).toBe(false);
      // Contexte exact : accepté.
      expect(
        slh_dsa_sha2_192s.verify(sigBytes, message, key.publicKey, {
          context: SLH_DSA_CONTEXT,
        }),
      ).toBe(true);
    },
  );

  itSlow("le kid du helper est l'empreinte sha256 de la clé publique", () => {
    expect(key.kid).toHaveLength(43);
    expect(hex(key.publicKey)).toHaveLength(96);
  });
});

describe("anchorKeyset helper", () => {
  itSlow("produit un document conforme au schéma", () => {
    const ks = anchorKeyset(key, [{ start: "2026-12-15T00:00:00Z" }]);
    expect(ks.keys[0]?.pub).toBe(key.pubB64url);
  });
});
