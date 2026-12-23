import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { verifyProofV7, type UnsignedProofV7 } from "../src/index.js";
import { makeSignersV2, signV2, unsignedV5 } from "./helpers/signer-v2.js";
import type { BrowserGuardPresence } from "../src/index.js";

/* Test de contrat : un vrai jeton produit par le code de
 *  hybrid-vector-api (claims `presence`, pseudonyme d'installation, clé
 *  et JWK de l'émetteur, signé par jose comme la route d'émission) doit
 *  être accepté par le paquet. Toute dérive de l'une de ces formes côté
 *  émetteur fait échouer ce test — c'est la garde contre l'écart
 *  corrigé avant la publication de la 2.6.1 (champs inventés human_likeness et consorts). */

const HVA = process.env.HVA_REPO ?? "";
const repoPresent = existsSync(`${HVA}/src/routes/shared/behaviorScoring.ts`);

interface Produced {
  token: string;
  jwk: BrowserGuardPresence["jwk"];
  presenceClaims: Record<string, unknown>;
  iat: number;
  exp: number;
  jti: string;
  sub: string;
  nonce: string;
  nonce_salt: string;
  vectors: string[];
}

function produceRealToken(): Produced {
  const r = spawnSync("npx", ["tsx", "test/helpers/produce-emitter-token.ts"], {
    encoding: "utf8",
    env: { ...process.env, HVA_REPO: HVA },
    timeout: 120_000,
  });
  if (r.status !== 0 || r.stdout.length === 0) {
    throw new Error(`production du jeton de contrat impossible: ${r.stderr}`);
  }
  return JSON.parse(r.stdout) as Produced;
}

describe("contrat émetteur réel", () => {
  it.skipIf(!repoPresent)(
    "un vrai jeton du code de hybrid-vector-api vérifie dans une preuve v7",
    () => {
      const produced = produceRealToken();
      const bg: BrowserGuardPresence = {
        token: produced.token,
        jwk: produced.jwk,
        claims: {
          sub: produced.sub,
          presence:
            produced.presenceClaims as BrowserGuardPresence["claims"]["presence"],
          iat: produced.iat,
          exp: produced.exp,
          jti: produced.jti,
        },
        consumed_at: "2026-06-21T00:02:30Z",
        nonce_salt: produced.nonce_salt,
      };
      const signers = makeSignersV2("contract-suite");
      const unsigned: UnsignedProofV7 = {
        ...unsignedV5(1),
        v: 7,
        browserguard_presence: bg,
      };
      const proof = signV2(unsigned, signers);
      const result = verifyProofV7(proof, signers.keyset(), {
        now: new Date("2026-12-20T10:05:00Z"),
      });
      expect(result).toMatchObject({ valid: true, errors: [] });
    },
  );

  it.skipIf(!repoPresent)(
    "la forme presence du jeton réel est celle du contrat, aucun champ en plus ou en moins",
    () => {
      const produced = produceRealToken();
      expect(Object.keys(produced.presenceClaims).sort()).toEqual(
        [
          "v",
          "behavioral_since",
          "active_since",
          "last_evidence_at",
          "coverage_bps_30m",
          "window_minutes",
          "idle_gap_count",
          "epoch",
          "generation",
        ].sort(),
      );
    },
  );

  it.skipIf(!repoPresent)(
    "le pseudonyme d'installation réel rend les deux vecteurs fixes de N5",
    () => {
      /* Calculés hors de tout code des deux dépôts (contrat N5, §4). Le
       *  second fige l'encodage JSON : guillemets, non-ASCII, barre
       *  oblique inverse, virgule. */
      expect(produceRealToken().vectors).toEqual([
        "pi1__OvPWAte2C99GmteDUH6gDZgTJU9aT4T_YADl7W9axI",
        "pi1_lZRLOdbeLgMZ3mrlCR8QnhEbfDcGh0dEcswovBS5rAs",
      ]);
    },
  );
});
