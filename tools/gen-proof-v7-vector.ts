/* Régénère les trois vecteurs figés v7 (preuve, liste de clés v2,
 *  clé d'émission BrowserGuard) — clés dérivées de graines fixes,
 *  jamais utilisées ailleurs. Exécution : npx tsx tools/gen-proof-v7-vector.ts
 *  Les vecteurs sont vérifiés par test/vectors-v7.test.ts. */
import { writeFileSync } from "node:fs";

import type { UnsignedProofV7 } from "../src/index.js";
import {
  makeBrowserGuardPresence,
  makeEmitter,
} from "../test/helpers/browserguard.js";
import {
  makeSignersV2,
  signV2,
  unsignedV5,
} from "../test/helpers/signer-v2.js";

const signers = makeSignersV2("vector-v7");
const emitter = makeEmitter("vector-v7-emitter");

/* Chronologie cohérente : jeton émis à 09:55, consommé à 09:55:45,
 *  preuve signée à 10:00 et expire à 10:15 — le test vérifie à 10:05. */
const iat = Math.floor(Date.parse("2026-12-20T09:55:00Z") / 1000);
const unsigned: UnsignedProofV7 = {
  ...unsignedV5(1),
  v: 7,
  browserguard_presence: makeBrowserGuardPresence(
    emitter,
    { iat, exp: iat + 90 },
    {},
    "2026-12-20T09:55:45Z",
  ),
};
const proof = signV2(unsigned, signers);

const keyset = {
  keys: signers.keyset().keys.map((k) => ({
    ...k,
    not_before: "2026-12-01T00:00:00Z",
  })),
};

writeFileSync(
  "test/vectors/proof-v7-valid.json",
  `${JSON.stringify(proof, null, 2)}\n`,
);
writeFileSync(
  "test/vectors/keys-v2-vector-v7.json",
  `${JSON.stringify(keyset, null, 2)}\n`,
);
writeFileSync(
  "test/vectors/browserguard-emitter-test-key.json",
  `${JSON.stringify(emitter.jwk, null, 2)}\n`,
);
console.log("vecteurs v7 régénérés");
