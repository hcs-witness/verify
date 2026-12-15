/**
 * Utilitaires de test pour les attestations de lot SLH-DSA (ADR 0078) :
 * génération de clés, fabrication d'attestations signées et de documents
 * de clés d'ancrage. Vit sous test/ uniquement — jamais dans le paquet.
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

import { slh_dsa_sha2_192s } from "@noble/post-quantum/slh-dsa.js";

import {
  attestationSignedBytes,
  bytesToB64url,
  canonicalBytes,
  SLH_DSA_CONTEXT,
  type AnchorKeyset,
  type BatchAttestation,
} from "../../src/index.js";

function sha256(data: Uint8Array): Uint8Array {
  return createHash("sha256").update(data).digest();
}

export interface TestSlhKey {
  readonly publicKey: Uint8Array;
  readonly secretKey: Uint8Array;
  readonly kid: string;
  readonly pubB64url: string;
}

export function makeSlhKey(label = "slh-test-seed"): TestSlhKey {
  const seed = createHash("sha256").update(label).digest();
  const full = new Uint8Array(72);
  full.set(seed.subarray(0, 72));
  const { secretKey, publicKey } = slh_dsa_sha2_192s.keygen(full);
  return {
    publicKey,
    secretKey,
    kid: bytesToB64url(sha256(publicKey)),
    pubB64url: bytesToB64url(publicKey),
  };
}

/**
 * Mémoïsation par (clé, contenu), persistée dans
 * `test/vectors/slh-attestation-cache.json` : une signature
 * SLH-DSA-SHA2-192s coûte plusieurs secondes en JavaScript pur — et
 * plusieurs dizaines de secondes sous instrumentation de couverture.
 * Le cache fichier est commité : aucune signature n'a lieu pendant les
 * tests, chaque test lit une attestation précalculée et la copie pour
 * interdire toute mutation partagée. La vérification, elle, est
 * toujours calculée à l'exécution — c'est elle qui est testée.
 *
 * Un contenu nouveau (clé absente du cache) est signé à la volée en
 * développement ; lancer une fois `SLH_FIXTURE_RECORD=1 npm test` et
 * commiter le cache mis à jour. Sous CI (NODE_ENV=test sans le
 * drapeau... en pratique : si la variable CI est présente), un contenu
 * absent est une erreur explicite — jamais de signature à la volée.
 */
const CACHE_PATH = new URL(
  "../vectors/slh-attestation-cache.json",
  import.meta.url,
);

function loadCacheFile(): Record<string, BatchAttestation> {
  try {
    return JSON.parse(readFileSync(CACHE_PATH, "utf8")) as Record<
      string,
      BatchAttestation
    >;
  } catch {
    return {};
  }
}

const attestationCache = new Map<string, BatchAttestation>(
  Object.entries(loadCacheFile()),
);

function persistCacheFile(): void {
  // Les workers vitest sont des processus séparés : fusionner avec le
  // fichier sur disque pour ne pas perdre les entrées des autres.
  for (const [k, v] of Object.entries(loadCacheFile())) {
    if (!attestationCache.has(k)) attestationCache.set(k, v);
  }
  const sorted = Object.fromEntries(
    [...attestationCache.entries()].sort(([a], [b]) => (a < b ? -1 : 1)),
  );
  writeFileSync(CACHE_PATH, `${JSON.stringify(sorted, null, 2)}\n`);
}

export function signAttestation(
  key: TestSlhKey,
  content: {
    batch_id: string;
    merkle_root: string;
    created_at: string;
  },
): BatchAttestation {
  const cacheKey = `${key.kid}:${JSON.stringify(content)}`;
  const cached = attestationCache.get(cacheKey);
  if (cached !== undefined) {
    return JSON.parse(JSON.stringify(cached)) as BatchAttestation;
  }
  if (process.env.SLH_FIXTURE_RECORD !== "1" && process.env.CI !== undefined) {
    throw new Error(
      `slh fixture cache miss — regenerate with SLH_FIXTURE_RECORD=1 (${cacheKey.slice(0, 48)}…)`,
    );
  }
  const attestation = {
    format: "hcs-witness-batch-attestation/v1" as const,
    ...content,
    sig: { alg: "SLH-DSA-SHA2-192s" as const, kid: key.kid, value: "" },
  };
  const message = attestationSignedBytes({
    ...attestation,
    sig: { ...attestation.sig, value: "x" },
  });
  const sig = slh_dsa_sha2_192s.sign(message, key.secretKey, {
    context: SLH_DSA_CONTEXT,
  });
  const signed = {
    ...attestation,
    sig: { ...attestation.sig, value: bytesToB64url(sig) },
  };
  attestationCache.set(cacheKey, signed);
  persistCacheFile();
  return JSON.parse(JSON.stringify(signed)) as BatchAttestation;
}

export function anchorKeyset(
  key: TestSlhKey,
  periods: { start: string; end?: string }[] = [],
  notBefore = "2026-01-01T00:00:00Z",
): AnchorKeyset {
  return {
    format: "hcs-witness-anchor-keys/v1",
    keys: [
      {
        kty: "AKP",
        alg: "SLH-DSA-SHA2-192s",
        pub: key.pubB64url,
        use: "sig",
        kid: key.kid,
        status: "active",
        not_before: notBefore,
      },
    ],
    signing_periods: periods,
  };
}

export function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

export { canonicalBytes };
