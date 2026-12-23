import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import {
  makeBrowserGuardPresence,
  makeEmitter,
} from "./helpers/browserguard.js";
import { makeSignersV2, signV2, unsignedV5 } from "./helpers/signer-v2.js";
import type { UnsignedProofV7 } from "../src/index.js";

const dir = mkdtempSync(join(tmpdir(), "hcs-v7-"));
const file = (name: string, content: unknown) => {
  const path = join(dir, name);
  writeFileSync(
    path,
    typeof content === "string" ? content : JSON.stringify(content),
  );
  return path;
};
const run = (...args: string[]) => {
  const r = spawnSync("node", ["bin/hcs-witness-verify.mjs", ...args], {
    encoding: "utf8",
  });
  return { code: r.status, out: r.stdout };
};

const s = makeSignersV2("cli-v7");
const keys = file("keys-v2.json", s.keyset());
const emitter = makeEmitter("cli-v7-emitter");

function proofV7(withAttestation: boolean) {
  const unsigned: UnsignedProofV7 = {
    ...unsignedV5(),
    v: 7,
    ...(withAttestation
      ? { browserguard_presence: makeBrowserGuardPresence(emitter) }
      : {}),
  };
  return signV2(unsigned, s);
}

describe("CLI v7", () => {
  it("affiche les faits de l'attestation : présence, kid, consumed_at", () => {
    const r = run(file("proof-v7.json", proofV7(true)), "--keys", keys);
    expect(r.code).toBe(0);
    expect(r.out).toContain("status: VALID");
    expect(r.out).toContain("browserguard presence: attested");
    expect(r.out).toContain(`key kid: ${emitter.kid}`);
    expect(r.out).toContain("consumed at: 2026-06-21T00:02:30Z");
  });

  it("n'affiche jamais sub dans la sortie", () => {
    const r = run(file("proof-v7.json", proofV7(true)), "--keys", keys);
    expect(r.out).not.toContain("pc1_");
    expect(r.out).not.toContain("pi1_");
  });

  it("une preuve v7 sans attestation vérifie sans la ligne browserguard", () => {
    const r = run(file("proof-v7-bare.json", proofV7(false)), "--keys", keys);
    expect(r.code).toBe(0);
    expect(r.out).toContain("status: VALID");
    expect(r.out).not.toContain("browserguard");
  });

  it("une attestation altérée fait échouer avec le code dédié", () => {
    /* La concordance est rompue puis la preuve est resignée par la clé
     *  Witness de test : seul le contrôle d'attestation peut échouer. */
    const bg = makeBrowserGuardPresence(emitter);
    const alteredBg = {
      ...bg,
      claims: { ...bg.claims, iat: bg.claims.iat + 1 },
    };
    const unsigned: UnsignedProofV7 = {
      ...unsignedV5(),
      v: 7,
      browserguard_presence: alteredBg,
    };
    const r = run(
      file("proof-v7-tampered.json", signV2(unsigned, s)),
      "--keys",
      keys,
    );
    expect(r.code).toBe(1);
    expect(r.out).toContain("BROWSERGUARD_ATTESTATION_INVALID");
  });
});

describe("CLI v7 : --audience et avertissement clé auto-déclarée", () => {
  const RECETTE = "https://witness-recette.example";

  function proofWithAudience(aud?: string) {
    const unsigned: UnsignedProofV7 = {
      ...unsignedV5(),
      v: 7,
      browserguard_presence: makeBrowserGuardPresence(
        emitter,
        aud === undefined ? {} : { aud },
      ),
    };
    return signV2(unsigned, s);
  }

  it("une attestation d'une autre audience est refusée sans --audience", () => {
    const r = run(
      file("proof-v7-recette.json", proofWithAudience(RECETTE)),
      "--keys",
      keys,
    );
    expect(r.code).toBe(1);
    expect(r.out).toContain("BROWSERGUARD_ATTESTATION_INVALID");
  });

  it("la même attestation est acceptée avec --audience", () => {
    const r = run(
      file("proof-v7-recette.json", proofWithAudience(RECETTE)),
      "--keys",
      keys,
      "--audience",
      RECETTE,
    );
    expect(r.code).toBe(0);
    expect(r.out).toContain("status: VALID");
  });

  it("une --audience sans rapport ne débloque rien", () => {
    const r = run(
      file("proof-v7-recette.json", proofWithAudience(RECETTE)),
      "--keys",
      keys,
      "--audience",
      "https://witness-autre.example",
    );
    expect(r.code).toBe(1);
    expect(r.out).toContain("BROWSERGUARD_ATTESTATION_INVALID");
  });

  it("la ligne warning signale la clé auto-déclarée en sortie texte", () => {
    const r = run(file("proof-v7.json", proofWithAudience()), "--keys", keys);
    expect(r.code).toBe(0);
    expect(r.out).toContain("status: VALID");
    expect(r.out).toContain("warning: BROWSERGUARD_SELF_DECLARED_KEY");
  });

  it("le rapport --json porte le même avertissement", () => {
    const r = run(
      file("proof-v7.json", proofWithAudience()),
      "--keys",
      keys,
      "--json",
    );
    expect(r.code).toBe(0);
    const report = JSON.parse(r.out) as { warnings?: string[] };
    expect(report.warnings).toContain("BROWSERGUARD_SELF_DECLARED_KEY");
  });

  it("une preuve v7 sans attestation ne porte aucun avertissement", () => {
    const r = run(file("proof-v7-bare.json", proofV7(false)), "--keys", keys);
    expect(r.code).toBe(0);
    expect(r.out).not.toContain("warning:");
  });
});

describe("CLI --presence-key", () => {
  const entry = {
    kid: emitter.jwk.kid,
    jwk: emitter.jwk,
    iss: "https://api.hcs-u7.com/hv",
  };

  it("la clé fournie fait disparaître l'avertissement de clé auto-déclarée", () => {
    /* Sans l'option, la clé d'émission de test est auto-déclarée :
     *  la ligne warning est là. Avec elle, plus d'avertissement. */
    const proof = file("proof-pk.json", proofV7(true));
    const without = run(proof, "--keys", keys);
    expect(without.out).toContain("warning: BROWSERGUARD_SELF_DECLARED_KEY");
    const keyFile = file("presence-key.json", entry);
    const withKey = run(proof, "--keys", keys, "--presence-key", keyFile);
    expect(withKey.code).toBe(0);
    expect(withKey.out).toContain("status: VALID");
    expect(withKey.out).not.toContain("BROWSERGUARD_SELF_DECLARED_KEY");
  });

  it("un fichier de clé incohérent fait échouer la CLI", () => {
    const bad = file("presence-key-bad.json", {
      ...entry,
      kid: "0".repeat(43),
    });
    const r = run(
      file("proof-pk2.json", proofV7(true)),
      "--keys",
      keys,
      "--presence-key",
      bad,
    );
    expect(r.code).not.toBe(0);
  });
});

describe("CLI --require-presence", () => {
  it("une preuve v7 avec attestation vérifie avec le drapeau", () => {
    const r = run(
      file("proof-rp.json", proofV7(true)),
      "--keys",
      keys,
      "--require-presence",
    );
    expect(r.code).toBe(0);
    expect(r.out).toContain("status: VALID");
  });

  it("une preuve v7 sans attestation est refusée avec le drapeau", () => {
    const r = run(
      file("proof-rp-bare.json", proofV7(false)),
      "--keys",
      keys,
      "--require-presence",
    );
    expect(r.code).not.toBe(0);
    expect(r.out).toContain("BROWSERGUARD_ATTESTATION_REQUIRED");
  });

  it("la même preuve vérifie sans le drapeau", () => {
    const r = run(file("proof-rp-bare2.json", proofV7(false)), "--keys", keys);
    expect(r.code).toBe(0);
    expect(r.out).toContain("status: VALID");
  });
});
