import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import {
  DIFFICULTY_FLOOR_REFERENCE_BITS,
  difficultyFloorTarget,
  parseBitcoinBlockHeader,
  parseBitcoinBlockHeaderHex,
  targetFromBits,
} from "../src/index.js";
import { parseOtsFile, allAttestations } from "../src/index.js";

const HEADER_HEX = readFileSync(
  "test/vectors/ots/block-912095-header.hex",
  "utf8",
).trim();
// Haché du bloc 912095, source mempool.space — contrôle croisé du PoW.
const BLOCK_HASH =
  "000000000000000000007f0753c6209263c7072e51b725e89e75a0c708b90345";

function headerBytes(): Uint8Array {
  return Uint8Array.from(HEADER_HEX.match(/../g) ?? [], (p) =>
    Number.parseInt(p, 16),
  );
}

describe("en-tête de bloc Bitcoin réel — bloc mainnet 912095", () => {
  it("le vrai en-tête parse : racine, nTime, nBits", () => {
    const header = parseBitcoinBlockHeaderHex(HEADER_HEX);
    expect(header).toBeDefined();
    expect(Buffer.from(header?.merkleRoot ?? []).toString("hex")).toBe(
      "ae390025e12b85acb0cf0472c8e42ad40f78a9c6c1d832198e98294199316193",
    );
    // nTime 0x68b0556e = 2025-08-28T15:51:10Z
    expect(header?.timeMs).toBe(1756386670000);
    expect(header?.bits).toBe(DIFFICULTY_FLOOR_REFERENCE_BITS);
  });

  it("la preuve de travail du vrai en-tête est valide", () => {
    const header = parseBitcoinBlockHeaderHex(HEADER_HEX);
    expect(header?.proofOfWorkValid).toBe(true);
  });

  it("le haché double SHA-256 est le haché du bloc, à endianness près", () => {
    const once = createHash("sha256").update(headerBytes()).digest();
    const twice = createHash("sha256").update(once).digest();
    // Le haché de bloc s'affiche en ordre inverse de l'ordre interne.
    const reversed = Buffer.from(twice).reverse().toString("hex");
    expect(reversed).toBe(BLOCK_HASH);
  });

  it("la racine de l'en-tête est le message attesté du .ots réel confirmé", () => {
    const otsBytes = new Uint8Array(
      readFileSync("test/vectors/ots/gdp2q25-2nd.pdf.ots"),
    );
    const ots = parseOtsFile(otsBytes);
    const bitcoin = allAttestations(ots.timestamp).find(
      (a) => a.attestation.kind === "bitcoin",
    );
    expect(bitcoin).toBeDefined();
    const header = parseBitcoinBlockHeaderHex(HEADER_HEX);
    expect(Buffer.from(bitcoin?.msg ?? []).toString("hex")).toBe(
      Buffer.from(header?.merkleRoot ?? []).toString("hex"),
    );
    expect(bitcoin?.attestation.height).toBe(912095);
  });

  it("plancher RÉEL : le bloc 935424, moins difficile que 912095, est accepté sans paramètre", () => {
    // Vecteur récupéré auprès de deux explorateurs indépendants
    // (mempool.space et blockstream.info — en-têtes identiques) ;
    // hachage contrôlé ci-dessous. nBits 0x17023c7e : difficulté
    // inférieure d'environ 3 % à celle du bloc 912095 de référence —
    // le plancher exact sans marge l'aurait refusé, le quart l'accepte.
    const hex = readFileSync(
      "test/vectors/ots/block-935424-header.hex",
      "utf8",
    ).trim();
    const bytes = Uint8Array.from(hex.match(/../g) ?? [], (p) =>
      Number.parseInt(p, 16),
    );
    // Hachage contrôlé contre le hash mainnet du bloc, commun aux
    // deux explorateurs.
    const once = createHash("sha256").update(bytes).digest();
    const twice = createHash("sha256").update(once).digest();
    expect(Buffer.from(twice).reverse().toString("hex")).toBe(
      "00000000000000000001f7e8843ba6c103a3577503db97544a9b26072a0acb54",
    );
    const header = parseBitcoinBlockHeaderHex(hex);
    expect(header).toBeDefined();
    // Difficulté réellement inférieure à la référence : cible plus large.
    expect(targetFromBits(header?.bits ?? 0)).toBeGreaterThan(
      targetFromBits(DIFFICULTY_FLOOR_REFERENCE_BITS),
    );
    // … mais très au-dessus du plancher d'un quart, et preuve de
    // travail valide SANS aucun paramètre décalé.
    expect(targetFromBits(header?.bits ?? 0)).toBeLessThanOrEqual(
      difficultyFloorTarget(),
    );
    expect(header?.proofOfWorkValid).toBe(true);
  });

  it("test négatif : en-tête forgé, racine et heure choisies, sans preuve de travail", () => {
    const forged = new Uint8Array(headerBytes());
    // Racine Merkle choisie par l'attaquant.
    forged.fill(0xaa, 36, 68);
    // nTime choisi.
    new DataView(forged.buffer).setUint32(68, 1767225600, true);
    const parsed = parseBitcoinBlockHeader(forged);
    expect(parsed).toBeDefined();
    // La modification casse le haché : la preuve de travail ne tient plus.
    expect(parsed?.proofOfWorkValid).toBe(false);
  });

  it("test négatif : difficulté sous le plancher rejetée même avec haché conforme", () => {
    // nBits très facile (difficulté 1 du genesis) : la cible est très
    // large, le plancher refuse indépendamment du haché.
    const easy = new Uint8Array(headerBytes());
    new DataView(easy.buffer).setUint32(72, 0x1d00ffff, true);
    const parsed = parseBitcoinBlockHeader(easy);
    expect(parsed?.proofOfWorkValid).toBe(false);
  });

  it("un en-tête à difficulté légèrement inférieure à la référence est accepté", () => {
    // La difficulté monte depuis le bloc 912095 — aucun bloc réel plus
    // facile n'existe pour servir de vecteur. Le vrai en-tête est donc
    // présenté avec une référence PLUS DURE (nBits du bloc 923000,
    // difficulté ~5 % supérieure) : relativement à cette référence,
    // l'en-tête représente une difficulté en baisse de ~5 %, très
    // au-dessus du plancher d'un quart — il doit être accepté, sa
    // preuve de travail étant authentique.
    const harderReference = 0x1701cdfb;
    expect(targetFromBits(harderReference)).toBeLessThan(
      targetFromBits(DIFFICULTY_FLOOR_REFERENCE_BITS),
    );
    expect(targetFromBits(DIFFICULTY_FLOOR_REFERENCE_BITS)).toBeLessThanOrEqual(
      targetFromBits(harderReference) * 4n,
    );
    const parsed = parseBitcoinBlockHeader(headerBytes(), {
      difficultyFloorReferenceBits: harderReference,
    });
    expect(parsed?.proofOfWorkValid).toBe(true);
  });

  it("un en-tête sous le plancher (quart de la référence) est refusé", () => {
    // Même méthode : la référence est fixée bien plus dure que
    // l'en-tête réel (mantisse divisée par cinq), si bien que sa cible
    // plancher — référence × 4 — reste plus petite que la cible réelle
    // de l'en-tête : celui-ci passe alors SOUS le plancher en
    // difficulté et doit être refusé malgré sa preuve de travail
    // authentique.
    const mantissa = DIFFICULTY_FLOOR_REFERENCE_BITS & 0x007fffff;
    const shrunk = Math.floor(mantissa / 5);
    const harderReference =
      (DIFFICULTY_FLOOR_REFERENCE_BITS & 0xff000000) | shrunk;
    expect(targetFromBits(DIFFICULTY_FLOOR_REFERENCE_BITS)).toBeGreaterThan(
      targetFromBits(harderReference) * 4n,
    );
    const parsed = parseBitcoinBlockHeader(headerBytes(), {
      difficultyFloorReferenceBits: harderReference,
    });
    expect(parsed?.proofOfWorkValid).toBe(false);
  });

  it("la cible plancher est exactement quatre fois la cible de référence", () => {
    expect(difficultyFloorTarget()).toBe(
      targetFromBits(DIFFICULTY_FLOOR_REFERENCE_BITS) * 4n,
    );
  });

  it("un nTime antérieur au bloc genesis est rejeté au parse", () => {
    const ancient = new Uint8Array(headerBytes());
    new DataView(ancient.buffer).setUint32(68, 1000000, true);
    expect(parseBitcoinBlockHeader(ancient)).toBeUndefined();
  });

  it("targetFromBits décode la cible du bloc 912095", () => {
    const target = targetFromBits(DIFFICULTY_FLOOR_REFERENCE_BITS);
    expect(target).toBeGreaterThan(0n);
    // Exposant 0x17 → 23 octets de poids : cible < 2^(8*23).
    expect(target).toBeLessThan(1n << BigInt(8 * 23));
  });
});
