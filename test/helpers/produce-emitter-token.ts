/* Producteur de jeton de contrat : exécuté par tsx, importe le code
 *  RÉEL de hybrid-vector-api (buildPresenceResponse) et signe avec
 *  jose exactement comme la route d'émission (mêmes appels, même
 *  bibliothèque, clé de test). Sortie JSON sur stdout :
 *  { token, jwk, presenceClaims, iat, exp, jti, sub }. */
import { createHash, generateKeyPairSync } from "node:crypto";
import { pathToFileURL } from "node:url";

const HVA =
  process.env.HVA_REPO ?? "";

const scoring = (await import(
  pathToFileURL(`${HVA}/src/routes/shared/behaviorScoring.ts`).href
)) as {
  createPresenceState(now: number, chainId?: string): Record<string, unknown>;
  buildPresenceResponse(
    presence: unknown,
    now: number,
    options?: { includeCoverageMask?: boolean },
  ): Record<string, unknown> | null;
};
const { SignJWT } = (await import(
  pathToFileURL(`${HVA}/node_modules/jose/dist/node/esm/index.js`).href
)) as { SignJWT: unknown };

/* Interface minimale de la chaîne fluent de jose — le contrat testé
 *  est la forme du jeton, pas le typage de la bibliothèque. */
interface JwtSigner {
  setProtectedHeader(h: Record<string, unknown>): JwtSigner;
  setIssuer(s: string): JwtSigner;
  setAudience(s: string): JwtSigner;
  setSubject(s: string): JwtSigner;
  setIssuedAt(n: number): JwtSigner;
  setNotBefore(n: number): JwtSigner;
  setExpirationTime(n: number): JwtSigner;
  setJti(s: string): JwtSigner;
  sign(k: unknown): Promise<string>;
}
const SignJWTCtor = SignJWT as new (
  payload: Record<string, unknown>,
) => JwtSigner;

/* La chaîne d'appels de jose est fluent : le type précis importe peu,
 *  le contrat testé est la forme du jeton. */
const now = 1782000000000;
const presence = scoring.createPresenceState(
  now - 120_000,
  "chain-contract-test",
);
const presenceClaims = scoring.buildPresenceResponse(presence, now);
if (presenceClaims === null) throw new Error("buildPresenceResponse null");

const { privateKey, publicKey } = generateKeyPairSync("ec", {
  namedCurve: "P-384",
});
const jwk = publicKey.export({ format: "jwk" }) as Record<string, unknown>;
const kid = createHash("sha256")
  .update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }))
  .digest("base64url");
const sub = `pc1_${createHash("sha256").update("contract-test").digest("base64url")}`;
const iat = Math.floor(now / 1000);
const exp = iat + 90;
const jti = "3f6f0b16-ee2f-4a6d-8f2f-9a1d6a2c0f4e";
const nonce = createHash("sha256").update("nonce-contract").digest("base64url");

/* Mêmes appels que browserguardPresenceAttestation.ts:330 — seules les
 *  valeurs diffèrent (clé de test, instants fixes). */
const token = await new SignJWTCtor({ nonce, presence: presenceClaims })
  .setProtectedHeader({ alg: "ES384", typ: "JWT", kid })
  .setIssuer("https://attest.hcs-u7.com")
  .setAudience("witness.hcs-u7.com")
  .setSubject(sub)
  .setIssuedAt(iat)
  .setNotBefore(iat)
  .setExpirationTime(exp)
  .setJti(jti)
  .sign(privateKey);

process.stdout.write(
  JSON.stringify({
    token,
    jwk: { ...jwk, kid, use: "sig", alg: "ES384" },
    presenceClaims,
    iat,
    exp,
    jti,
    sub,
  }),
);
