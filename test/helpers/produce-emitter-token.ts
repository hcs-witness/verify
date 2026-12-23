/* Producteur de jeton de contrat : exécuté par tsx, importe le code
 *  RÉEL de hybrid-vector-api — claims de présence, pseudonyme
 *  d'installation, clé de signature éphémère et sa JWK publiée — et
 *  signe avec jose comme la route d'émission. Rien de l'émetteur n'est
 *  recalculé ici : une dérive de l'émetteur doit faire échouer le
 *  contrat. Le nonce est calculé comme Witness le fait (liaison
 *  hcs-witness-nonce-v1 sur approval_id et sel) : c'est l'entrée
 *  witness_nonce que la route reçoit, l'émetteur ne fait que le copier
 *  dans le jeton. Sortie JSON sur stdout : { token, jwk, presenceClaims,
 *  iat, exp, jti, sub, nonce, nonce_salt, vectors }. */
import { createHash } from "node:crypto";
import { pathToFileURL } from "node:url";

const HVA = process.env.HVA_REPO ?? "";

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
const keys = (await import(
  pathToFileURL(`${HVA}/src/services/presenceAttestationKeys.ts`).href
)) as {
  initializePresenceAttestationKeys(env: NodeJS.ProcessEnv): Promise<void>;
  computePresenceInstallSubject(
    tenantId: string,
    audience: string,
    installId: string,
  ): string;
  getActiveSigningKey(): { kid: string; privateKey: unknown };
  getPublishedJwks(): { keys: Record<string, unknown>[] };
  getPresenceAttestationIssuer(): string;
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

/* Clé des vecteurs fixes de N5, publique par nature. */
const AUDIENCE = "https://witness.hcs-u7.com";
await keys.initializePresenceAttestationKeys({
  NODE_ENV: "test",
  BROWSERGUARD_L3_ENABLED: "true",
  BROWSERGUARD_L3_AUDIENCES: AUDIENCE,
  BROWSERGUARD_L3_CHAIN_REF_SECRET: "n5-vector-key-test-only-not-a-secret-0001",
});
const { kid, privateKey } = keys.getActiveSigningKey();
const jwk = keys.getPublishedJwks().keys.find((k) => k.kid === kid);
if (jwk === undefined) throw new Error("clé active absente du JWKS");
const vectors = [
  keys.computePresenceInstallSubject(
    "bg_tenant_vector",
    AUDIENCE,
    "7c9e6679-7425-40de-944b-e07fc1f90ae7",
  ),
  keys.computePresenceInstallSubject('tenant "é"', AUDIENCE, "install\\1,2"),
];
const sub = keys.computePresenceInstallSubject(
  "tenant-contract",
  AUDIENCE,
  "install-contract",
);
const iat = Math.floor(now / 1000);
const exp = iat + 90;
const jti = "3f6f0b16-ee2f-4a6d-8f2f-9a1d6a2c0f4e";
/* Liaison du contrat révisé : le nonce est dérivé par Witness de
 *  l'approval_id signé et du sel inscrit. approval_id est celui de la
 *  preuve du test de contrat (unsignedV5(1) de signer-v2). Pour un
 *  tableau de chaînes ASCII, JSON.stringify est exactement la forme
 *  JCS : pas d'espace, guillemets doubles, rien à échapper. */
const APPROVAL_ID = "apr_00000000000000000000000001";
const nonceSalt = createHash("sha256")
  .update("sel-contract")
  .digest("base64url");
const nonce = createHash("sha256")
  .update(
    JSON.stringify(["hcs-witness-nonce-v1", APPROVAL_ID, nonceSalt]),
    "utf8",
  )
  .digest("base64url");

/* Mêmes appels que la route d'émission (browserguardPresenceAttestation.ts)
 *  — seules les valeurs diffèrent (clé éphémère, instants fixes). */
const token = await new SignJWTCtor({ nonce, presence: presenceClaims })
  .setProtectedHeader({ alg: "ES384", typ: "JWT", kid })
  .setIssuer(keys.getPresenceAttestationIssuer())
  .setAudience(AUDIENCE)
  .setSubject(sub)
  .setIssuedAt(iat)
  .setNotBefore(iat)
  .setExpirationTime(exp)
  .setJti(jti)
  .sign(privateKey);

process.stdout.write(
  JSON.stringify({
    token,
    jwk,
    presenceClaims,
    iat,
    exp,
    jti,
    sub,
    nonce,
    nonce_salt: nonceSalt,
    vectors,
  }),
);
