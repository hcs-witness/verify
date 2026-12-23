import { createHash } from "node:crypto";

/* Liste épinglée des clés HCS Presence connues (production) — les
 *  seules pour lesquelles la vérification d'une attestation
 *  BrowserGuard est silencieuse. Une attestation signée par toute
 *  autre clé reste vérifiable hors ligne (la clé figée est dans la
 *  preuve) mais porte l'avertissement « clé auto-déclarée » : n'importe
 *  quel émetteur peut produire une paire de clés et l'inscrire.
 *
 *  Chaque entrée porte l'émetteur (`iss`) attendu du jeton signé par
 *  cette clé : la clé et l'émetteur ne sont pas séparables — une clé
 *  de production ne signe que des jetons de l'émetteur de production.
 *
 *  La valeur de production a été lue dans le JWKS public
 *  (document public, lecture seule) et vérifiée : le kid est
 *  l'empreinte RFC 7638 de la JWK. Toute modification de cette liste
 *  est une décision de sécurité — vérifier la clé hors bande. */

/** Empreinte RFC 7638 d'une JWK EC P-384 : base64url(SHA-256 du JSON
 *  canonique des membres requis, ordre lexicographique, sans espace).
 *  `canonicalize` n'est pas utilisée ici : RFC 7638 impose exactement
 *  quatre membres, dans l'ordre fixe crv/kty/x/y — la construction
 *  littérale est la forme canonique. */
export function rfc7638Thumbprint(jwk: {
  crv: string;
  kty: string;
  x: string;
  y: string;
}): string {
  const canonical = `{"crv":${JSON.stringify(jwk.crv)},"kty":${JSON.stringify(
    jwk.kty,
  )},"x":${JSON.stringify(jwk.x)},"y":${JSON.stringify(jwk.y)}}`;
  return createHash("sha256").update(canonical, "utf8").digest("base64url");
}

export interface PinnedPresenceKey {
  readonly kid: string;
  readonly jwk: {
    readonly kty: "EC";
    readonly crv: "P-384";
    readonly x: string;
    readonly y: string;
    readonly kid: string;
    readonly use: "sig";
    readonly alg: "ES384";
  };
  readonly iss: string;
}

/** Émetteur de production HCS Presence — exigé même pour une clé non
 *  épinglée : un jeton d'un autre émetteur n'a rien à faire dans une
 *  preuve Witness, clé connue ou non. */
export const PRESENCE_ISSUER_PRODUCTION = "https://api.hcs-u7.com/hv";

/** Audience de production du service Witness public — instance autre :
 *  option `expectedAudiences` du vérificateur. */
export const WITNESS_AUDIENCE_PRODUCTION = "https://witness.hcs-u7.com";

const PRODUCTION_KEY_JWK = {
  kty: "EC",
  crv: "P-384",
  x: "a1-iPzPLS9LYYkkhD5QebzgQy9Ig7jnTUJur_EucbZGbCe15rZclt61EyjWo4L3F",
  y: "hQ7fTSNknqxhY4gOsnprfy6tnKba-kUB-XWN6HSX4wVGsnPADUFb1ZBHQriMautw",
  kid: "TbA6PLJjr3dOvBXR82Ojb-dueX0Z7Du1aM_ucqLnj3Q",
  use: "sig",
  alg: "ES384",
} as const;

/** Garde-fou à l'édition, appliqué à chaque entrée de la liste au
 *  chargement du module : le kid de l'entrée doit être celui de sa
 *  JWK et l'empreinte RFC 7638 de celle-ci, et l'émetteur doit être
 *  présent. Une entrée qui ne l'est pas est une erreur de copie,
 *  jamais une clé légitime (l'émetteur dérive ses kid ainsi). */
export function assertPinnedPresenceKey(entry: PinnedPresenceKey): void {
  if (typeof entry.iss !== "string" || entry.iss.length === 0) {
    throw new Error("pinned presence key: iss absent de l'entrée");
  }
  if (entry.kid !== entry.jwk.kid) {
    throw new Error("pinned presence key: kid différent de celui de la JWK");
  }
  if (rfc7638Thumbprint(entry.jwk) !== entry.jwk.kid) {
    throw new Error("pinned presence key: kid is not the RFC 7638 thumbprint");
  }
}

/** Liste épinglée — une seule entrée aujourd'hui, la clé de
 *  production publiée au 22/12/2026. */
export const PINNED_PRESENCE_KEYS: readonly PinnedPresenceKey[] = [
  {
    kid: PRODUCTION_KEY_JWK.kid,
    jwk: PRODUCTION_KEY_JWK,
    iss: PRESENCE_ISSUER_PRODUCTION,
  },
];

for (const entry of PINNED_PRESENCE_KEYS) {
  assertPinnedPresenceKey(entry);
  /* Gel en profondeur : la liste est une constante de sécurité,
   *  aucune mutation ni du tableau, ni des entrées, ni des JWK. */
  Object.freeze(entry.jwk);
  Object.freeze(entry);
}
Object.freeze(PINNED_PRESENCE_KEYS);

/** Validation structurelle d'une entrée fournie par l'appelant
 *  (option additionalPresenceKeys, fichier --presence-key de la CLI) :
 *  même format qu'une entrée épinglée, mêmes gardes : kid égal à
 *  celui de la JWK et à son empreinte RFC 7638, émetteur présent.
 *  Lève TypeError : une entrée incohérente est une erreur
 *  d'appel, jamais une clé reconnue. */
export function assertValidPresenceKeyEntry(
  entry: unknown,
  name = "presence key entry",
): asserts entry is PinnedPresenceKey {
  const fail = (detail: string): never => {
    throw new TypeError(`${name}: ${detail}`);
  };
  if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
    fail("objet attendu");
  }
  const e = entry as Record<string, unknown>;
  if (typeof e.kid !== "string" || e.kid.length === 0) fail("kid absent");
  if (typeof e.iss !== "string" || e.iss.length === 0) fail("iss absent");
  const jwk: unknown = e.jwk;
  if (typeof jwk !== "object" || jwk === null || Array.isArray(jwk)) {
    fail("jwk absente");
  }
  const j = jwk as Record<string, unknown>;
  if (j.kty !== "EC" || j.crv !== "P-384") fail("jwk pas EC P-384");
  for (const m of ["x", "y", "kid", "use", "alg"] as const) {
    if (typeof j[m] !== "string") fail(`jwk.${m} absent`);
  }
  try {
    assertPinnedPresenceKey(entry as PinnedPresenceKey);
  } catch (error) {
    fail(error instanceof Error ? error.message : String(error));
  }
}

/** Entrée épinglée correspondant à la clé figée, ou undefined si la
 *  clé est auto-déclarée. La correspondance porte sur la clé entière
 *  (x et y), pas seulement sur le kid : un kid seul ne prouve rien.
 *  Les clés additionnelles de l'appelant (option
 *  additionalPresenceKeys) complètent la liste épinglée : même
 *  format, mêmes gardes, pour reconnaître une clé avant qu'une
 *  version du vérificateur l'épingle. */
export function pinnedPresenceKeyFor(
  jwk: {
    kid: string;
    x: string;
    y: string;
  },
  additionalKeys?: readonly PinnedPresenceKey[],
): PinnedPresenceKey | undefined {
  const matches = (entry: PinnedPresenceKey) =>
    entry.jwk.kid === jwk.kid && entry.jwk.x === jwk.x && entry.jwk.y === jwk.y;
  return PINNED_PRESENCE_KEYS.find(matches) ?? additionalKeys?.find(matches);
}
