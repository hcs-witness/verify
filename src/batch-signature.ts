import {
  checkBatchAttestation,
  isBatchAttestation,
  SLH_DSA_PUB_BYTES,
  type BatchAttestation,
} from "./attestation.js";
import { inSigningPeriod, type AnchorKeyset } from "./anchor-keys.js";
import { parseStrictRfc3339UtcOrNaN } from "./date.js";
import { b64urlToBytes } from "./base64.js";
import { type BitcoinBlockHeaderCheck } from "./bitcoin-header.js";
import { verifyAnchor } from "./anchor.js";
import {
  assertFiniteNonNegativeDuration,
  assertValidNow,
} from "./input-validation.js";

/**
 * Vérification de la signature de lot d'une preuve ou enveloppe —
 * politique complète de l'ADR 0078 (D9) : périodes de signature
 * publiées, délai de grâce, retrait de la signature, antidatage.
 *
 * La date de référence est l'instant scellé dans le contenu signé du
 * document (`issued_at`) — jamais l'ancre ni les métadonnées du lot.
 * Aucune entrée malformée ne jette : le classement dégrade en erreurs
 * explicites ; les exceptions internes ne sont pas converties.
 */

export const DEFAULT_GRACE_MS = 24 * 3600 * 1000;
export const OTS_PAST_TOLERANCE_MS = 2 * 3600 * 1000;
export const OTS_FUTURE_TOLERANCE_MS = 72 * 3600 * 1000;

/**
 * Tolérance maximale d'antériorité d'une attestation de lot sur le
 * document : la création du lot peut précéder l'émission d'une preuve
 * qui en fera partie, mais jamais de plus de 60 secondes. Au-delà,
 * l'attestation prétend authentifier un document qui n'existait pas.
 */
export const ATTESTATION_PREDATES_DOCUMENT_TOLERANCE_MS = 60 * 1000;

export type BatchSignatureStatus =
  /** Attestation présente, signature vérifiée, racine cohérente. */
  | "verified"
  /** Attestation présente mais mauvaise — erreur même hors mode strict. */
  | "invalid"
  /** Dans une période, attestation absente, délai de grâce non écoulé. */
  | "pending"
  /** Dans une période, attestation absente au-delà du délai de grâce. */
  | "overdue"
  /** Hors de toute période de signature : jamais exigée. */
  | "not_required"
  /** Pas de clés d'ancrage exploitables pour trancher. */
  | "not_evaluated";

export type BatchSignatureErrorCode =
  | "BATCH_SIG_INVALID"
  | "BATCH_SIG_REQUIRED"
  | "BATCH_SIG_KEYS_REQUIRED"
  | "OTS_INCOHERENT"
  | "ANCHOR_REQUIRED"
  | "ANCHOR_UNCONFIRMED"
  | "BLOCK_HEADER_REQUIRED"
  | "BLOCK_HEADER_MISMATCH"
  | "BLOCK_HEADER_INVALID"
  | "BLOCK_HEADER_ORIGIN_INSUFFICIENT";

export type BatchSignatureWarningCode =
  "BATCH_SIG_OVERDUE" | "BLOCK_HEADER_ABSENT" | "BATCH_SIG_LATE";

export interface BatchSignatureReport {
  readonly status: BatchSignatureStatus;
  /** Le document porte un champ anchor. */
  readonly anchored: boolean;
  /** Une attestation pour ce lot était fournie. */
  readonly attestationPresent: boolean;
  readonly batchId: string | null;
  /** Détail machine du verdict cryptographique quand il y a lieu. */
  readonly detail: string | null;
  /** Date signée du document en ms — référence de toutes les règles. */
  readonly signedAtMs: number | null;
  readonly inPeriod: boolean | null;
  readonly errors: readonly BatchSignatureErrorCode[];
  readonly warnings: readonly BatchSignatureWarningCode[];
}

export interface BatchSignatureOptions {
  /** Instant de référence — défaut : maintenant. */
  readonly now?: Date;
  /** Délai de grâce — défaut 24 h (ADR 0078, D9.2). */
  readonly graceMs?: number;
  /** Mode strict — échecs au lieu d'avertissements (D9.3). */
  readonly strict?: boolean;
  /** Tolérance passé/futur de cohérence du bloc Bitcoin (D9.3). */
  readonly otsPastToleranceMs?: number;
  readonly otsFutureToleranceMs?: number;
  /**
   * En-tête du bloc Bitcoin d'ancrage (80 octets), fourni par
   * l'appelant — la bibliothèque reste sans réseau. La hauteur lue
   * dans le .ots est déclarative : en mode strict, l'en-tête est exigé
   * (échec explicite sinon), sa racine Merkle doit être le message
   * attesté par le .ots, et son nTime remplace la conversion
   * hauteur → instant.
   */
  readonly blockHeader?: BitcoinBlockHeaderCheck;
  /**
   * Origine déclarée de l'en-tête. En mode strict, elle doit être
   * indépendante du dossier vérifié — épinglée ou publication — comme
   * pour les clés : un en-tête puisé dans l'export qu'il authentifie
   * ne prouve rien (D9).
   */
  readonly blockHeaderOrigin?:
    "pinned" | "publication" | "export_snapshot" | "undeclared";
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function findAttestation(
  attestations: readonly unknown[],
  batchId: string,
): unknown {
  for (const candidate of attestations) {
    if (isObject(candidate) && candidate.batch_id === batchId) {
      return candidate;
    }
  }
  return undefined;
}

function baseReport(
  status: BatchSignatureStatus,
  values: Partial<Omit<BatchSignatureReport, "status">> = {},
): BatchSignatureReport {
  return {
    status,
    anchored: false,
    attestationPresent: false,
    batchId: null,
    detail: null,
    signedAtMs: null,
    inPeriod: null,
    errors: [],
    warnings: [],
    ...values,
  };
}

/**
 * Évalue la signature de lot d'un document (preuve v1-v3 ou enveloppe
 * v4). `attestations` est la collection d'attestations jointe à
 * l'export (typiquement) ; `anchorKeys` le document de clés d'ancrage
 * déjà validé par isAnchorKeyset — undefined quand l'appelant n'en a
 * pas, auquel cas rien ne peut être tranché.
 */
export function verifyBatchSignature(
  document: unknown,
  attestations: readonly unknown[],
  anchorKeys: AnchorKeyset | undefined,
  opts: BatchSignatureOptions = {},
): BatchSignatureReport {
  assertValidNow(opts.now, "verifyBatchSignature");
  if (!Array.isArray(attestations)) {
    throw new TypeError("verifyBatchSignature: attestations must be an array");
  }
  assertFiniteNonNegativeDuration(
    opts.graceMs,
    "verifyBatchSignature",
    "graceMs",
  );
  assertFiniteNonNegativeDuration(
    opts.otsPastToleranceMs,
    "verifyBatchSignature",
    "otsPastToleranceMs",
  );
  assertFiniteNonNegativeDuration(
    opts.otsFutureToleranceMs,
    "verifyBatchSignature",
    "otsFutureToleranceMs",
  );
  const now = opts.now ?? new Date();
  const graceMs = opts.graceMs ?? DEFAULT_GRACE_MS;
  const strict = opts.strict === true;

  if (!isObject(document)) {
    return baseReport("not_evaluated");
  }
  const signedAtMs =
    typeof document.issued_at === "string"
      ? parseStrictRfc3339UtcOrNaN(document.issued_at)
      : Number.NaN;
  if (Number.isNaN(signedAtMs)) {
    // Le document est déjà invalide en amont (schéma) — ce module ne
    // double pas le constat.
    return baseReport("not_evaluated");
  }

  const anchor = verifyAnchor(document);
  const anchored = anchor.status !== "absent";
  const anchorObj = isObject(document.anchor) ? document.anchor : null;
  const batchId =
    anchored && typeof anchorObj?.batch_id === "string"
      ? anchorObj.batch_id
      : null;

  if (anchorKeys === undefined) {
    return baseReport("not_evaluated", {
      anchored,
      batchId,
      signedAtMs,
      ...(strict && anchored
        ? { errors: ["BATCH_SIG_KEYS_REQUIRED" as const] }
        : {}),
    });
  }
  const inPeriod = inSigningPeriod(anchorKeys.signing_periods, signedAtMs);

  // --- Attestation présente : vérification cryptographique, tous modes.
  const attestation =
    batchId === null ? undefined : findAttestation(attestations, batchId);
  if (attestation !== undefined) {
    const evaluation = evaluateAttestation(
      attestation,
      anchorObj,
      anchorKeys,
      {
        anchored,
        batchId,
        signedAtMs,
        inPeriod,
      },
      anchor.inclusion,
      graceMs,
    );
    if (evaluation.status === "verified" && strict && !inPeriod) {
      // ADR 0078 D9.3 : hors période, une attestation valide authentifie
      // le lot mais ne dispense jamais du contrôle d'ancrage strict.
      const anchorCheck = strictOutOfPeriod(document, anchor, opts, {
        anchored,
        batchId,
        signedAtMs,
        inPeriod,
      });
      const warnings = [...evaluation.warnings];
      for (const warning of anchorCheck.warnings) {
        if (!warnings.includes(warning)) warnings.push(warning);
      }
      return { ...evaluation, errors: anchorCheck.errors, warnings };
    }
    return evaluation;
  }

  // --- Attestation absente : classement selon période et délai.
  if (!inPeriod) {
    // Hors période : jamais exigée. En strict, la preuve doit porter
    // un ancrage OTS confirmé cohérent avec sa date signée (D9.3).
    if (!strict) {
      // Hors strict : la hauteur du .ots est déclarative — sans
      // en-tête fourni, le temps d'ancrage n'est pas authentifié.
      const unauthenticatedTime =
        anchor.status === "confirmed" && opts.blockHeader === undefined;
      return baseReport("not_required", {
        anchored,
        batchId,
        signedAtMs,
        inPeriod,
        ...(unauthenticatedTime
          ? { warnings: ["BLOCK_HEADER_ABSENT" as const] }
          : {}),
      });
    }
    return strictOutOfPeriod(document, anchor, opts, {
      anchored,
      batchId,
      signedAtMs,
      inPeriod,
    });
  }

  const ageMs = now.getTime() - signedAtMs;
  if (ageMs < graceMs) {
    return baseReport("pending", {
      anchored,
      batchId,
      signedAtMs,
      inPeriod,
    });
  }
  // Délai écoulé, dans une période : exigée — que le document porte
  // ou non une ancre (sans ancre du tout, il aurait dû être batché).
  if (strict) {
    return baseReport("overdue", {
      anchored,
      batchId,
      signedAtMs,
      inPeriod,
      errors: ["BATCH_SIG_REQUIRED"],
    });
  }
  return baseReport("overdue", {
    anchored,
    batchId,
    signedAtMs,
    inPeriod,
    warnings: ["BATCH_SIG_OVERDUE"],
  });
}

function evaluateAttestation(
  attestation: unknown,
  anchorObj: Record<string, unknown> | null,
  anchorKeys: AnchorKeyset,
  base: {
    anchored: boolean;
    batchId: string | null;
    signedAtMs: number;
    inPeriod: boolean;
  },
  inclusion: boolean,
  graceMs: number,
): BatchSignatureReport {
  const invalid = (detail: string): BatchSignatureReport =>
    baseReport("invalid", {
      ...base,
      attestationPresent: true,
      detail,
      errors: ["BATCH_SIG_INVALID"],
    });

  if (!isBatchAttestation(attestation)) {
    return invalid("attestation_schema_invalid");
  }
  const a: BatchAttestation = attestation;
  // La racine attestée doit être la racine de l'ancre du document —
  // une signature valide sur une autre racine n'authentifie rien ici.
  if (
    anchorObj === null ||
    typeof anchorObj.merkle_root !== "string" ||
    anchorObj.merkle_root !== a.merkle_root
  ) {
    return invalid("merkle_root_mismatch");
  }
  // La racine attestée ne suffit pas : le document lui-même doit être
  // une feuille incluse dans l'arbre. On utilise inclusion, pas le
  // statut de l'ancre : une ancre « pending » avec inclusion vraie peut
  // donc être verified, avant même toute confirmation OTS.
  if (!inclusion) {
    return invalid("document_not_in_batch");
  }
  const key = anchorKeys.keys.find((k) => k.kid === a.sig.kid);
  if (key === undefined) {
    return invalid("slh_kid_unknown");
  }
  const createdMs = parseStrictRfc3339UtcOrNaN(a.created_at);
  const notBefore = parseStrictRfc3339UtcOrNaN(key.not_before);
  if (
    Number.isNaN(createdMs) ||
    Number.isNaN(notBefore) ||
    createdMs < notBefore
  ) {
    return invalid("key_not_valid_at_creation");
  }
  if (key.not_after !== undefined) {
    const notAfter = parseStrictRfc3339UtcOrNaN(key.not_after);
    if (Number.isNaN(notAfter) || createdMs > notAfter) {
      return invalid("key_not_valid_at_creation");
    }
  }
  const pubBytes = b64urlToBytes(key.pub);
  if (pubBytes === null || pubBytes.length !== SLH_DSA_PUB_BYTES) {
    return invalid("slh_key_malformed");
  }
  const check = checkBatchAttestation(a, pubBytes);
  if (check.verdict !== "verified") {
    return invalid(check.verdict);
  }
  if (
    createdMs <
    base.signedAtMs - ATTESTATION_PREDATES_DOCUMENT_TOLERANCE_MS
  ) {
    return invalid("attestation_predates_document");
  }
  const warnings: BatchSignatureWarningCode[] =
    createdMs > base.signedAtMs + graceMs ? ["BATCH_SIG_LATE"] : [];
  // signing_periods définit seulement quand une attestation est obligatoire ;
  // not_before/not_after définissent la validité de la clé. Hors strict, une
  // attestation valide hors période reste donc verified.
  return baseReport("verified", {
    ...base,
    attestationPresent: true,
    detail: "verified",
    warnings,
  });
}

function strictOutOfPeriod(
  document: unknown,
  anchor: ReturnType<typeof verifyAnchor>,
  opts: BatchSignatureOptions,
  base: {
    anchored: boolean;
    batchId: string | null;
    signedAtMs: number;
    inPeriod: boolean;
  },
): BatchSignatureReport {
  // Hors période en strict : ancrage OTS confirmé exigé, cohérent
  // avec la date signée (D9.3) — sinon la preuve pourrait être privée
  // de toute vérification d'ancrage en se faisant passer pour ancienne.
  if (!base.anchored) {
    return baseReport("not_required", {
      ...base,
      errors: ["ANCHOR_REQUIRED"],
    });
  }
  if (anchor.status !== "confirmed") {
    return baseReport("not_required", {
      ...base,
      errors:
        anchor.status === "invalid"
          ? ["ANCHOR_REQUIRED"]
          : ["ANCHOR_UNCONFIRMED"],
    });
  }
  const height = anchor.bitcoinBlockHeight;
  if (height === undefined) {
    return baseReport("not_required", {
      ...base,
      errors: ["ANCHOR_UNCONFIRMED"],
    });
  }
  // La hauteur lue dans le .ots est déclarative : en strict,
  // l'en-tête du bloc est exigé — sa racine Merkle est l'engagement
  // du .ots et son nTime la seule source de temps retenue.
  const header = opts.blockHeader;
  if (header === undefined) {
    return baseReport("not_required", {
      ...base,
      errors: ["BLOCK_HEADER_REQUIRED"],
    });
  }
  if (!header.proofOfWorkValid) {
    return baseReport("not_required", {
      ...base,
      errors: ["BLOCK_HEADER_INVALID"],
    });
  }
  const origin = opts.blockHeaderOrigin ?? "undeclared";
  if (origin === "export_snapshot" || origin === "undeclared") {
    return baseReport("not_required", {
      ...base,
      errors: ["BLOCK_HEADER_ORIGIN_INSUFFICIENT"],
    });
  }
  if (
    anchor.bitcoinCommitment === undefined ||
    anchor.bitcoinCommitment.length !== 32 ||
    !anchor.bitcoinCommitment.every((x, i) => x === header.merkleRoot.at(i))
  ) {
    return baseReport("not_required", {
      ...base,
      errors: ["BLOCK_HEADER_MISMATCH"],
    });
  }
  // Cohérence sur le nTime de l'en-tête, seule source de temps (D9) :
  // pas de conversion hauteur → instant — la hauteur est déclarative.
  const pastMs = opts.otsPastToleranceMs ?? OTS_PAST_TOLERANCE_MS;
  const futureMs = opts.otsFutureToleranceMs ?? OTS_FUTURE_TOLERANCE_MS;
  const coherent =
    header.timeMs >= base.signedAtMs - pastMs &&
    header.timeMs <= base.signedAtMs + futureMs;
  if (!coherent) {
    return baseReport("not_required", {
      ...base,
      errors: ["OTS_INCOHERENT"],
    });
  }
  return baseReport("not_required", base);
}
