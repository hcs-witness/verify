import { verifyAnchor, type AnchorStatus } from "./anchor.js";
import { isAnchorKeyset, anchorKeysetSha256 } from "./anchor-keys.js";
import { parseBitcoinBlockHeaderHex } from "./bitcoin-header.js";
import {
  verifyBatchSignature,
  type BatchSignatureReport,
  type BatchSignatureStatus,
  type BatchSignatureWarningCode,
} from "./batch-signature.js";
import { isKeyset, keysetSha256 } from "./keyset.js";
import {
  executionWindowReport,
  hasAuthenticityError,
  type VerificationExecutionWindow,
} from "./authenticity.js";
import {
  checkActionBinding,
  type BindingCheck,
  type BindingErrorCode,
} from "./binding.js";
import { verifyBundleMembersDetailed, type BundleErrorCode } from "./bundle.js";
import { checkSchema } from "./check.js";
import { bundleSchema } from "./schema.js";
import { verifyProofV4 } from "./verify-v4.js";
import {
  verifyProof,
  type VerifyErrorCode,
  type VerifyOptions,
} from "./verify.js";

export type Verdict = "VALID" | "INVALID" | "INCONCLUSIVE";

export type VerificationInputKind = "proof" | "v4_envelope" | "v4_bundle";

export type InconclusiveCode =
  "MEMBERS_REQUIRED" | "MEMBERS_NOT_VERIFIED" | "ANCHOR_UNCONFIRMED";

export type DocumentErrorCode =
  | VerifyErrorCode
  | BundleErrorCode
  | BindingErrorCode
  | "ANCHOR_INVALID"
  | "ANCHOR_REQUIRED"
  | "ANCHOR_UNCONFIRMED"
  | "BATCH_SIG_INVALID"
  | "BATCH_SIG_REQUIRED"
  | "BATCH_SIG_KEYS_REQUIRED"
  | "OTS_INCOHERENT"
  | "BLOCK_HEADER_REQUIRED"
  | "BLOCK_HEADER_MISMATCH"
  | "BLOCK_HEADER_INVALID"
  | "BLOCK_HEADER_ORIGIN_INSUFFICIENT"
  | "ANCHOR_KEYS_INVALID"
  | "ANCHOR_KEYS_PIN_MISMATCH"
  | "KEY_COMPARISON_MISMATCH"
  | "KEY_ORIGIN_INSUFFICIENT"
  | "DUPLICATE_MEMBER";

/** Origine déclarée des clés — affichée, jamais devinée (ADR 0078, D6). */
export type KeyOrigin = "pinned" | "publication" | "export_snapshot";

export interface VerificationAnchorReport {
  readonly status: AnchorStatus;
  readonly inclusion: boolean;
  readonly ots_matches_root: boolean | null;
  readonly bitcoin_block_height: number | null;
  readonly pending_calendars: readonly string[];
}

export interface VerificationReport {
  readonly report_version: 1;
  readonly verdict: Verdict;
  readonly input_kind: VerificationInputKind;
  readonly proof_id?: string;
  readonly errors: readonly DocumentErrorCode[];
  readonly inconclusive: readonly InconclusiveCode[];
  readonly reasons: readonly string[];
  readonly envelope_only: boolean;
  readonly authentic: boolean;
  readonly execution_window: VerificationExecutionWindow;
  readonly members: {
    readonly checked: boolean;
    readonly count: number;
  };
  readonly anchor: VerificationAnchorReport;
  readonly binding: {
    readonly status: "not_checked" | "match" | "mismatch";
    readonly errors: readonly BindingErrorCode[];
  };
  /** Signature de lot SLH-DSA (ADR 0078) — document principal. */
  readonly batch_signature: {
    readonly evaluated: boolean;
    readonly status: BatchSignatureStatus | "not_evaluated";
    readonly attestation_present: boolean;
    readonly batch_id: string | null;
    readonly detail: string | null;
  };
  /** Origine déclarée des clés et confrontation des sources (D6). */
  readonly keys: {
    readonly proof_keyset_origin: KeyOrigin | "undeclared";
    readonly anchor_keyset_origin: KeyOrigin | "undeclared" | "absent";
    readonly block_header_origin: KeyOrigin | "undeclared" | "absent";
    readonly comparison: "not_compared" | "match" | "mismatch";
  };
  /** Avertissements non bloquants — la signature de lot en retard en est. */
  readonly warnings: readonly BatchSignatureWarningCode[];
}

export interface VerifyDocumentOptions extends VerifyOptions {
  /** Ne vérifier que l'enveloppe v4, jamais la chaîne des membres. */
  readonly envelopeOnly?: boolean;
  /** Exiger une ancre confirmée sur la preuve ou l'enveloppe de niveau supérieur. */
  readonly requireAnchor?: boolean;
  /** Liaison attendue avec l'action sur le point d'être exécutée. */
  readonly binding?: BindingCheck;
  /** Attestations de lot jointes à l'export (ADR 0078). */
  readonly attestations?: readonly unknown[];
  /** Document de clés d'ancrage (hcs-witness-anchor-keys/v1). */
  readonly anchorKeys?: unknown;
  /** Mode strict : attestation exigée en période de signature, ancrage
   *  OTS confirmé et cohérent hors période, clés épinglées ou comparées
   *  (D9.3, D6) — recommandé pour la vérification d'exports d'audit. */
  readonly strict?: boolean;
  /** Délai de grâce de la signature de lot — défaut 24 h. */
  readonly batchSigGraceMs?: number;
  /** Épinglage du document de clés d'ancrage par son sha256 JCS. */
  readonly expectedAnchorKeysetSha256?: string;
  /** Copie indépendante (point de publication) du jeu de clés des
   *  preuves, confrontée à celle qui sert la vérification. */
  readonly comparisonKeyset?: unknown;
  /** Copie indépendante du document de clés d'ancrage, confrontée. */
  readonly comparisonAnchorKeyset?: unknown;
  /** Origine déclarée des clés — affichée dans le rapport. */
  readonly keyOrigin?: KeyOrigin;
  readonly anchorKeyOrigin?: KeyOrigin;
  /**
   * En-tête du bloc Bitcoin d'ancrage (hex, 160 caractères), fourni
   * par l'appelant — la bibliothèque reste sans réseau. Exigé en mode
   * strict pour la règle anti-antidatage hors période (D9) : sa racine
   * Merkle doit être le message attesté du .ots et son nTime la seule
   * source de temps. Un hex malformé est traité comme une absence.
   */
  readonly blockHeader?: string;
  /** Origine déclarée de l'en-tête — affichée dans le rapport (D9). */
  readonly blockHeaderOrigin?: KeyOrigin;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function anchorReport(proof: unknown) {
  const anchor = verifyAnchor(proof);
  return {
    raw: anchor,
    report: {
      status: anchor.status,
      inclusion: anchor.inclusion,
      ots_matches_root: anchor.otsMatchesRoot ?? null,
      bitcoin_block_height: anchor.bitcoinBlockHeight ?? null,
      pending_calendars: anchor.pendingCalendars,
    },
  };
}

/**
 * Point d'entrée de vérification hors ligne : preuve individuelle
 * v1-v3, enveloppe v4 ou bundle v4 autoportant. Ne jette jamais pour
 * un document JSON invalide ; les exceptions internes ne sont pas
 * converties en verdict métier.
 */
export function verifyDocument(
  document: unknown,
  keyset: unknown,
  opts: VerifyDocumentOptions = {},
): VerificationReport {
  const errors: DocumentErrorCode[] = [];
  const inconclusive: InconclusiveCode[] = [];
  const envelopeOnly = opts.envelopeOnly === true;
  const obj = isObject(document) ? document : null;
  const looksLikeBundle =
    obj !== null &&
    (obj.type !== undefined ||
      obj.envelope !== undefined ||
      obj.members !== undefined);
  const inputKind: VerificationInputKind = looksLikeBundle
    ? "v4_bundle"
    : obj?.v === 4
      ? "v4_envelope"
      : "proof";

  let envelope = document;
  let members: readonly unknown[] = [];
  if (inputKind === "v4_bundle") {
    envelope = obj?.envelope;
    members = Array.isArray(obj?.members) ? obj.members : [];
    if (obj?.type === "hcs-witness-bundle" && obj.version !== 1) {
      errors.push("UNSUPPORTED_VERSION");
    }
    if (!checkSchema(bundleSchema, document)) {
      errors.push("SCHEMA_INVALID");
    }
  }

  const referenceTime = opts.now ?? new Date();
  const verifyOpts: VerifyOptions = {
    ...(opts.now === undefined ? {} : { now: opts.now }),
    ...(opts.expectedKeysetSha256 === undefined
      ? {}
      : { expectedKeysetSha256: opts.expectedKeysetSha256 }),
  };
  const authenticity =
    inputKind === "proof"
      ? verifyProof(document, keyset, verifyOpts)
      : verifyProofV4(envelope, keyset, verifyOpts);
  errors.push(...authenticity.errors);
  const reasons = [...(authenticity.reasons ?? [])];
  const envelopeObject = isObject(envelope) ? envelope : null;
  const proofId =
    authenticity.proof_id ??
    (typeof envelopeObject?.proof_id === "string"
      ? envelopeObject.proof_id
      : undefined);

  let membersChecked = false;
  let membersCount = 0;
  let memberProofHasAuthenticityError = false;
  if (inputKind === "v4_bundle" && !envelopeOnly) {
    membersChecked = true;
    membersCount = members.length;
    const chain = verifyBundleMembersDetailed(
      envelope,
      members,
      keyset,
      verifyOpts,
    );
    memberProofHasAuthenticityError = chain.memberProofErrors.some(
      (memberErrors) => memberErrors.some((code) => code !== "PROOF_EXPIRED"),
    );
    errors.push(...chain.errors);
    for (const member of members) {
      if (verifyAnchor(member).status === "invalid") {
        errors.push("MEMBER_ANCHOR_INVALID");
      }
    }
  }

  if (inputKind !== "proof") {
    if (envelopeOnly) {
      inconclusive.push("MEMBERS_NOT_VERIFIED");
    } else if (
      inputKind === "v4_envelope" &&
      authenticity.errors.length === 0
    ) {
      inconclusive.push("MEMBERS_REQUIRED");
    }
  }

  const bindingTarget = inputKind === "proof" ? document : envelope;
  let bindingReport: VerificationReport["binding"] = {
    status: "not_checked",
    errors: [],
  };
  if (opts.binding !== undefined) {
    const binding = checkActionBinding(bindingTarget, opts.binding);
    bindingReport = {
      status: binding.valid ? "match" : "mismatch",
      errors: binding.errors,
    };
    if (!binding.valid) {
      errors.push(...binding.errors);
    }
  }

  const anchorTarget = inputKind === "proof" ? document : envelope;
  const anchor = anchorReport(anchorTarget);
  if (anchor.raw.status === "invalid") {
    errors.push("ANCHOR_INVALID");
  } else if (anchor.raw.status === "absent" && opts.requireAnchor === true) {
    errors.push("ANCHOR_REQUIRED");
  } else if (anchor.raw.status === "pending") {
    if (opts.requireAnchor === true) {
      errors.push("ANCHOR_UNCONFIRMED");
    } else {
      inconclusive.push("ANCHOR_UNCONFIRMED");
    }
  }

  // --- ADR 0078 : clés d'ancrage, confrontation des sources, signature de lot.
  const warnings: BatchSignatureWarningCode[] = [];
  const strict = opts.strict === true;
  let anchorKeyset;
  let anchorKeysetOrigin: VerificationReport["keys"]["anchor_keyset_origin"] =
    "absent";
  if (opts.anchorKeys !== undefined) {
    anchorKeysetOrigin = opts.anchorKeyOrigin ?? "undeclared";
    if (!isAnchorKeyset(opts.anchorKeys)) {
      errors.push("ANCHOR_KEYS_INVALID");
    } else {
      anchorKeyset = opts.anchorKeys;
      if (
        opts.expectedAnchorKeysetSha256 !== undefined &&
        opts.expectedAnchorKeysetSha256 !== anchorKeysetSha256(anchorKeyset)
      ) {
        errors.push("ANCHOR_KEYS_PIN_MISMATCH");
      }
    }
  }

  // Confrontation des copies indépendantes : toute divergence est un
  // échec, tous modes — une comparaison qui ne compare rien ne protège pas.
  let comparison: "not_compared" | "match" | "mismatch" = "not_compared";
  const compared: boolean[] = [];
  if (opts.comparisonKeyset !== undefined) {
    compared.push(
      isKeyset(opts.comparisonKeyset) &&
        isKeyset(keyset) &&
        keysetSha256(opts.comparisonKeyset) === keysetSha256(keyset),
    );
  }
  if (opts.comparisonAnchorKeyset !== undefined) {
    compared.push(
      anchorKeyset !== undefined &&
        isAnchorKeyset(opts.comparisonAnchorKeyset) &&
        anchorKeysetSha256(opts.comparisonAnchorKeyset) ===
          anchorKeysetSha256(anchorKeyset),
    );
  }
  if (compared.length > 0) {
    comparison = compared.every(Boolean) ? "match" : "mismatch";
    if (comparison === "mismatch") {
      errors.push("KEY_COMPARISON_MISMATCH");
    }
  }

  // Mode strict (D6) : les clés doivent être épinglées ou comparées au
  // point de publication — l'instantané de l'export seul est insuffisant.
  if (strict) {
    const proofKeysSufficient =
      opts.expectedKeysetSha256 !== undefined ||
      opts.comparisonKeyset !== undefined;
    if (!proofKeysSufficient) {
      errors.push("KEY_ORIGIN_INSUFFICIENT");
    }
    if (anchorKeyset !== undefined) {
      const anchorKeysSufficient =
        opts.expectedAnchorKeysetSha256 !== undefined ||
        opts.comparisonAnchorKeyset !== undefined;
      if (!anchorKeysSufficient) {
        errors.push("KEY_ORIGIN_INSUFFICIENT");
      }
    }
  }

  // Signature de lot : document principal, puis chaque membre vérifié.
  const parsedHeader =
    opts.blockHeader === undefined
      ? undefined
      : parseBitcoinBlockHeaderHex(opts.blockHeader);
  const blockHeaderOrigin: VerificationReport["keys"]["block_header_origin"] =
    parsedHeader === undefined
      ? "absent"
      : (opts.blockHeaderOrigin ?? "undeclared");
  const batchOpts = {
    strict,
    ...(opts.now === undefined ? {} : { now: opts.now }),
    ...(opts.batchSigGraceMs === undefined
      ? {}
      : { graceMs: opts.batchSigGraceMs }),
    ...(parsedHeader === undefined ? {} : { blockHeader: parsedHeader }),
    ...(opts.blockHeaderOrigin === undefined
      ? {}
      : { blockHeaderOrigin: opts.blockHeaderOrigin }),
  };
  const attestationList = opts.attestations ?? [];
  const batchSig =
    opts.anchorKeys === undefined && !strict
      ? undefined
      : verifyBatchSignature(
          anchorTarget,
          attestationList,
          anchorKeyset,
          batchOpts,
        );
  const memberBatchReports: BatchSignatureReport[] = [];
  if (inputKind === "v4_bundle" && !envelopeOnly) {
    for (const member of members) {
      if (opts.anchorKeys === undefined && !strict) {
        continue;
      }
      memberBatchReports.push(
        verifyBatchSignature(member, attestationList, anchorKeyset, batchOpts),
      );
    }
  }
  for (const report of [batchSig, ...memberBatchReports]) {
    if (report === undefined) {
      continue;
    }
    for (const code of report.errors) {
      if (!errors.includes(code)) {
        errors.push(code);
      }
    }
    for (const warning of report.warnings) {
      if (!warnings.includes(warning)) {
        warnings.push(warning);
      }
    }
  }

  const verdict: Verdict =
    errors.length > 0
      ? "INVALID"
      : inconclusive.length > 0
        ? "INCONCLUSIVE"
        : "VALID";
  return {
    report_version: 1,
    verdict,
    input_kind: inputKind,
    ...(proofId === undefined ? {} : { proof_id: proofId }),
    errors,
    inconclusive,
    reasons,
    envelope_only: envelopeOnly,
    authentic: !hasAuthenticityError(errors, memberProofHasAuthenticityError),
    execution_window: executionWindowReport(anchorTarget, referenceTime),
    members: { checked: membersChecked, count: membersCount },
    anchor: anchor.report,
    binding: bindingReport,
    batch_signature: {
      evaluated: batchSig !== undefined,
      status: batchSig?.status ?? "not_evaluated",
      attestation_present: batchSig?.attestationPresent ?? false,
      batch_id: batchSig?.batchId ?? null,
      detail: batchSig?.detail ?? null,
    },
    keys: {
      proof_keyset_origin: opts.keyOrigin ?? "undeclared",
      anchor_keyset_origin: anchorKeysetOrigin,
      block_header_origin: blockHeaderOrigin,
      comparison,
    },
    warnings,
  };
}

/** Vérification complète d'un bundle v4 (convenance de verifyDocument). */
export function verifyBundle(
  bundle: unknown,
  keyset: unknown,
  opts: VerifyDocumentOptions = {},
): VerificationReport {
  return verifyDocument(bundle, keyset, opts);
}
