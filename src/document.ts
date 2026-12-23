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
import { isKeysetV2 } from "./keyset-v2.js";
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
import { pushErrorOnce, pushErrorsOnce } from "./error-utils.js";
import {
  assertFiniteNonNegativeDuration,
  assertValidNow,
} from "./input-validation.js";
import { bundleSchema, MAX_BUNDLE_MEMBERS } from "./schema.js";
import { bundleV2Schema } from "./schema-v5.js";
import { verifyProofV4 } from "./verify-v4.js";
import { verifyProofV5, verifyProofV6 } from "./verify-v5.js";
import {
  assertValidPresenceVerifyOptions,
  verifyProofV7,
} from "./verify-v7.js";
import {
  verifyProof,
  type VerifyErrorCode,
  type VerifyOptions,
  type VerifyWarningCode,
} from "./verify.js";

export type Verdict = "VALID" | "INVALID" | "INCONCLUSIVE";

export type VerificationInputKind =
  "proof" | "v4_envelope" | "v4_bundle" | "v6_envelope" | "v6_bundle";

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
  readonly warnings: readonly (BatchSignatureWarningCode | VerifyWarningCode)[];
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

function isSha256Reference(value: unknown): boolean {
  if (!isObject(value)) return false;
  const keys = Object.keys(value);
  return keys.length === 1 && typeof value.sha256 === "string";
}

function assertVerifyDocumentOptions(opts: VerifyDocumentOptions): void {
  assertValidNow(opts.now, "verifyDocument");
  assertValidPresenceVerifyOptions(opts, "verifyDocument");
  assertFiniteNonNegativeDuration(
    opts.batchSigGraceMs,
    "verifyDocument",
    "batchSigGraceMs",
  );
  if (opts.attestations !== undefined && !Array.isArray(opts.attestations)) {
    throw new TypeError("verifyDocument: attestations must be an array");
  }
  if (opts.binding !== undefined) {
    const binding = opts.binding as unknown;
    if (!isObject(binding)) {
      throw new TypeError("verifyDocument: binding must be an object");
    }
    if (typeof binding.action !== "string") {
      throw new TypeError("verifyDocument: binding.action must be a string");
    }
    if (!isObject(binding.context)) {
      throw new TypeError("verifyDocument: binding.context must be an object");
    }
    if (
      typeof binding.displayText !== "string" &&
      !isSha256Reference(binding.displayText)
    ) {
      throw new TypeError(
        "verifyDocument: binding.displayText must be a string or a sha256 reference",
      );
    }
  }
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
 * v1-v3, v5 ou v7, enveloppe v4 ou v6, ou bundle autoportant. Ne jette jamais pour
 * un document JSON invalide ; les exceptions internes ne sont pas
 * converties en verdict métier.
 */
export function verifyDocument(
  document: unknown,
  keyset: unknown,
  opts: VerifyDocumentOptions = {},
): VerificationReport {
  assertVerifyDocumentOptions(opts);
  const errors: DocumentErrorCode[] = [];
  const inconclusive: InconclusiveCode[] = [];
  const envelopeOnly = opts.envelopeOnly === true;
  const obj = isObject(document) ? document : null;
  const looksLikeBundle =
    obj !== null &&
    (obj.type !== undefined ||
      obj.envelope !== undefined ||
      obj.members !== undefined);
  // Deux générations de format : v1-v4 (ES256, liste de clés v1) et
  // v5-v6 (ES384, liste de clés v2). Jamais de mélange entre les deux.
  const es384Generation = looksLikeBundle
    ? obj.version === 2
    : obj?.v === 5 || obj?.v === 6 || obj?.v === 7;
  const isBundle = looksLikeBundle;
  const isEnvelope = !isBundle && (obj?.v === 4 || obj?.v === 6);
  const inputKind: VerificationInputKind = isBundle
    ? es384Generation
      ? "v6_bundle"
      : "v4_bundle"
    : isEnvelope
      ? es384Generation
        ? "v6_envelope"
        : "v4_envelope"
      : "proof";

  let envelope = document;
  let members: readonly unknown[] = [];
  let bundleSizeExceeded = false;
  if (isBundle) {
    envelope = obj.envelope;
    members = Array.isArray(obj.members) ? obj.members : [];
    const envelopeForSize = isObject(envelope) ? envelope : null;
    const rawApprovals: unknown = envelopeForSize?.approvals;
    const approvalsCount = Array.isArray(rawApprovals)
      ? rawApprovals.length
      : 0;
    bundleSizeExceeded =
      members.length > MAX_BUNDLE_MEMBERS ||
      approvalsCount > MAX_BUNDLE_MEMBERS;
    if (
      obj.type === "hcs-witness-bundle" &&
      obj.version !== 1 &&
      obj.version !== 2
    ) {
      pushErrorOnce(errors, "UNSUPPORTED_VERSION");
    }
    if (
      !bundleSizeExceeded &&
      !checkSchema(es384Generation ? bundleV2Schema : bundleSchema, document)
    ) {
      pushErrorOnce(errors, "SCHEMA_INVALID");
    }
  }

  const referenceTime = opts.now ?? new Date();
  if (bundleSizeExceeded) {
    /* Refus structurel immédiat : aucune signature, empreinte de membre,
     * lecture d'ancre ou signature de lot n'est évaluée. Le rapport
     * d'ancre reste neutre faute d'état « non évalué » historique. */
    pushErrorOnce(errors, "SCHEMA_INVALID");
    pushErrorOnce(errors, "MEMBER_COUNT_MISMATCH");
    const envelopeObject = isObject(envelope) ? envelope : null;
    const proofId =
      typeof envelopeObject?.proof_id === "string"
        ? envelopeObject.proof_id
        : undefined;
    return {
      report_version: 1,
      verdict: "INVALID",
      input_kind: inputKind,
      ...(proofId === undefined ? {} : { proof_id: proofId }),
      errors,
      inconclusive: [],
      reasons: [],
      envelope_only: envelopeOnly,
      authentic: false,
      execution_window: executionWindowReport(envelope, referenceTime),
      members: { checked: false, count: members.length },
      anchor: {
        status: "absent",
        inclusion: false,
        ots_matches_root: null,
        bitcoin_block_height: null,
        pending_calendars: [],
      },
      binding: { status: "not_checked", errors: [] },
      batch_signature: {
        evaluated: false,
        status: "not_evaluated",
        attestation_present: false,
        batch_id: null,
        detail: null,
      },
      keys: {
        proof_keyset_origin: opts.keyOrigin ?? "undeclared",
        anchor_keyset_origin:
          opts.anchorKeys === undefined
            ? "absent"
            : (opts.anchorKeyOrigin ?? "undeclared"),
        block_header_origin: "absent",
        comparison: "not_compared",
      },
      warnings: [],
    };
  }
  const verifyOpts: VerifyOptions = {
    ...(opts.now === undefined ? {} : { now: opts.now }),
    ...(opts.expectedKeysetSha256 === undefined
      ? {}
      : { expectedKeysetSha256: opts.expectedKeysetSha256 }),
    ...(opts.expectedAudiences === undefined
      ? {}
      : { expectedAudiences: opts.expectedAudiences }),
    ...(opts.additionalPresenceKeys === undefined
      ? {}
      : { additionalPresenceKeys: opts.additionalPresenceKeys }),
    ...(opts.requirePresenceAttestation === undefined
      ? {}
      : { requirePresenceAttestation: opts.requirePresenceAttestation }),
  };
  // Les preuves individuelles de la génération ES384 se répartissent
  //  par version exacte : v5 ou v7 (v7 = v5 + attestation optionnelle).
  const verifyIndividual = (doc: unknown, ks: unknown, o: VerifyOptions) =>
    isObject(doc) && doc.v === 7
      ? verifyProofV7(doc, ks, o)
      : verifyProofV5(doc, ks, o);
  const verifyTopLevel =
    inputKind === "proof"
      ? es384Generation
        ? verifyIndividual
        : verifyProof
      : es384Generation
        ? verifyProofV6
        : verifyProofV4;
  const authenticity = verifyTopLevel(
    inputKind === "proof" ? document : envelope,
    keyset,
    verifyOpts,
  );
  pushErrorsOnce(errors, authenticity.errors);
  const reasons = [...(authenticity.reasons ?? [])];
  const documentWarnings: VerifyWarningCode[] = [];
  for (const warning of authenticity.warnings ?? []) {
    if (!documentWarnings.includes(warning)) documentWarnings.push(warning);
  }
  const envelopeObject = isObject(envelope) ? envelope : null;
  const proofId =
    authenticity.proof_id ??
    (typeof envelopeObject?.proof_id === "string"
      ? envelopeObject.proof_id
      : undefined);

  let membersChecked = false;
  let membersCount = 0;
  let memberProofHasAuthenticityError = false;
  if (isBundle && !envelopeOnly) {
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
    pushErrorsOnce(errors, chain.errors);
    for (const warning of chain.warnings ?? []) {
      if (!documentWarnings.includes(warning)) {
        documentWarnings.push(warning);
      }
    }
    for (const member of members) {
      if (verifyAnchor(member).status === "invalid") {
        pushErrorOnce(errors, "MEMBER_ANCHOR_INVALID");
      }
    }
  }

  if (inputKind !== "proof") {
    if (envelopeOnly) {
      inconclusive.push("MEMBERS_NOT_VERIFIED");
    } else if (isEnvelope && authenticity.errors.length === 0) {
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
      pushErrorsOnce(errors, binding.errors);
    }
  }

  const anchorTarget = inputKind === "proof" ? document : envelope;
  const anchor = anchorReport(anchorTarget);
  if (anchor.raw.status === "invalid") {
    pushErrorOnce(errors, "ANCHOR_INVALID");
  } else if (anchor.raw.status === "absent" && opts.requireAnchor === true) {
    pushErrorOnce(errors, "ANCHOR_REQUIRED");
  } else if (anchor.raw.status === "pending") {
    if (opts.requireAnchor === true) {
      pushErrorOnce(errors, "ANCHOR_UNCONFIRMED");
    } else {
      inconclusive.push("ANCHOR_UNCONFIRMED");
    }
  }

  // --- ADR 0078 : clés d'ancrage, confrontation des sources, signature de lot.
  const warnings: (BatchSignatureWarningCode | VerifyWarningCode)[] = [
    ...documentWarnings,
  ];
  const strict = opts.strict === true;
  let anchorKeyset;
  let anchorKeysetOrigin: VerificationReport["keys"]["anchor_keyset_origin"] =
    "absent";
  if (opts.anchorKeys !== undefined) {
    anchorKeysetOrigin = opts.anchorKeyOrigin ?? "undeclared";
    if (!isAnchorKeyset(opts.anchorKeys)) {
      pushErrorOnce(errors, "ANCHOR_KEYS_INVALID");
    } else {
      anchorKeyset = opts.anchorKeys;
      if (
        opts.expectedAnchorKeysetSha256 !== undefined &&
        opts.expectedAnchorKeysetSha256 !== anchorKeysetSha256(anchorKeyset)
      ) {
        pushErrorOnce(errors, "ANCHOR_KEYS_PIN_MISMATCH");
      }
    }
  }

  // Confrontation des copies indépendantes : toute divergence est un
  // échec, tous modes — une comparaison qui ne compare rien ne protège pas.
  let comparison: "not_compared" | "match" | "mismatch" = "not_compared";
  const compared: boolean[] = [];
  const validKeyset = es384Generation ? isKeysetV2 : isKeyset;
  if (opts.comparisonKeyset !== undefined) {
    compared.push(
      validKeyset(opts.comparisonKeyset) &&
        validKeyset(keyset) &&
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
      pushErrorOnce(errors, "KEY_COMPARISON_MISMATCH");
    }
  }

  // Mode strict (D6) : les clés doivent être épinglées ou comparées au
  // point de publication — l'instantané de l'export seul est insuffisant.
  if (strict) {
    const proofKeysSufficient =
      opts.expectedKeysetSha256 !== undefined ||
      opts.comparisonKeyset !== undefined;
    if (!proofKeysSufficient) {
      pushErrorOnce(errors, "KEY_ORIGIN_INSUFFICIENT");
    }
    if (anchorKeyset !== undefined) {
      const anchorKeysSufficient =
        opts.expectedAnchorKeysetSha256 !== undefined ||
        opts.comparisonAnchorKeyset !== undefined;
      if (!anchorKeysSufficient) {
        pushErrorOnce(errors, "KEY_ORIGIN_INSUFFICIENT");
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
  if (isBundle && !envelopeOnly) {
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
      pushErrorOnce(errors, code);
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
    execution_window: executionWindowReport(
      anchorTarget,
      referenceTime,
      isBundle && !envelopeOnly ? members : [],
    ),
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
