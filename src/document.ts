import { verifyAnchor, type AnchorStatus } from "./anchor.js";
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
  | "ANCHOR_UNCONFIRMED";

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
}

export interface VerifyDocumentOptions extends VerifyOptions {
  /** Ne vérifier que l'enveloppe v4, jamais la chaîne des membres. */
  readonly envelopeOnly?: boolean;
  /** Exiger une ancre confirmée sur la preuve ou l'enveloppe de niveau supérieur. */
  readonly requireAnchor?: boolean;
  /** Liaison attendue avec l'action sur le point d'être exécutée. */
  readonly binding?: BindingCheck;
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
