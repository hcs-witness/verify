import { createPublicKey, verify as cryptoVerify } from "node:crypto";

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

import { b64urlToBytes } from "../base64.js";
import { parseStrictRfc3339UtcOrNaN } from "../date.js";
import { NonJsonValueError } from "../jcs.js";
import {
  keysetSha256,
  type Es256KeysetKey,
  type Keyset,
  type MlDsaKeysetKey,
} from "../keyset.js";
import { merkleLeafHash } from "../merkle.js";
import {
  allAttestations,
  bitcoinBlockHeight,
  OtsError,
  parseOtsFile,
} from "../ots.js";

import {
  isPresenceBenchKeyset,
  isPresenceBenchReport,
  REPORT_ML_DSA_CONTEXT,
  reportSignedPayload,
} from "./report.js";
import type { PresenceBenchReport } from "./report-types.js";

const ES256_SIG_BYTES = 64;
const MLDSA_SIG_BYTES = 3309;
/** Ordre du groupe P-256 (secp256r1) — constante publique NIST. */
const P256_ORDER =
  0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

/**
 * Codes normatifs du contrat presencebench:report:v1 (table de la
 * section 4) — vocabulaire de @hcs-witness/verify, aucun code interne
 * du laboratoire n'est rendu.
 */
export type ReportErrorCode =
  | "SCHEMA_INVALID"
  | "KEYSET_INVALID"
  | "KEYSET_PIN_MISMATCH"
  | "ES256_KID_UNKNOWN"
  | "MLDSA_KID_UNKNOWN"
  | "KEY_NOT_VALID_AT_ISSUANCE"
  | "ES256_HIGH_S"
  | "ES256_SIG_INVALID"
  | "MLDSA_SIG_INVALID"
  | "ANCHOR_INVALID"
  | "ANCHOR_UNCONFIRMED"
  // DUPLICATE_MEMBER n'est pas un code de la vérification proprement
  // dite : il est rendu par le CLI quand un fichier lu porte un nom de
  // membre en double (RFC 8785 impose I-JSON) — le document ambigu est
  // rejeté avant même la vérification.
  | "DUPLICATE_MEMBER";

export type ReportInconclusiveCode = "ANCHOR_UNCONFIRMED";

export type ReportAnchorStatus = "absent" | "invalid" | "pending" | "confirmed";

/** Résultat de la vérification d'ancrage (section 7.4 du contrat). */
export interface ReportAnchorVerification {
  readonly status: ReportAnchorStatus;
  /** Code normatif d'ancrage : rejet de l'ancre, ou absence de confirmation. */
  readonly code: "ANCHOR_INVALID" | "ANCHOR_UNCONFIRMED" | null;
  /** merkle_root égale la feuille recalculée du document (forme v1). */
  readonly inclusion: boolean;
  /** Le condensé de fichier du .ots égale anchor.merkle_root. */
  readonly ots_matches_root: boolean | null;
  /** Hauteur attestée par l'attestation Bitcoin embarquée dans le .ots. */
  readonly bitcoin_block_height: number | null;
  /** URIs des calendriers en attestation « pending ». */
  readonly pending_calendars: readonly string[];
}

export interface ReportVerification {
  readonly verdict: "VALID" | "INVALID" | "INCONCLUSIVE";
  /**
   * Codes de la vérification du rapport (section 4) ; ANCHOR_INVALID et
   * ANCHOR_UNCONFIRMED n'y figurent que sous requireConfirmedAnchor —
   * hors de ce mode, l'ancre est rapportée dans le sous-objet anchor
   * sans rejeter le rapport, qui reste vérifiable seul (section 7).
   */
  readonly errors: readonly ReportErrorCode[];
  readonly inconclusive: readonly ReportInconclusiveCode[];
  readonly report_id?: string;
  readonly anchor: ReportAnchorVerification;
}

export interface VerifyReportOptions {
  /** Empreinte SHA-256 du JCS du jeu de clés, épinglée hors bande. */
  readonly expectedKeysetSha256?: string;
  /**
   * Preuve OpenTimestamps (.ots) associée au rapport, fichier séparé —
   * contrairement aux preuves Witness, elle n'est pas embarquée dans le
   * document. Sans elle, une ancre présente ne peut pas être confirmée.
   */
  readonly ots?: Uint8Array;
  /**
   * Exiger une ancre confirmée quand le rapport porte un bloc anchor :
   * une ancre en attente devient l'erreur ANCHOR_UNCONFIRMED et une
   * ancre invalide l'erreur ANCHOR_INVALID (rejet). Sans effet sur un
   * rapport sans ancre — l'ancre est facultative dans cette version et
   * le code ANCHOR_REQUIRED n'est pas employé par le contrat v1.
   */
  readonly requireConfirmedAnchor?: boolean;
}

function parseTime(value: string): number {
  return parseStrictRfc3339UtcOrNaN(value);
}

/**
 * Couverture de issued_at par la clé (étape 4 de la section 4) :
 * not_before ≤ issued_at ≤ not_after quand il est présent ; une clé
 * retired sans not_after est rejetée quelle que soit la date.
 */
function keyCoversIssuance(
  key: Keyset["keys"][number],
  issuedMs: number,
): boolean {
  const nb = parseTime(key.not_before);
  if (Number.isNaN(nb) || issuedMs < nb) return false;
  if (key.status === "retired" && key.not_after === undefined) return false;
  const na = key.not_after === undefined ? undefined : parseTime(key.not_after);
  if (na !== undefined && (Number.isNaN(na) || issuedMs > na)) return false;
  return true;
}

function hex(bytes: Uint8Array): string {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function bytesEq(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b.at(i));
}

function anchorAbsent(): ReportAnchorVerification {
  return {
    status: "absent",
    code: null,
    inclusion: false,
    ots_matches_root: null,
    bitcoin_block_height: null,
    pending_calendars: [],
  };
}

/**
 * Vérification d'ancrage de la section 7.4, dans l'ordre du contrat :
 * feuille recalculée, forme v1 (leaf_index 0, path vide), racine égale
 * à la feuille, puis cohérence du fichier .ots séparé. La confirmation
 * de la hauteur de bloc par des sources esplora indépendantes est hors
 * périmètre hors ligne : « confirmed » signifie que la preuve porte une
 * attestation Bitcoin, comme pour les preuves Witness.
 */
function verifyReportAnchor(
  report: PresenceBenchReport,
  payload: Uint8Array,
  ots: Uint8Array | undefined,
): ReportAnchorVerification {
  if (report.anchor === undefined) {
    return anchorAbsent();
  }
  const invalid = (
    inclusion: boolean,
    otsMatchesRoot: boolean | null,
  ): ReportAnchorVerification => ({
    status: "invalid",
    code: "ANCHOR_INVALID",
    inclusion,
    ots_matches_root: otsMatchesRoot,
    bitcoin_block_height: null,
    pending_calendars: [],
  });

  const leaf = merkleLeafHash(payload);
  const anchor = report.anchor;
  if (anchor.leaf_index !== 0 || anchor.path.length > 0) {
    return invalid(false, null);
  }
  const inclusion = anchor.merkle_root === hex(leaf);
  if (!inclusion) {
    return invalid(false, null);
  }

  if (ots === undefined) {
    return {
      status: "pending",
      code: "ANCHOR_UNCONFIRMED",
      inclusion: true,
      ots_matches_root: null,
      bitcoin_block_height: null,
      pending_calendars: [],
    };
  }

  let height: number | undefined;
  const pending: string[] = [];
  try {
    const parsed = parseOtsFile(ots);
    if (
      !bytesEq(
        parsed.fileDigest,
        Uint8Array.from(Buffer.from(anchor.merkle_root, "hex")),
      )
    ) {
      return invalid(true, false);
    }
    height = bitcoinBlockHeight(parsed.timestamp);
    for (const { attestation } of allAttestations(parsed.timestamp)) {
      if (attestation.kind === "pending" && attestation.uri !== undefined) {
        pending.push(attestation.uri);
      }
    }
  } catch (error) {
    if (error instanceof OtsError) {
      return invalid(true, false);
    }
    throw error;
  }
  if (height === undefined) {
    return {
      status: "pending",
      code: "ANCHOR_UNCONFIRMED",
      inclusion: true,
      ots_matches_root: true,
      bitcoin_block_height: null,
      pending_calendars: pending,
    };
  }
  return {
    status: "confirmed",
    code: null,
    inclusion: true,
    ots_matches_root: true,
    bitcoin_block_height: height,
    pending_calendars: pending,
  };
}

/**
 * Vérification hors ligne d'un rapport de banc presencebench:report:v1
 * selon la section 4 du contrat : schéma fermé, jeu de clés conforme,
 * kid des deux signatures, fenêtre de validité des clés à issued_at,
 * octets signés JCS recalculés, ES256 (64 octets, low-S, SHA-256) et
 * ML-DSA-65 (3309 octets, contexte presencebench:report:v1). Ne jette
 * jamais pour un document invalide ; les exceptions internes ne sont
 * pas converties en verdict métier.
 */
export function verifyReport(
  report: unknown,
  keyset: unknown,
  opts?: VerifyReportOptions,
): ReportVerification {
  const errors: ReportErrorCode[] = [];
  const inconclusive: ReportInconclusiveCode[] = [];

  const build = (
    anchor: ReportAnchorVerification,
    reportId?: string,
  ): ReportVerification => {
    if (opts?.requireConfirmedAnchor === true && anchor.status !== "absent") {
      if (anchor.status === "invalid" && !errors.includes("ANCHOR_INVALID")) {
        errors.push("ANCHOR_INVALID");
      }
      if (
        anchor.status === "pending" &&
        !errors.includes("ANCHOR_UNCONFIRMED")
      ) {
        errors.push("ANCHOR_UNCONFIRMED");
      }
      inconclusive.length = 0;
    }
    const verdict =
      errors.length > 0
        ? "INVALID"
        : inconclusive.length > 0
          ? "INCONCLUSIVE"
          : "VALID";
    return {
      verdict,
      errors,
      inconclusive,
      ...(reportId === undefined ? {} : { report_id: reportId }),
      anchor,
    };
  };

  if (!isPresenceBenchReport(report)) {
    errors.push("SCHEMA_INVALID");
    return build(anchorAbsent());
  }
  const r: PresenceBenchReport = report;
  const reportId: string = r.report_id;

  if (!isPresenceBenchKeyset(keyset)) {
    errors.push("KEYSET_INVALID");
    return build(anchorAbsent(), reportId);
  }
  const ks: Keyset = keyset;

  if (
    opts?.expectedKeysetSha256 !== undefined &&
    opts.expectedKeysetSha256 !== keysetSha256(ks)
  ) {
    errors.push("KEYSET_PIN_MISMATCH");
  }

  const esKey = ks.keys.find(
    (k): k is Es256KeysetKey => k.alg === "ES256" && k.kid === r.sig.es256.kid,
  );
  const mlKey = ks.keys.find(
    (k): k is MlDsaKeysetKey =>
      k.alg === "ML-DSA-65" && k.kid === r.sig.mldsa65.kid,
  );
  if (esKey === undefined) errors.push("ES256_KID_UNKNOWN");
  if (mlKey === undefined) errors.push("MLDSA_KID_UNKNOWN");

  const issuedMs = parseTime(r.issued_at);
  if (
    !Number.isNaN(issuedMs) &&
    ((esKey !== undefined && !keyCoversIssuance(esKey, issuedMs)) ||
      (mlKey !== undefined && !keyCoversIssuance(mlKey, issuedMs)))
  ) {
    errors.push("KEY_NOT_VALID_AT_ISSUANCE");
  }

  let payload: Uint8Array;
  try {
    payload = reportSignedPayload(r);
  } catch (error) {
    if (error instanceof NonJsonValueError) {
      errors.push("SCHEMA_INVALID");
      return build(anchorAbsent(), reportId);
    }
    throw error;
  }

  if (esKey !== undefined) {
    const sig = b64urlToBytes(r.sig.es256.value);
    if (sig?.length !== ES256_SIG_BYTES) {
      errors.push("ES256_SIG_INVALID");
    } else {
      const s = BigInt(
        `0x${[...sig.subarray(32)].map((b) => b.toString(16).padStart(2, "0")).join("")}`,
      );
      if (s > P256_ORDER / 2n) {
        errors.push("ES256_HIGH_S");
      } else {
        let ok = false;
        try {
          const pub = createPublicKey({
            key: {
              kty: "EC",
              crv: "P-256",
              x: esKey.x,
              y: esKey.y,
            },
            format: "jwk",
          });
          // Signature brute r‖s (IEEE P1363) sur SHA-256(payload).
          ok = cryptoVerify(
            "sha256",
            payload,
            { key: pub, dsaEncoding: "ieee-p1363" },
            sig,
          );
        } catch {
          ok = false;
        }
        if (!ok) errors.push("ES256_SIG_INVALID");
      }
    }
  }

  if (mlKey !== undefined) {
    const sig = b64urlToBytes(r.sig.mldsa65.value);
    const pub = b64urlToBytes(mlKey.pub);
    if (sig?.length !== MLDSA_SIG_BYTES) {
      errors.push("MLDSA_SIG_INVALID");
    } else {
      let ok = false;
      try {
        ok =
          pub === null
            ? false
            : ml_dsa65.verify(sig, payload, pub, {
                context: REPORT_ML_DSA_CONTEXT,
              });
      } catch {
        ok = false;
      }
      if (!ok) errors.push("MLDSA_SIG_INVALID");
    }
  }

  // Section 7.4 : après la vérification de la section 4.
  const anchor = verifyReportAnchor(r, payload, opts?.ots);
  if (anchor.status === "pending") {
    inconclusive.push("ANCHOR_UNCONFIRMED");
  }
  return build(anchor, reportId);
}
