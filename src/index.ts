export { canonicalBytes, NonJsonValueError } from "./jcs.js";
export { escapeDisplay } from "./display.js";
export {
  parseStrictJson,
  StrictJsonError,
  DuplicateMemberError,
  STRICT_JSON_MAX_DEPTH,
  STRICT_JSON_MAX_INPUT_CHARS,
  type StrictJsonErrorCode,
} from "./strict-json.js";
export {
  DIFFICULTY_FLOOR_REFERENCE_BITS,
  DIFFICULTY_FLOOR_DIVISOR,
  difficultyFloorTarget,
  parseBitcoinBlockHeader,
  parseBitcoinBlockHeaderHex,
  targetFromBits,
  type BitcoinBlockHeader,
  type BitcoinBlockHeaderCheck,
} from "./bitcoin-header.js";
export { bytesToB64url, b64urlToBytes } from "./base64.js";
export { checkSchema, type JsonSchema } from "./check.js";
export {
  keysetSchema,
  keysetSha256,
  hasDuplicateKid,
  isKeyset,
  type Keyset,
  type KeysetKey,
  type Es256KeysetKey,
  type MlDsaKeysetKey,
} from "./keyset.js";
export {
  verifyProof,
  ML_DSA_CONTEXT,
  type VerifyResult,
  type VerifyErrorCode,
  type VerifyOptions,
  type VerifyWarningCode,
} from "./verify.js";
export {
  proofSchema,
  unsignedProofSchema,
  proofV1Schema,
  unsignedProofV1Schema,
  proofV2Schema,
  unsignedProofV2Schema,
  proofV3Schema,
  unsignedProofV3Schema,
  proofV4Schema,
  unsignedProofV4Schema,
  bundleSchema,
  MAX_BUNDLE_MEMBERS,
  proofSchemaForVersion,
  unsignedSchemaForVersion,
  isProof,
  isProofV1,
  isProofV2,
  isProofV3,
  isProofV4,
  isWitnessBundle,
  isUnsignedProof,
  isUnsignedProofV1,
  isUnsignedProofV2,
  isUnsignedProofV3,
  isUnsignedProofV4,
  signedPayload,
  type AssuranceControl,
  type HumanFactor,
  type HumanFactorV3,
  type OrgIdentity,
  type Proof,
  type ProofAssurance,
  type ProofV1,
  type ProofV2,
  type ProofV3,
  type ProofV4,
  type ProofV4Approval,
  type UnsignedProofV4,
  type WitnessBundle,
  type ApproverDistinctness,
  type Presence,
  type PresenceChallenge,
  type ProofAnchor,
  type ProofSignature,
  type UnsignedProof,
  type UnsignedProofV1,
  type UnsignedProofV2,
  type UnsignedProofV3,
} from "./schema.js";
export {
  proofV5Schema,
  unsignedProofV5Schema,
  proofV6Schema,
  unsignedProofV6Schema,
  bundleV2Schema,
  isProofV5,
  isProofV6,
  isUnsignedProofV5,
  isUnsignedProofV6,
  isWitnessBundleV2,
  type PresenceObserved,
  type ProofV5,
  type ProofV6,
  type UnsignedProofV5,
  type UnsignedProofV6,
  type WitnessBundleV2,
} from "./schema-v5.js";
export {
  verifyProofV5,
  verifyProofV6,
  ML_DSA_CONTEXT_V2,
} from "./verify-v5.js";
export {
  proofV7Schema,
  unsignedProofV7Schema,
  browserguardPresenceSchema,
  isProofV7,
  isUnsignedProofV7,
  type BrowserGuardPresence,
  type BrowserGuardPresenceClaims,
  type ProofV7,
  type UnsignedProofV7,
} from "./schema-v7.js";
export {
  verifyProofV7,
  browserguardPresenceReasons,
  browserguardPresenceWarnings,
  approvalNonce,
  PRESENCE_NONCE_DOMAIN,
  BROWSERGUARD_CLOCK_TOLERANCE_SECONDS,
  BROWSERGUARD_SELF_DECLARED_KEY_WARNING,
} from "./verify-v7.js";
export {
  rfc7638Thumbprint,
  pinnedPresenceKeyFor,
  assertPinnedPresenceKey,
  PINNED_PRESENCE_KEYS,
  PRESENCE_ISSUER_PRODUCTION,
  WITNESS_AUDIENCE_PRODUCTION,
  type PinnedPresenceKey,
} from "./presence-keys.js";
export {
  isKeysetV2,
  retainedKeysV2,
  KEYSET_V2_MAX_BYTES,
  type Es384KeysetKey,
  type KeysetV2Key,
  type MlDsaKeysetV2Key,
} from "./keyset-v2.js";
export { es384Kid } from "./es384.js";
export {
  checkActionBinding,
  type BindingCheck,
  type BindingErrorCode,
  type BindingResult,
  type Sha256Reference,
} from "./binding.js";
export {
  verifyBeforeExecute,
  type GateCode,
  type ReplayGuard,
  type VerifyBeforeExecuteExpect,
  type VerifyBeforeExecuteOptions,
  type VerifyBeforeExecuteResult,
} from "./before-execute.js";
export {
  merkleLeafHash,
  merkleNodeHash,
  merkleRoot,
  merklePath,
  verifyMerkleInclusion,
} from "./merkle.js";
export {
  OtsError,
  parseOtsFile,
  serializeOtsFile,
  serializeTimestamp,
  allAttestations,
  bitcoinBlockHeight,
  type OtsFile,
  type OtsOp,
  type OtsAttestation,
  type OtsTimestamp,
} from "./ots.js";
export {
  verifyAnchor,
  type AnchorResult,
  type AnchorStatus,
} from "./anchor.js";
export { proofFingerprint } from "./fingerprint.js";
export {
  type ExecutionWindowStatus,
  type VerificationExecutionWindow,
} from "./authenticity.js";
export { verifyProofV4, hasProofV4Coherence } from "./verify-v4.js";
export {
  verifyBundleMembers,
  type BundleVerification,
  type BundleErrorCode,
} from "./bundle.js";
export {
  verifyDocument,
  verifyBundle,
  type VerificationReport,
  type VerificationAnchorReport,
  type VerifyDocumentOptions,
  type VerificationInputKind,
  type Verdict,
  type InconclusiveCode,
  type DocumentErrorCode,
  type KeyOrigin,
} from "./document.js";
export {
  ATTESTATION_FORMAT_V1,
  SLH_DSA_ALG,
  SLH_DSA_CONTEXT,
  SLH_DSA_SIG_BYTES,
  SLH_DSA_PUB_BYTES,
  batchAttestationSchema,
  isBatchAttestation,
  attestationSignedBytes,
  checkBatchAttestation,
  type BatchAttestation,
  type AttestationCheck,
  type AttestationVerdict,
} from "./attestation.js";
export {
  ANCHOR_KEYS_FORMAT_V1,
  anchorKeysetSchema,
  isAnchorKeyset,
  anchorKeysetSha256,
  inSigningPeriod,
  type AnchorKeyset,
  type SigningPeriod,
  type SlhDsaKeysetKey,
} from "./anchor-keys.js";
export {
  verifyBatchSignature,
  ATTESTATION_PREDATES_DOCUMENT_TOLERANCE_MS,
  DEFAULT_GRACE_MS,
  OTS_PAST_TOLERANCE_MS,
  OTS_FUTURE_TOLERANCE_MS,
  type BatchSignatureReport,
  type BatchSignatureStatus,
  type BatchSignatureOptions,
  type BatchSignatureErrorCode,
} from "./batch-signature.js";
export {
  REPORT_TYPE_V1,
  REPORT_ML_DSA_CONTEXT,
  presenceBenchReportSchema,
  presenceBenchKeysetSchema,
  presenceBenchProductionKeyset,
  isPresenceBenchReport,
  isPresenceBenchKeyset,
  reportSignedPayload,
} from "./presencebench/report.js";
export type * from "./presencebench/report-types.js";
export {
  verifyReport,
  type ReportErrorCode,
  type ReportInconclusiveCode,
  type ReportVerification,
  type ReportAnchorVerification,
  type ReportAnchorStatus,
  type VerifyReportOptions,
} from "./presencebench/verify-report.js";
