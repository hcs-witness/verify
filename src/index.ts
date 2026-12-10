export { canonicalBytes, NonJsonValueError } from "./jcs.js";
export { bytesToB64url, b64urlToBytes } from "./base64.js";
export { checkSchema, type JsonSchema } from "./check.js";
export {
  keysetSchema,
  keysetSha256,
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
} from "./document.js";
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
