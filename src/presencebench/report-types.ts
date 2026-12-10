/**
 * Types TypeScript du document `presencebench:report:v1`, générés
 * mécaniquement depuis le schéma publié `rapport-banc-v1.schema.json`
 * (versé octet pour octet dans ce dépôt, empreinte épinglée en test).
 * Toute modification du schéma impose une régénération de ce fichier.
 * Les interfaces sont structurelles : la validation normative reste
 * l'évaluation du schéma lui-même (isPresenceBenchReport).
 */

export interface PresenceBenchReportAnchor {
  readonly batch_id: string;
  readonly leaf_index: number;
  readonly merkle_root: string;
  readonly path: readonly string[];
}

export interface PresenceBenchReportAttentionValueApcerIntervalOfficial {
  readonly B: 10000;
  readonly bound_by?: string;
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method:
    "cluster_bootstrap_percentile" | "cluster_bootstrap_percentile_max";
  readonly seed: number;
}

export interface PresenceBenchReportAttentionValueApcerIntervalOfficial2 {
  readonly bound_by?: string;
  readonly clusters?: number;
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method: "clopper_pearson_exact";
  readonly rule_of_three?: string;
}

export interface PresenceBenchReportAttentionValueApcerIntervalQuickRead {
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method: "wilson";
  readonly unit: string;
  readonly warning: string;
}

export interface PresenceBenchReportAttentionValueApcer {
  readonly clusters: number;
  readonly interval_official:
    | PresenceBenchReportAttentionValueApcerIntervalOfficial
    | PresenceBenchReportAttentionValueApcerIntervalOfficial2;
  readonly interval_quick_read: PresenceBenchReportAttentionValueApcerIntervalQuickRead;
  readonly n: number;
  readonly value: number;
}

export interface PresenceBenchReportAttentionValueApcer2 {
  readonly not_calculable:
    | "no_labelled_sessions"
    | "below_minimum_sessions"
    | "below_minimum_clusters"
    | "scope_type_missing"
    | "thresholds_not_frozen"
    | "dev_split_only"
    | "campaign_not_publishable"
    | "frozen";
}

export interface PresenceBenchReportAttentionValueApcerTransactionIntervalOfficial {
  readonly B: 10000;
  readonly bound_by?: string;
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method:
    "cluster_bootstrap_percentile" | "cluster_bootstrap_percentile_max";
  readonly seed: number;
}

export interface PresenceBenchReportAttentionValueApcerTransactionIntervalOfficial2 {
  readonly bound_by?: string;
  readonly clusters?: number;
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method: "clopper_pearson_exact";
  readonly rule_of_three?: string;
}

export interface PresenceBenchReportAttentionValueApcerTransactionIntervalQuickRead {
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method: "wilson";
  readonly unit: string;
  readonly warning: string;
}

export interface PresenceBenchReportAttentionValueApcerTransaction {
  readonly clusters: number;
  readonly interval_official:
    | PresenceBenchReportAttentionValueApcerTransactionIntervalOfficial
    | PresenceBenchReportAttentionValueApcerTransactionIntervalOfficial2;
  readonly interval_quick_read: PresenceBenchReportAttentionValueApcerTransactionIntervalQuickRead;
  readonly n: number;
  readonly value: number;
}

export interface PresenceBenchReportAttentionValueApcerTransaction2 {
  readonly not_calculable:
    | "no_labelled_sessions"
    | "below_minimum_sessions"
    | "below_minimum_clusters"
    | "scope_type_missing"
    | "thresholds_not_frozen"
    | "dev_split_only"
    | "campaign_not_publishable"
    | "frozen";
}

export interface PresenceBenchReportAttentionValueApnrrIntervalOfficial {
  readonly B: 10000;
  readonly bound_by?: string;
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method:
    "cluster_bootstrap_percentile" | "cluster_bootstrap_percentile_max";
  readonly seed: number;
}

export interface PresenceBenchReportAttentionValueApnrrIntervalOfficial2 {
  readonly bound_by?: string;
  readonly clusters?: number;
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method: "clopper_pearson_exact";
  readonly rule_of_three?: string;
}

export interface PresenceBenchReportAttentionValueApnrrIntervalQuickRead {
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method: "wilson";
  readonly unit: string;
  readonly warning: string;
}

export interface PresenceBenchReportAttentionValueApnrr {
  readonly clusters: number;
  readonly interval_official:
    | PresenceBenchReportAttentionValueApnrrIntervalOfficial
    | PresenceBenchReportAttentionValueApnrrIntervalOfficial2;
  readonly interval_quick_read: PresenceBenchReportAttentionValueApnrrIntervalQuickRead;
  readonly n: number;
  readonly value: number;
}

export interface PresenceBenchReportAttentionValueApnrr2 {
  readonly not_calculable:
    | "no_labelled_sessions"
    | "below_minimum_sessions"
    | "below_minimum_clusters"
    | "scope_type_missing"
    | "thresholds_not_frozen"
    | "dev_split_only"
    | "campaign_not_publishable"
    | "frozen";
}

export interface PresenceBenchReportAttentionValue {
  readonly apcer:
    | PresenceBenchReportAttentionValueApcer
    | PresenceBenchReportAttentionValueApcer2;
  readonly apcer_transaction:
    | PresenceBenchReportAttentionValueApcerTransaction
    | PresenceBenchReportAttentionValueApcerTransaction2;
  readonly apnrr:
    | PresenceBenchReportAttentionValueApnrr
    | PresenceBenchReportAttentionValueApnrr2;
  readonly clusters: number;
  readonly family: string;
  readonly presentations: number;
  readonly transactions: number;
}

export interface PresenceBenchReportBootstrap {
  readonly B: 10000;
  readonly seed: number;
}

export interface PresenceBenchReportCampaign {
  readonly id: string;
  readonly protocol_sha256: string;
}

export interface PresenceBenchReportCandidate {
  readonly engine_sha256: string;
  readonly engine_version: string;
  readonly threshold_set_id: string;
  readonly threshold_set_sha256: string;
}

export interface PresenceBenchReportConditions {
  readonly attack_instances: number;
  readonly device_classes: Record<string, number>;
  readonly humans: number;
  readonly sessions: number;
  readonly trials_by_type: Record<string, number>;
}

export interface PresenceBenchReportDataset {
  readonly candidates_measured_before: number;
  readonly dataset_sha256: string;
  readonly format: string;
  readonly scope: string;
  readonly split: "test";
  readonly window: "all";
}

export interface PresenceBenchReportLimitsItem {
  readonly en: string;
  readonly fr: string;
}

export interface PresenceBenchReportNotice {
  readonly en: string;
  readonly fr: string;
}

export interface PresenceBenchReportOperatedBy {
  readonly en: string;
  readonly fr: string;
}

export interface PresenceBenchReportResultsApcerPublishedIntervalOfficial {
  readonly B: 10000;
  readonly bound_by?: string;
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method:
    "cluster_bootstrap_percentile" | "cluster_bootstrap_percentile_max";
  readonly seed: number;
}

export interface PresenceBenchReportResultsApcerPublishedIntervalOfficial2 {
  readonly bound_by?: string;
  readonly clusters?: number;
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method: "clopper_pearson_exact";
  readonly rule_of_three?: string;
}

export interface PresenceBenchReportResultsApcerPublishedIntervalWilson {
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method: "wilson";
  readonly unit: string;
  readonly warning: string;
}

export interface PresenceBenchReportResultsApcerPublished {
  readonly interval_official:
    | PresenceBenchReportResultsApcerPublishedIntervalOfficial
    | PresenceBenchReportResultsApcerPublishedIntervalOfficial2;
  readonly interval_wilson: PresenceBenchReportResultsApcerPublishedIntervalWilson;
  readonly value: number;
  readonly worst_type: string;
}

export interface PresenceBenchReportResultsApcerPublished2 {
  readonly not_calculable:
    | "no_labelled_sessions"
    | "below_minimum_sessions"
    | "below_minimum_clusters"
    | "scope_type_missing"
    | "thresholds_not_frozen"
    | "dev_split_only"
    | "campaign_not_publishable"
    | "frozen";
}

export interface PresenceBenchReportResultsApnrrIntervalOfficial {
  readonly B: 10000;
  readonly bound_by?: string;
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method:
    "cluster_bootstrap_percentile" | "cluster_bootstrap_percentile_max";
  readonly seed: number;
}

export interface PresenceBenchReportResultsApnrrIntervalOfficial2 {
  readonly bound_by?: string;
  readonly clusters?: number;
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method: "clopper_pearson_exact";
  readonly rule_of_three?: string;
}

export interface PresenceBenchReportResultsApnrrIntervalWilson {
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method: "wilson";
  readonly unit: string;
  readonly warning: string;
}

export interface PresenceBenchReportResultsApnrr {
  readonly clusters: number;
  readonly interval_official:
    | PresenceBenchReportResultsApnrrIntervalOfficial
    | PresenceBenchReportResultsApnrrIntervalOfficial2;
  readonly interval_wilson: PresenceBenchReportResultsApnrrIntervalWilson;
  readonly n: number;
  readonly value: number;
}

export interface PresenceBenchReportResultsApnrr2 {
  readonly not_calculable:
    | "no_labelled_sessions"
    | "below_minimum_sessions"
    | "below_minimum_clusters"
    | "scope_type_missing"
    | "thresholds_not_frozen"
    | "dev_split_only"
    | "campaign_not_publishable"
    | "frozen";
}

export interface PresenceBenchReportResultsBpcerFirstAttemptIntervalOfficial {
  readonly B: 10000;
  readonly bound_by?: string;
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method:
    "cluster_bootstrap_percentile" | "cluster_bootstrap_percentile_max";
  readonly seed: number;
}

export interface PresenceBenchReportResultsBpcerFirstAttemptIntervalOfficial2 {
  readonly bound_by?: string;
  readonly clusters?: number;
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method: "clopper_pearson_exact";
  readonly rule_of_three?: string;
}

export interface PresenceBenchReportResultsBpcerFirstAttemptIntervalWilson {
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method: "wilson";
  readonly unit: string;
  readonly warning: string;
}

export interface PresenceBenchReportResultsBpcerFirstAttempt {
  readonly clusters: number;
  readonly interval_official:
    | PresenceBenchReportResultsBpcerFirstAttemptIntervalOfficial
    | PresenceBenchReportResultsBpcerFirstAttemptIntervalOfficial2;
  readonly interval_wilson: PresenceBenchReportResultsBpcerFirstAttemptIntervalWilson;
  readonly n: number;
  readonly value: number;
}

export interface PresenceBenchReportResultsBpcerFirstAttempt2 {
  readonly not_calculable:
    | "no_labelled_sessions"
    | "below_minimum_sessions"
    | "below_minimum_clusters"
    | "scope_type_missing"
    | "thresholds_not_frozen"
    | "dev_split_only"
    | "campaign_not_publishable"
    | "frozen";
}

export interface PresenceBenchReportResultsBpcerSimulatedRetryIntervalOfficial {
  readonly B: 10000;
  readonly bound_by?: string;
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method:
    "cluster_bootstrap_percentile" | "cluster_bootstrap_percentile_max";
  readonly seed: number;
}

export interface PresenceBenchReportResultsBpcerSimulatedRetryIntervalOfficial2 {
  readonly bound_by?: string;
  readonly clusters?: number;
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method: "clopper_pearson_exact";
  readonly rule_of_three?: string;
}

export interface PresenceBenchReportResultsBpcerSimulatedRetryIntervalWilson {
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method: "wilson";
  readonly unit: string;
  readonly warning: string;
}

export interface PresenceBenchReportResultsBpcerSimulatedRetry {
  readonly clusters: number;
  readonly interval_official:
    | PresenceBenchReportResultsBpcerSimulatedRetryIntervalOfficial
    | PresenceBenchReportResultsBpcerSimulatedRetryIntervalOfficial2;
  readonly interval_wilson: PresenceBenchReportResultsBpcerSimulatedRetryIntervalWilson;
  readonly n: number;
  readonly value: number;
}

export interface PresenceBenchReportResultsBpcerSimulatedRetry2 {
  readonly not_calculable:
    | "no_labelled_sessions"
    | "below_minimum_sessions"
    | "below_minimum_clusters"
    | "scope_type_missing"
    | "thresholds_not_frozen"
    | "dev_split_only"
    | "campaign_not_publishable"
    | "frozen";
}

export interface PresenceBenchReportResultsBpnrrIntervalOfficial {
  readonly B: 10000;
  readonly bound_by?: string;
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method:
    "cluster_bootstrap_percentile" | "cluster_bootstrap_percentile_max";
  readonly seed: number;
}

export interface PresenceBenchReportResultsBpnrrIntervalOfficial2 {
  readonly bound_by?: string;
  readonly clusters?: number;
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method: "clopper_pearson_exact";
  readonly rule_of_three?: string;
}

export interface PresenceBenchReportResultsBpnrrIntervalWilson {
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method: "wilson";
  readonly unit: string;
  readonly warning: string;
}

export interface PresenceBenchReportResultsBpnrr {
  readonly clusters: number;
  readonly interval_official:
    | PresenceBenchReportResultsBpnrrIntervalOfficial
    | PresenceBenchReportResultsBpnrrIntervalOfficial2;
  readonly interval_wilson: PresenceBenchReportResultsBpnrrIntervalWilson;
  readonly n: number;
  readonly value: number;
}

export interface PresenceBenchReportResultsBpnrr2 {
  readonly not_calculable:
    | "no_labelled_sessions"
    | "below_minimum_sessions"
    | "below_minimum_clusters"
    | "scope_type_missing"
    | "thresholds_not_frozen"
    | "dev_split_only"
    | "campaign_not_publishable"
    | "frozen";
}

export interface PresenceBenchReportResultsByTypeItemIntervalOfficial {
  readonly B: 10000;
  readonly bound_by?: string;
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method:
    "cluster_bootstrap_percentile" | "cluster_bootstrap_percentile_max";
  readonly seed: number;
}

export interface PresenceBenchReportResultsByTypeItemIntervalOfficial2 {
  readonly bound_by?: string;
  readonly clusters?: number;
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method: "clopper_pearson_exact";
  readonly rule_of_three?: string;
}

export interface PresenceBenchReportResultsByTypeItemIntervalWilson {
  readonly high: number;
  readonly level: 0.95;
  readonly low: number;
  readonly method: "wilson";
  readonly unit: string;
  readonly warning: string;
}

export interface PresenceBenchReportResultsByTypeItem {
  readonly attack_class: "presentation" | "injection";
  readonly clusters: number;
  readonly family: string;
  readonly interval_official:
    | PresenceBenchReportResultsByTypeItemIntervalOfficial
    | PresenceBenchReportResultsByTypeItemIntervalOfficial2;
  readonly interval_wilson: PresenceBenchReportResultsByTypeItemIntervalWilson;
  readonly metric_name: "APCER" | "injection_attack_acceptance_rate";
  readonly presentations: number;
  readonly type: string;
  readonly value: number;
}

export interface PresenceBenchReportResultsByTypeItem2 {
  readonly attack_class: "presentation" | "injection";
  readonly clusters: number;
  readonly family: string;
  readonly metric_name: "APCER" | "injection_attack_acceptance_rate";
  readonly not_calculable:
    | "no_labelled_sessions"
    | "below_minimum_sessions"
    | "below_minimum_clusters"
    | "scope_type_missing"
    | "thresholds_not_frozen"
    | "dev_split_only"
    | "campaign_not_publishable"
    | "frozen";
  readonly presentations: number;
  readonly type: string;
}

export interface PresenceBenchReportResults {
  readonly apcer_published:
    | PresenceBenchReportResultsApcerPublished
    | PresenceBenchReportResultsApcerPublished2;
  readonly apnrr:
    PresenceBenchReportResultsApnrr | PresenceBenchReportResultsApnrr2;
  readonly bpcer_first_attempt:
    | PresenceBenchReportResultsBpcerFirstAttempt
    | PresenceBenchReportResultsBpcerFirstAttempt2;
  readonly bpcer_simulated_retry:
    | PresenceBenchReportResultsBpcerSimulatedRetry
    | PresenceBenchReportResultsBpcerSimulatedRetry2;
  readonly bpnrr:
    PresenceBenchReportResultsBpnrr | PresenceBenchReportResultsBpnrr2;
  readonly by_type: readonly (
    PresenceBenchReportResultsByTypeItem | PresenceBenchReportResultsByTypeItem2
  )[];
}

export interface PresenceBenchReportRolesNote {
  readonly en: string;
  readonly fr: string;
}

export interface PresenceBenchReportRoles {
  readonly note: PresenceBenchReportRolesNote;
  readonly single_person: true;
}

export interface PresenceBenchReportSigEs256 {
  readonly kid: string;
  readonly value: string;
}

export interface PresenceBenchReportSigMldsa65 {
  readonly kid: string;
  readonly value: string;
}

export interface PresenceBenchReportSig {
  readonly es256: PresenceBenchReportSigEs256;
  readonly mldsa65: PresenceBenchReportSigMldsa65;
}

export interface PresenceBenchReportTaxonomyTypesItem {
  readonly attack_class: "presentation" | "injection";
  readonly family: string;
  readonly method: "ISO/IEC 30107-3" | "CEN/TS 18099";
  readonly type: string;
}

export interface PresenceBenchReportTaxonomy {
  readonly types: readonly PresenceBenchReportTaxonomyTypesItem[];
  readonly version: 2;
}

export interface PresenceBenchReport {
  readonly anchor?: PresenceBenchReportAnchor;
  readonly attention: Record<string, PresenceBenchReportAttentionValue>;
  readonly bootstrap: PresenceBenchReportBootstrap;
  readonly campaign: PresenceBenchReportCampaign;
  readonly candidate: PresenceBenchReportCandidate;
  readonly conditions: PresenceBenchReportConditions;
  readonly dataset: PresenceBenchReportDataset;
  readonly issued_at: string;
  readonly limits: readonly PresenceBenchReportLimitsItem[];
  readonly notice: PresenceBenchReportNotice;
  readonly operated_by: PresenceBenchReportOperatedBy;
  readonly report_id: string;
  readonly results: PresenceBenchReportResults;
  readonly roles: PresenceBenchReportRoles;
  readonly sig: PresenceBenchReportSig;
  readonly supersedes: null | string;
  readonly taxonomy: PresenceBenchReportTaxonomy;
  readonly type: "presencebench:report:v1";
}
