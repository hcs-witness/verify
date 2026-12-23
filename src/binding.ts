import { sha256 } from "./hash.js";

import { canonicalBytes } from "./jcs.js";
import { isProof, isProofV4, type Proof, type ProofV4 } from "./schema.js";
import {
  isProofV5,
  isProofV6,
  type ProofV5,
  type ProofV6,
} from "./schema-v5.js";
import { isProofV7, type ProofV7 } from "./schema-v7.js";

export type BindingErrorCode =
  | "SCHEMA_INVALID"
  | "ACTION_MISMATCH"
  | "CONTEXT_MISMATCH"
  | "DISPLAY_MISMATCH";

export interface Sha256Reference {
  readonly sha256: string;
}

export interface BindingCheck {
  /** Action about to be executed, e.g. "armoury.firearm.release". */
  readonly action: string;
  /** Same context object that was sent with the approval request, or its digest. */
  readonly context: Record<string, unknown> | Sha256Reference;
  /** Exact text the human was shown (NFC normalization applied), or its digest. */
  readonly displayText: string | Sha256Reference;
}

export interface BindingResult {
  readonly valid: boolean;
  readonly errors: readonly BindingErrorCode[];
}

function hex(bytes: Uint8Array): string {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function sha256Reference(value: unknown): Sha256Reference | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return null;
  }
  const keys = Object.keys(value);
  const digest = (value as Record<string, unknown>).sha256;
  return keys.length === 1 && typeof digest === "string"
    ? { sha256: digest }
    : null;
}

/**
 * Binds the proof to what is about to be executed: the caller MUST run
 * this check right before performing the action, with the action, the
 * context and the exact display text. It closes the loop between what
 * the human saw on the approval page and what the system executes —
 * a mismatch means the proof was issued for something else.
 */
export function checkActionBinding(
  proof: unknown,
  expected: BindingCheck,
): BindingResult {
  if (
    !isProof(proof) &&
    !isProofV4(proof) &&
    !isProofV5(proof) &&
    !isProofV6(proof) &&
    !isProofV7(proof)
  ) {
    return { valid: false, errors: ["SCHEMA_INVALID"] };
  }
  const p: Proof | ProofV4 | ProofV5 | ProofV6 | ProofV7 = proof;
  const errors: BindingErrorCode[] = [];

  if (p.action !== expected.action) {
    errors.push("ACTION_MISMATCH");
  }

  const contextReference = sha256Reference(expected.context);
  let contextHex: string;
  if (contextReference !== null) {
    contextHex = contextReference.sha256;
  } else {
    try {
      contextHex = hex(sha256(canonicalBytes(expected.context)));
    } catch {
      contextHex = "";
    }
  }
  if (contextHex !== p.context_sha256) {
    errors.push("CONTEXT_MISMATCH");
  }

  const displayReference = sha256Reference(expected.displayText);
  const displayHex =
    displayReference !== null
      ? displayReference.sha256
      : hex(
          sha256(
            new TextEncoder().encode(
              (expected.displayText as string).normalize("NFC"),
            ),
          ),
        );
  if (displayHex !== p.display_sha256) {
    errors.push("DISPLAY_MISMATCH");
  }

  return { valid: errors.length === 0, errors };
}
