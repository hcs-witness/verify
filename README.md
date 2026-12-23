# @hcs-witness/verify

Offline verification library and CLI for **HCS Witness** proofs -
vérificateur hors ligne des preuves HCS Witness.

A proof is a signed document attesting that one or several humans
approved (or refused) a critical action. This package verifies such
proofs **without any network access**: signatures (ES256 or ES384, and
ML-DSA-65),
key validity windows, proof expiry at a caller-supplied time, Merkle
inclusion, embedded OpenTimestamps anchors, and multi-approver bundles.

Runtime dependencies: two - `@noble/post-quantum` and `canonicalize`,
pinned to exact versions. ECDSA and SHA-2 go through `node:crypto`.

## Installation

```bash
npm install --global @hcs-witness/verify   # CLI
npm install @hcs-witness/verify            # library
```

Requires Node.js **≥ 22** - no Node-24-only API is used at runtime
(tested in CI on Node 22 and 24; releases are built on Node 24).

## Verify a proof or bundle (CLI)

```bash
hcs-witness-verify <proof-or-bundle.json> --keys <keys.json> [--now <rfc3339>]
                   [--expected-keyset-sha256 <hex>]
                   [--action <text> --context <context.json> --display <text>]
                   [--tenant <tenant-id>] [--require-approved] [--max-age <seconds>]
                   [--envelope-only] [--require-anchor] [--json] [--audience <url>]
                   [--presence-key <key.json>] [--require-presence]
```

`--presence-key` may be repeated: each file carries one HCS Presence
key entry `{ kid, jwk, iss }` (or an array of entries) in the pinned
list format, recognized in addition to it for this verification. The
same guards apply: an inconsistent entry fails the command before any
verification.

The input file may be:

- an individual proof `v:1`, `v:2`, `v:3` or `v:5`;
- a batch envelope alone, `v:4` or `v:6`;
- a complete bundle
  `{"type":"hcs-witness-bundle","version":…,"envelope":…,"members":[…]}`.

Two proof generations coexist, each with its own key list:

| Document                       | Signatures        | Key list published by the service       |
| ------------------------------ | ----------------- | --------------------------------------- |
| `v` 1 to 4, bundle `version` 1 | ES256 + ML-DSA-65 | `/.well-known/hcs-witness-keys.json`    |
| `v` 5 to 7, bundle `version` 2 | ES384 + ML-DSA-65 | `/.well-known/hcs-witness-keys-v2.json` |

The lists share no key, and the ML-DSA-65 signatures use different
contexts (`gateguard:proof:v1`, `hcs-witness:proof:v2`). With the wrong
list the document is `INVALID` and the CLI names the list to use. In the
second list an entry whose `alg` is unknown is ignored and never
validates anything; a malformed entry of a known `alg`, or an ES256
entry, makes the whole list invalid. ES384 is not a post-quantum
algorithm: that protection comes from ML-DSA-65 on the proof and
SLH-DSA on the batch.

Everything below that says "v4 envelope" or "v4 bundle" applies equally
to v6 and to bundle `version` 2.

Options:

- `--keys`: the public keyset (`keys.json` or `keys-v2.json` in an
  export, or the list of the table above on the issuing service).
- `--now`: reference time for expiry checks (default: no expiry check
  in the historical verdict; `execution_window` is still evaluated at
  the current clock). The value must be a real RFC3339 UTC timestamp
  (`YYYY-MM-DDTHH:MM:SS[.sss]Z`, with a real day of month); JavaScript
  date normalization or offset forms are usage errors (exit 3).
- `--expected-keyset-sha256 <hex>`: pin the keyset - SHA-256 of its
  canonical JCS form, i.e. the value of the `ETag` served with
  `/.well-known/hcs-witness-keys.json`. The option must be exactly 64
  lowercase hexadecimal characters, otherwise the CLI exits with a
  usage error. Obtain it out of band; a mismatch makes the document
  `INVALID` with `KEYSET_PIN_MISMATCH`.
- `--action`, `--context`, `--display`: action binding check - must be
  given all three together or not at all. `--context` points to a JSON
  file with the same object sent with the approval request, `--display`
  is the exact text shown to the human. A mismatch makes the document
  `INVALID` with the precise code (`ACTION_MISMATCH`, `CONTEXT_MISMATCH`
  or `DISPLAY_MISMATCH`).
- `--tenant <tenant-id>`: stateless tenant check. The top-level proof or
  envelope and every bundle member must carry this tenant; otherwise the
  document is `INVALID` with `TENANT_MISMATCH`.
- `--require-approved`: stateless decision check. A top-level decision
  other than `approved` is `INVALID` with `NOT_APPROVED`; a denied or
  expired bundle member adds `MEMBER_NOT_APPROVED`.
- `--max-age <seconds>`: stateless freshness check of the top-level
  `issued_at`, between 0 and 3600 seconds. The reference time is `--now`
  or the current clock. Too old gives `PROOF_TOO_OLD`; issuance more
  than 60 seconds in the future gives `ISSUED_IN_FUTURE`.

`--tenant`, `--require-approved` and `--max-age` are stateless CLI
filters only. They do **not** provide replay protection, quorum policy
or execution authorization; use `verifyBeforeExecute` for that purpose.

- `--envelope-only`: for v4 only, verify the envelope but deliberately
  skip its members. Even a correctly signed envelope is then
  `INCONCLUSIVE` with `MEMBERS_NOT_VERIFIED`, and the verdict explicitly
  says that the members were not verified.
- `--require-anchor`: require a confirmed anchor on the top-level proof
  or envelope. An absent anchor is `INVALID` with `ANCHOR_REQUIRED`; a
  pending anchor is `INVALID` with `ANCHOR_UNCONFIRMED` instead of
  `INCONCLUSIVE`. For a bundle this requirement applies to the envelope:
  member proofs do not need individual anchors because their
  fingerprints are committed by the signed envelope.
- `--json`: emit the stable verification report described below.

### Batch attestation (SLH-DSA signature of Merkle roots)

The platform signs the Merkle root of every anchor batch in
SLH-DSA-SHA2-192s and publishes a detached, versioned attestation
document (`hcs-witness-batch-attestation/v1`). The proof format itself
is unchanged: the attestation is a separate artefact that audit exports
carry alongside the proofs. Verification is offline and self-contained.

- `--attestations <file>`: JSON array of batch attestation documents.
  Any attestation whose `batch_id` matches the anchor of the document
  (or of a bundle member) is fully verified: schema, key, inclusion,
  signature and date coherence. Its `created_at` may precede the
  document's signed `issued_at` by at most
  `ATTESTATION_PREDATES_DOCUMENT_TOLERANCE_MS` (60 seconds); exactly 60
  seconds is accepted, while a larger predating is `INVALID` with
  `BATCH_SIG_INVALID` and detail `attestation_predates_document`. A
  `created_at` later than `issued_at` by more than the grace period adds
  the non-invalidating warning `BATCH_SIG_LATE` in every mode. An invalid
  attestation makes the document `INVALID` with `BATCH_SIG_INVALID`.
  `verified` additionally requires the document itself to be a leaf included
  in the attested Merkle tree: a valid signature on the batch root never
  authenticates a rewritten document that merely kept the anchor metadata.
  Failed inclusion is `invalid` with detail `document_not_in_batch`, while a
  pending anchor whose inclusion is true can still have a verified batch
  signature.
- `--anchor-keys <file>`: the anchor signing keyset
  (`hcs-witness-anchor-keys/v1`), published separately from the proof
  keyset - never inside `/.well-known/hcs-witness-keys.json`, which
  frozen verifier versions must keep parsing. It carries the public
  keys and the **signing periods** `{start, end}` during which every
  created batch is expected to be signed.
- `--strict`: strict mode, recommended for audit verification. For any
  proof whose signed timestamp falls inside a signing period and is
  older than the grace period, the attestation is **required** - its
  absence is `INVALID` with `BATCH_SIG_REQUIRED`, not a warning. A
  proof without any anchor fails with `BATCH_SIG_REQUIRED` as well.
  Outside signing periods, the proof must carry a confirmed OTS anchor
  in a Bitcoin block whose time is coherent with the signed timestamp
  (±tolerances), otherwise `INVALID` with `OTS_INCOHERENT`. A valid
  attestation authenticates the batch signature itself but never exempts
  an out-of-period proof from this strict anchor check. Strict mode also
  requires key trust (see below).
- `--grace-hours <n>`: grace period before absence of an attestation
  becomes an anomaly (default 24). Within the period the status is
  informational `pending`; beyond it and outside strict mode the report
  carries the warning `BATCH_SIG_OVERDUE`.
- `--expected-anchor-keyset-sha256 <hex>`: pin the anchor keyset, same
  semantics as `--expected-keyset-sha256`, including the strict shape
  of exactly 64 lowercase hexadecimal characters.
- `--compare-keys <file>` / `--compare-anchor-keys <file>`: an
  independent copy of each keyset (e.g. fetched from the publication
  endpoint). Any divergence is `INVALID` with `KEY_COMPARISON_MISMATCH`.
  The library itself never accesses the network: the caller supplies
  both copies.
- `--block-header <hex|file>`: the 80-byte Bitcoin block header of the
  anchor block, as 160 hex characters or a file containing them (or a
  JSON object with a `header` field). The height read in the `.ots`
  file is **declarative**: in strict mode the header is required for
  the anti-backdating rule - its Merkle root must be the commitment
  attested by the `.ots` and its `nTime` is the only source of time
  used; a missing header is an explicit failure
  (`BLOCK_HEADER_REQUIRED`), a mismatching one is
  `BLOCK_HEADER_MISMATCH`. Outside strict mode, a confirmed anchor
  without a header carries the warning `BLOCK_HEADER_ABSENT` - the
  anchor time is unauthenticated. The header is checked for proof of
  work (double SHA-256 under the compact nBits target, with a
  documented difficulty floor) - a header with a freely chosen Merkle
  root and time cannot pass.
- `--block-header-origin <pinned|publication|export_snapshot>`: declares
  where the header came from; the report always states it, like keys.
- `--key-origin` / `--anchor-key-origin <pinned|publication|export_snapshot>`:
  declares where the keys came from; the report always states it. In
  strict mode, keys are required to be pinned or independently compared:
  an export snapshot alone (which travels with the very documents it
  authenticates) is `INVALID` with `KEY_ORIGIN_INSUFFICIENT`.

A proof whose batch is not yet signed, or whose batch predates the
signing periods, remains exactly as valid as before: batch signatures
are never retroactive. Signing periods and key validity are deliberately
distinct rules: `signing_periods` states when an attestation is required,
while `not_before` and `not_after` state when the key itself is valid.
Outside strict mode, a valid attestation for an out-of-period document
therefore remains `verified`, with `inPeriod: false` in the report.

Exit codes:

| code | meaning                                                                                               |
| ---: | ----------------------------------------------------------------------------------------------------- |
|  `0` | `VALID`                                                                                               |
|  `1` | `INVALID` - forged, malformed, incoherent, expired at `--now`, binding mismatch, or incoherent anchor |
|  `2` | `INCONCLUSIVE` - nothing false was found, but verification is incomplete                              |
|  `3` | usage, I/O or internal error                                                                          |

```console
$ hcs-witness-verify proofs/ggp_01JZ….json --keys keys.json
proof_id: ggp_01JZFXANCH0REDPR00FV2TEST9
decision: approved
action: armoury.firearm.release
status: VALID
authenticity: authentic
execution_window: closed (closes at 2026-01-15T10:05:00Z)
presence: measured, not yet rated (challenge: numeric, synced passkey)
anchor: confirmed (not authenticated)
anchor: merkle inclusion OK (not authenticated)
anchor: bitcoin block 915042 (attested by the .ots file) (not authenticated)
note: embedded attestation only; block confirmation is to be done with a node or an explorer
```

## Verdicts

The high-level verdict has three values:

- `VALID`: every requested check completed successfully.
- `INVALID`: the document is forged, malformed or incoherent. The
  precise machine-readable code is in `errors` - for example
  `ES256_SIG_INVALID`, `MEMBER_SHA256_MISMATCH`,
  `MEMBER_DUPLICATE_APPROVER`, `ANCHOR_INVALID` or `ACTION_MISMATCH`.
  `DUPLICATE_MEMBER` means an input JSON object carried the same member
  name twice (compared after escape decoding): RFC 8785 requires I-JSON
  (RFC 7493), hence unique names, and an ambiguous document can never
  be `VALID`.
- `INCONCLUSIVE`: no falsehood was found, but verification could not
  complete. Examples: a v4 envelope without members (`MEMBERS_REQUIRED`),
  deliberate envelope-only verification (`MEMBERS_NOT_VERIFIED`), or a
  top-level anchor still pending (`ANCHOR_UNCONFIRMED`).

Usage errors, unreadable files, invalid options and unexpected internal
exceptions are not proof verdicts. They exit with code `3`; internal
exceptions are never converted into `INVALID`.

## Stable JSON report

With `--json`, the CLI emits exactly one JSON object. Version
`report_version: 1` has these top-level fields:

```json
{
  "report_version": 1,
  "verdict": "VALID",
  "input_kind": "v4_bundle",
  "proof_id": "ggp_…",
  "errors": [],
  "inconclusive": [],
  "reasons": [],
  "envelope_only": false,
  "authentic": true,
  "execution_window": {
    "state": "open",
    "closes_at": "2026-12-01T11:00:00.000Z"
  },
  "members": { "checked": true, "count": 2 },
  "anchor": {
    "status": "absent",
    "inclusion": false,
    "ots_matches_root": null,
    "bitcoin_block_height": null,
    "pending_calendars": []
  },
  "binding": { "status": "not_checked", "errors": [] }
}
```

Field semantics:

- `verdict`: `VALID`, `INVALID` or `INCONCLUSIVE`.
- `input_kind`: `proof`, `v4_envelope`, `v4_bundle`, `v6_envelope` or
  `v6_bundle`.
- `proof_id`: present when it can be read from the document.
- `errors`: invalidating machine-readable codes. Empty for `VALID` and
  normally empty for `INCONCLUSIVE`.
- `inconclusive`: incompleteness codes (`MEMBERS_REQUIRED`,
  `MEMBERS_NOT_VERIFIED`, `ANCHOR_UNCONFIRMED`).
- `reasons`: precise v3 assurance-coherence reasons when present.
- `envelope_only`: true only when members were deliberately not checked.
- `authentic`: true when no authenticity error was found. This boolean
  never expires: `PROOF_EXPIRED` is an execution-window error, not an
  authenticity error.
- `execution_window.state`: `open` when the reference time is not after
  the signed expiry instant, otherwise `closed`. `execution_window.closes_at`
  is the signed `expires_at` value of the proof, of the v4 envelope, or -
  for a v4 bundle whose members are checked - the earliest signed
  `expires_at` among the envelope and its members. It is `null` when a
  date needed for that window cannot be read; an unreadable date never
  opens the window.
- `members.checked` and `members.count`: whether the member chain was
  checked, and how many member entries were examined.
- `anchor.status`: `absent`, `invalid`, `pending` or `confirmed` for the
  top-level proof/envelope. `ots_matches_root` and
  `bitcoin_block_height` are `null` when not applicable.
- `binding.status`: `not_checked`, `match` or `mismatch`; binding codes
  are in `binding.errors` and repeated in top-level `errors` when they
  invalidate the document.

Consumers must use `verdict` rather than inferring success from the
presence or absence of fields. Future minor versions may add optional
fields, but will not change the meaning of the fields above without a
major version. On usage/internal failure (exit `3`), `--json` emits a
separate object shaped as
`{"error":{"kind":"usage|internal","message":"…"}}`; `message` is a
human diagnostic, not a machine-stable code. For internal errors it is the
generic string `internal error`: exception messages, stack traces and proof
data are not included.

## Authenticity and execution window

ADR 0073 separates two questions that the historical `verdict` cannot
represent by itself:

1. **Authenticity**: was this document signed by Witness, without
   alteration, for this human decision? A positive answer is definitive
   and does not expire.
2. **Execution window**: may the action still be executed on the basis
   of this proof? That answer depends on time and closes at the signed
   `expires_at` instant.

`PROOF_EXPIRED` therefore remains in `errors` exactly as in 2.1.0, but
it is classified as a closed execution window, never as an authenticity
failure. Compatibility is additive: for the same input and options, the
`verdict`, `errors`, `inconclusive` and all other 2.1.0 fields are
unchanged; only `authentic` and `execution_window` are added.

Without `--now` or `opts.now`, the historical expiry check is still not
part of the verdict, but `execution_window` is evaluated at the current
clock. Pin the time explicitly when a deterministic report is required.
For a v4 bundle whose members are checked, the window closes at the
earliest real expiry instant among the envelope and the members; an
envelope-only verification keeps the envelope window. A member proof
that is expired only does not make the bundle non-authentic, although
the historical aggregate `MEMBER_PROOF_INVALID` is preserved unchanged.

The proof format itself is unchanged: no execution-window duration field
is added to any schema. Platform-side rules may choose a duration for
future proofs; verifiers only read the signed `expires_at` instant.

Human CLI output displays the three ADR states as:

- `authenticity: authentic` when no authenticity error exists;
- `authenticity: confirming` when signatures are valid but the Bitcoin
  anchor is still `ANCHOR_UNCONFIRMED`;
- `authenticity: not_authentic` when a cryptographic, structural or
  action-binding check fails.

The precise error codes remain the machine-readable cause. They cover
the ADR categories: signature (`ES256_HIGH_S`, `ES384_HIGH_S`), unknown
key (`ES256_KID_UNKNOWN`, `ES384_KID_UNKNOWN`, `MLDSA_KID_UNKNOWN`, key validity and keyset
errors), modified content (signature mismatches, schema or coherence
failures and bundle-member linkage failures), and action binding
(`ACTION_MISMATCH`, `CONTEXT_MISMATCH`, `DISPLAY_MISMATCH`). Anchor
failures are also authenticity failures once they are invalid or required
and absent; a pending anchor alone is the confirmation state above. In
that state the `decision:` and `action:` lines do not carry
`(not authenticated)`, because both signatures of the proof have
been verified; the output adds `note: signatures verified, public
timestamp not confirmed yet`.

Example of an authentic proof whose execution window is closed:

```console
status: INVALID (PROOF_EXPIRED)
authenticity: authentic
execution_window: closed (closes at 2026-06-01T01:00:00Z)
```

The historical verdict remains `INVALID` at an explicit `--now` after
expiry. For execution authorization, `verifyBeforeExecute` is unchanged:
it still refuses a closed window before any replay reservation.

## Autoriser une exécution

> **Avertissement - `verifyDocument` seul ne suffit pas.**
> `verifyDocument` atteste l'authenticité et la cohérence hors ligne
> d'un document. Il accepte une preuve de **refus** correctement signée,
> une preuve valide émise pour **un autre tenant**, et la même preuve
> rejouée autant de fois que voulu. La CLI, même avec `--tenant`,
> `--require-approved` et `--max-age`, reste sans mémoire et ne protège
> pas contre le rejeu. Pour refuser d'exécuter sans autorisation
> complète, utilisez `verifyBeforeExecute`.

`verifyBeforeExecute` est le point d'entrée d'autorisation. Il vérifie
le document avec la liaison action/contexte/texte et l'épinglage du jeu
de clés, puis exige :

- aucune erreur de vérification ; seule une ancre encore
  `ANCHOR_UNCONFIRMED` peut rester non conclusive ;
- `decision === "approved"` au niveau supérieur et pour chaque membre
  d'un bundle ;
- le `tenant_id` attendu au niveau supérieur et dans chaque membre ;
- la correspondance de l'action, du contexte et du texte affiché,
  chacun donné en clair ou par `{ sha256: "<64 hex minuscules>" }` ;
- le quorum de l'exécutant : `requiredApprovals: 1` exige une preuve
  individuelle (v1-v3, v5 ou v7) ; de 2 à 5 exige un bundle complet dont
  `required_approvals` et le nombre de membres approuvés distincts
  atteignent le quorum. Une enveloppe seule est toujours refusée
  avec `ENVELOPE_ONLY` ;
- un `issued_at` dont l'ancienneté ne dépasse pas `maxAgeSeconds`
  (au plus 3600 secondes) et qui n'est pas dans le futur au-delà de
  `clockSkewSeconds` (60 secondes par défaut, borne 300) ;
- `approver_distinctness === "org_identity"` si
  `requireOrgIdentity: true` ;
- pour une preuve v7 portant une attestation BrowserGuard : une clé
  d'émission épinglée (`PINNED_PRESENCE_KEYS`). Une attestation signée
  par une clé auto-déclarée fait refuser l'exécution avec le code
  `BROWSERGUARD_SELF_DECLARED_KEY` : au moment d'exécuter une action,
  une simple auto-déclaration ne vaut rien. L'option explicite
  `allowSelfDeclaredPresenceKey: true` n'en fait qu'un avertissement
  (le rapport le porte dans tous les cas). `verifyDocument`, lui, ne
  change pas : l'avertissement n'y est jamais une erreur ;
- enfin seulement, une réservation anti-rejeu atomique réussie.

L'option `expectedAudiences` est transmise telle quelle à la
vérification du document : à passer pour une instance Witness autre
que la publique, sans quoi l'audience de production est exigée dans
l'attestation. L'option `additionalPresenceKeys` y est transmise de
même : une entrée `{ kid, jwk, iss }` au format de la liste épinglée,
sous les mêmes gardes (kid égal à l'empreinte RFC 7638 de la JWK,
émetteur présent), pour reconnaître une clé nouvelle avant qu'une
version du vérificateur l'épingle. Une entrée incohérente lève une
`TypeError`, comme tout paramètre d'appel invalide.

Le résultat `allow: true` porte `warnings` : les avertissements du
rapport de vérification (par exemple `BROWSERGUARD_SELF_DECLARED_KEY`
quand la clé auto-déclarée a été acceptée par option). Jamais d'ALLOW
silencieux quand la preuve en porte.

L'option `requirePresenceAttestation` (booléen strict, false par
défaut) inverse la règle : à true, toute preuve sans bloc
`browserguard_presence` est refusée avec le code
`BROWSERGUARD_ATTESTATION_REQUIRED`, y compris les preuves v1 à v6 qui
ne peuvent pas en porter. Transmise aux membres des bundles.

Les clés de rejeu sont `proof_id` et `approval_id` pour une preuve
individuelle ; pour un bundle, `proof_id` et `batch_id` de l'enveloppe
puis `proof_id` et `approval_id` de chaque membre. `retainUntil` vaut
`min(expires_at, issued_at + maxAgeSeconds)`. La bibliothèque ne fournit
**aucune** mémoire de rejeu par défaut : l'appelant doit fournir un
`ReplayGuard` transactionnel. Un `false` donne `ALREADY_USED` ; une
exception ou un rejet donne `REPLAY_GUARD_ERROR`, jamais une
autorisation. L'action est exécutée après `allow: true` ; si elle échoue
ensuite, la preuve reste consommée (échec fermé).

Les paramètres d'appel invalides (quorum hors 1..5, `maxAgeSeconds`
hors bornes, épinglage absent ou mal formé, horloge invalide,
`expectedAudiences` autre chose qu'un tableau non vide de chaînes non
vides) lèvent une `TypeError` : ce sont des erreurs de programmation,
pas des verdicts.

### Exemple complet avec PostgreSQL

Table de rejeu - la clé est unique et la rétention est bornée :

```sql
CREATE TABLE witness_replay_keys (
  key text PRIMARY KEY,
  retain_until timestamptz NOT NULL
);

-- À exécuter périodiquement hors du chemin critique :
-- DELETE FROM witness_replay_keys WHERE retain_until < now();
```

Le garde suivant utilise seulement une interface SQL structurale fournie
par l'application (par exemple un client `pg` déjà présent chez elle) ;
cette bibliothèque n'ajoute aucune dépendance. Toutes les clés sont
insérées dans une seule transaction : si l'une existe déjà, le `ROLLBACK`
annule aussi les insertions partielles.

```ts
import { verifyBeforeExecute, type ReplayGuard } from "@hcs-witness/verify";

interface QueryResult {
  rowCount: number | null;
}

interface SqlClient {
  query(text: string, values?: readonly unknown[]): Promise<QueryResult>;
}

export class PostgresReplayGuard implements ReplayGuard {
  constructor(private readonly db: SqlClient) {}

  async consumeOnce(
    keys: readonly string[],
    retainUntil: Date,
  ): Promise<boolean> {
    const uniqueKeys = [...new Set(keys)];
    await this.db.query("BEGIN");
    try {
      const tuples = uniqueKeys
        .map((_, index) => `($${index * 2 + 1}, $${index * 2 + 2})`)
        .join(", ");
      const values = uniqueKeys.flatMap((key) => [key, retainUntil]);
      const result = await this.db.query(
        `INSERT INTO witness_replay_keys (key, retain_until)
         VALUES ${tuples}
         ON CONFLICT DO NOTHING`,
        values,
      );
      if (result.rowCount !== uniqueKeys.length) {
        await this.db.query("ROLLBACK");
        return false;
      }
      await this.db.query("COMMIT");
      return true;
    } catch (error) {
      await this.db.query("ROLLBACK");
      throw error;
    }
  }
}

const gate = await verifyBeforeExecute(
  document,
  {
    tenantId: "tnt_01J…",
    action: "armoury.firearm.release",
    context, // même objet que celui de la demande d'approbation
    displayText, // texte exact montré à l'approbateur (NFC appliqué)
    requiredApprovals: 2,
    maxAgeSeconds: 300,
    requireOrgIdentity: true,
  },
  {
    keyset,
    expectedKeysetSha256: pinnedKeysetSha256, // ETag obtenu hors bande
    replay: new PostgresReplayGuard(sqlClient),
    clockSkewSeconds: 60,
  },
);

if (!gate.allow) {
  throw new Error(`execution refused: ${gate.codes.join(",")}`);
}

// La preuve est maintenant consommée : exécuter immédiatement.
await executeTheProtectedAction();
```

Les codes complémentaires sont `NOT_APPROVED`, `TENANT_MISMATCH`,
`QUORUM_NOT_MET`, `ENVELOPE_ONLY`, `MEMBER_NOT_APPROVED`,
`ORG_IDENTITY_REQUIRED`, `PROOF_TOO_OLD`, `ISSUED_IN_FUTURE`,
`ALREADY_USED`, `REPLAY_GUARD_ERROR` et
`BROWSERGUARD_SELF_DECLARED_KEY`. Les codes de vérification du
rapport sont repris tels quels.

## Verify a PresenceBench bench report (CLI)

The same binary verifies the signed bench reports
`presencebench:report:v1` published by the PresenceBench laboratory -
offline, with the **production keyset embedded in the package** (the
exact document served at
`https://presencebench.eu/.well-known/presencebench-keys.json`, pinned
by sha256 in this repository's tests):

```bash
hcs-witness-verify verify-report <report.json> [--keys <keys.json>]
                   [--ots <proof.ots>] [--require-confirmed-anchor]
                   [--expected-keyset-sha256 <hex>] [--json]
```

```console
$ hcs-witness-verify verify-report rapport.json --ots rapport.ots
report_id: rpt_01JVEC0000000000000000001A
status: VALID
keys: embedded production keyset
anchor: confirmed (not authenticated)
anchor: merkle inclusion OK (not authenticated)
anchor: bitcoin block 867000 (attested by the .ots file) (not authenticated)
note: embedded attestation only; block confirmation is to be done with a node or an explorer
```

Differences from proof verification, per the bench-report contract
(versioned in `docs/contracts/report-v1/`):

- The signed bytes are the canonical JCS of the document **without
  `sig` nor `anchor`**, dual-signed ES256 + ML-DSA-65 with the ML-DSA
  context `presencebench:report:v1`.
- The anchor block (`batch_id` `rab_` + Crockford ULID, `merkle_root`,
  `leaf_index`, `path`) is optional and outside the signed content. In
  this version `leaf_index` is 0 and `path` empty, so `merkle_root`
  must equal the recomputed leaf. An invalid anchor is reported as
  `ANCHOR_INVALID` in the `anchor` object **without rejecting the
  report** - the report remains verifiable by its signatures alone.
- The OpenTimestamps proof is a **separate file** passed with `--ots`
  (it is not embedded in the document). Without it a present anchor
  cannot be confirmed: the verdict is `INCONCLUSIVE` with
  `ANCHOR_UNCONFIRMED`. With `--require-confirmed-anchor` a pending or
  invalid anchor becomes fatal instead.
- Verification codes are exactly those of the contract's normative
  table - the same vocabulary as proof verification
  (`SCHEMA_INVALID`, `KEYSET_INVALID`, `KEYSET_PIN_MISMATCH`,
  `ES256_KID_UNKNOWN`, `MLDSA_KID_UNKNOWN`,
  `KEY_NOT_VALID_AT_ISSUANCE`, `ES256_HIGH_S`, `ES256_SIG_INVALID`,
  `MLDSA_SIG_INVALID`, `ANCHOR_INVALID`, `ANCHOR_UNCONFIRMED`).

Exit codes are the same as for proofs: `0` VALID, `1` INVALID,
`2` INCONCLUSIVE, `3` usage/internal error.

Library side, `verifyReport(report, keyset, opts)` returns the verdict,
the error codes and a detailed `anchor` object; the embedded keyset is
exported as `presenceBenchProductionKeyset`, the schemas as
`presenceBenchReportSchema` / `presenceBenchKeysetSchema`, and the
complete document TypeScript types (`PresenceBenchReport` and nested
interfaces) are generated from the published schema. The vectors and
the test receiver context (`receiver-context.json`, `keyset-expired.json`)
under `test/vectors/report-v1/` are marked **TEST ONLY**: they are
never part of the published package (`npm pack` proves it) and must
never be used to verify a production report.

## Library usage

`verifyDocument` is the recommended high-level entry point **for
verification and audit**, not for execution authorization. It accepts an
individual proof v1-v3, a v4 envelope, or a complete v4 bundle and
returns the report described above. Use `verifyBeforeExecute` when the
result decides whether an action may run:

```ts
import { verifyDocument } from "@hcs-witness/verify";

const report = verifyDocument(document, keyset, {
  now: new Date(),
  expectedKeysetSha256: pinnedKeysetSha256,
  requireAnchor: true,
  binding: {
    action: "armoury.firearm.release",
    context, // same object sent with the approval request
    displayText, // exact text shown to the human (NFC applied)
  },
});

if (report.verdict === "VALID") {
  // All requested offline checks passed.
}
```

### Strict JSON reading - the caller's responsibility

The library functions (`verifyDocument`, `verifyProof`, …) receive an
**already parsed object**. They cannot detect duplicate member names:
`JSON.parse` silently keeps the last occurrence, so a document carrying
the same name twice is ambiguous before verification even starts. RFC
8785 requires I-JSON (RFC 7493) - member names MUST be unique. The
caller is responsible for reading input files with `parseStrictJson`
instead of `JSON.parse`:

```ts
import { parseStrictJson } from "@hcs-witness/verify";
import { readFileSync } from "node:fs";

const document = parseStrictJson(readFileSync("proof.json", "utf8"));
const report = verifyDocument(document, keyset, { now: new Date() });
```

`parseStrictJson` accepts exactly the JSON grammar `JSON.parse` accepts
and returns the same value, with three rejections added:

- any duplicate member name in the same object, compared **after**
  escape decoding (`"dec\u0069sion"` collides with `"decision"`),
  throws `DuplicateMemberError`;
- nesting deeper than `STRICT_JSON_MAX_DEPTH` (128) throws
  `StrictJsonError` with code `TOO_DEEP`;
- input larger than `STRICT_JSON_MAX_INPUT_CHARS` (16 Mi characters)
  throws `StrictJsonError` with code `TOO_LARGE`.

`"__proto__"` is built as an own property, never written to the
prototype. The CLI already applies this strict reading to every file
it loads - proof or bundle, keys, anchor keys, attestations, context,
block header, comparison keysets and PresenceBench reports - and any
duplicate makes the verdict `INVALID` with `DUPLICATE_MEMBER`, whatever
the surviving content would have verified as. When the CLI reparses such
input to produce a rich invalid report, it does not call `JSON.parse`:
the duplicate-tolerant reparse is iterative, keeps the last member only
for display and verification diagnostics, and applies the same 128-level
nesting limit. An input that crosses that limit is rejected cleanly,
never as an internal error.

Two further input-integrity rules, enforced in every keyset format
(proof keys, anchor keys, PresenceBench report keys):

- a keyset carrying two entries with the same `kid` is `KEYSET_INVALID`
  (or `ANCHOR_KEYS_INVALID` for anchor keys) - first-match lookup would
  otherwise hide every later entry, including a `retired` one;
- every text line emitted by either CLI passes through one output
  function which applies `escapeDisplay` (exported) to the complete
  line. Unicode categories Cc, Cf, Zl, Zp and Cs - terminal escape
  sequences, bidi overrides, zero-width characters and lone surrogates -
  can never reach the terminal. JSON output is serialized machine JSON,
  with those same unsafe characters emitted only in escaped `\uXXXX`
  form. The `decision:` and `action:` lines carry
  `(not authenticated)` whenever the document signatures are not
  established - signature, schema, key or `DUPLICATE_MEMBER` failures.
  They do not carry it in the `confirming` state, where those signatures
  are verified and only public timestamp confirmation is pending.

Additional input-canonicality and honest-display rules:

- RFC3339 UTC timestamps are real calendar timestamps, not merely
  strings matching the shape: month, day-in-month (including leap
  years), hour, minute and second are all range-checked in proofs,
  keysets, anchor keysets, batch attestations and PresenceBench
  reports. An impossible date makes the containing document invalid;
  an undatable `expires_at` is never copied into
  `execution_window.closes_at`, which is then `null`.
- base64url decoding is canonical: non-zero trailing padding bits are
  rejected, so several encodings cannot decode to the same signature
  or key bytes. v4 signature values are constrained to base64url. The
  embedded `anchor.ots` file uses strict canonical padded base64:
  alphabet, length, terminal padding and zero trailing bits are all
  enforced before parsing.
- malformed optional input never becomes an internal error: a malformed
  signed `presence` block makes the proof invalid and is not displayed;
  lone UTF-16 surrogates in keysets, anchor keysets or attestations use
  the normal document error codes; a SLH-DSA-SHA2-192s public key must
  be exactly 48 bytes; malformed `--attestations`, `--context` and
  `--block-header` inputs are usage errors (exit 3). Library misuse is
  separated from proof failure: `verifyDocument` raises `TypeError` for
  an invalid `now`, a non-array `attestations` option or a malformed
  `binding`, while `checkBatchAttestation` and `verifyBatchSignature`
  return invalid verification results for a wrong-length SLH-DSA key
  instead of throwing. Since 2.4.3 every public verification entry point
  that accepts a reference time rejects a missing-type or invalid `now`
  with a uniform `TypeError` message:
  `<function>: now must be a valid Date`. Batch-signature durations
  (`graceMs`, `otsPastToleranceMs`, `otsFutureToleranceMs`, and
  `batchSigGraceMs` in `verifyDocument`) must be finite non-negative
  numbers, and `attestations` must be an array. `NaN` can never disable
  an expiry, grace or tolerance rule. `verifyMerkleInclusion` also fails
  closed with `false` when `leaf`, `root`, `path` or a path element is
  not a `Uint8Array`, instead of accepting type confusion or throwing.
- `DUPLICATE_MEMBER` is an authenticity failure in both text and JSON
  output. `batch_id` and every `anchor:` line carry
  `(not authenticated)` while the batch signature status is not
  `verified`; PresenceBench reports have no batch-signature mechanism,
  so their anchor lines always carry that mention.

Lower-level exports remain available:

- `verifyProof` - unchanged individual-proof verifier for `v:1` to
  `v:3`; it intentionally does not accept v4 envelopes because an
  envelope alone is not a complete multi-approver verification.
- `verifyProofV4` - envelope authenticity and coherence only; use
  `verifyDocument` unless envelope-only verification is deliberate.
- `verifyBundleMembers` - member-chain linkage rules. Since 2.4.2 it
  requires `tenant_id`, `decision` and `approval_id` to be present and
  coherent: each member tenant must equal the envelope tenant, each
  member approval id must equal its envelope entry, and member decisions
  must justify the envelope decision. Since 2.4.3 it also rejects a
  member expired before the envelope issuance with
  `MEMBER_EXPIRED_AT_ENVELOPE`; missing or unreadable envelope issuance
  dates fail closed. `members` and `approvals` are bounded to five
  entries before any member fingerprint, signature or anchor work; a
  non-array `members` argument returns `valid: false` with exactly
  `MEMBER_COUNT_MISMATCH`, and non-object members or entries are invalid
  inputs, never internal errors. Since 2.6.2 the result also carries
  `warnings` when a member proof does: a v7 member attested under a
  self-declared key is never a silent valid member.
- `verifyBundle` - convenience wrapper around `verifyDocument` for a
  bundle.
- `verifyAnchor` - detailed anchor inspection, including `status`.
- `checkActionBinding` - action/context/display binding for v1-v4.
- `proofFingerprint` - exact member fingerprint definition:
  SHA-256 hex of the RFC 8785 JCS serialization of the complete member
  document, signatures included, root `anchor` excluded.

### Exact scope of favorable exported results

A favorable result is never a blanket statement that "everything is
authentic". This table is the exact offline scope of each exported
function that can report success (`true`, `valid`, `verified`,
`confirmed`, `VALID` or `allow`).

| Function                     | A favorable result proves exactly                                                                                                                                                                                                 | It does **not** prove when called alone                                                                                                                                                                                                                                   |
| ---------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `parseBitcoinBlockHeader`    | `proofOfWorkValid: true` proves that the supplied 80-byte header hash satisfies its compact target and the documented difficulty floor.                                                                                           | It does not prove main-chain membership, chain selection, Merkle commitment use, or truthful block time.                                                                                                                                                                  |
| `parseBitcoinBlockHeaderHex` | The same proof for a 160-character hexadecimal header.                                                                                                                                                                            | It does not prove main-chain membership, chain selection, Merkle commitment use, or truthful block time.                                                                                                                                                                  |
| `checkSchema`                | `true` proves that the value satisfies the package's enforced JSON-schema subset.                                                                                                                                                 | It proves no signature, timestamp validity, key trust, or higher-level coherence.                                                                                                                                                                                         |
| `hasDuplicateKid`            | `false` proves only that the supplied key array contains no duplicate `kid`.                                                                                                                                                      | It does not prove keyset schema validity, key authenticity, or key usability.                                                                                                                                                                                             |
| `isKeyset`                   | `true` proves the proof-keyset schema, text canonicality and unique `kid` entries.                                                                                                                                                | It does not prove trusted origin, coverage of a proof, or any signature.                                                                                                                                                                                                  |
| `verifyProof`                | `valid: true` proves v1-v3 schema and coherence, ES256 and ML-DSA-65 signatures, key coverage, and requested expiry or keyset pinning.                                                                                            | It does not prove action binding, tenant, quorum, replay protection, execution authorization, anchor inclusion, anchor confirmation, or batch signature.                                                                                                                  |
| `isProof`                    | `true` proves conformance to one of the v1-v3 proof schemas.                                                                                                                                                                      | It proves no signature, key validity, expiry, anchor, or authorization.                                                                                                                                                                                                   |
| `isProofV1`                  | `true` proves conformance to the v1 proof schema.                                                                                                                                                                                 | It proves no signature, key validity, expiry, anchor, or authorization.                                                                                                                                                                                                   |
| `isProofV2`                  | `true` proves conformance to the v2 proof schema.                                                                                                                                                                                 | It proves no signature, key validity, expiry, anchor, or authorization.                                                                                                                                                                                                   |
| `isProofV3`                  | `true` proves conformance to the v3 proof schema.                                                                                                                                                                                 | It proves no signature, key validity, expiry, anchor, or authorization.                                                                                                                                                                                                   |
| `isProofV4`                  | `true` proves conformance to the v4 envelope schema.                                                                                                                                                                              | It proves no envelope signature, member linkage, anchor, or authorization.                                                                                                                                                                                                |
| `isWitnessBundle`            | `true` proves conformance to the bundle container schema.                                                                                                                                                                         | It proves no envelope signature, member signature, linkage, anchor, or authorization.                                                                                                                                                                                     |
| `isUnsignedProof`            | `true` proves conformance to one of the unsigned v1-v3 schemas.                                                                                                                                                                   | It proves nothing about signatures or authenticity.                                                                                                                                                                                                                       |
| `isUnsignedProofV1`          | `true` proves conformance to the unsigned v1 schema.                                                                                                                                                                              | It proves nothing about signatures or authenticity.                                                                                                                                                                                                                       |
| `isUnsignedProofV2`          | `true` proves conformance to the unsigned v2 schema.                                                                                                                                                                              | It proves nothing about signatures or authenticity.                                                                                                                                                                                                                       |
| `isUnsignedProofV3`          | `true` proves conformance to the unsigned v3 schema.                                                                                                                                                                              | It proves nothing about signatures or authenticity.                                                                                                                                                                                                                       |
| `isUnsignedProofV4`          | `true` proves conformance to the unsigned v4 schema.                                                                                                                                                                              | It proves nothing about signatures, member linkage, or authenticity.                                                                                                                                                                                                      |
| `checkActionBinding`         | `valid: true` proves that the supplied action, context and display text match the document digests.                                                                                                                               | It proves no document signature, key validity, expiry, quorum, replay protection, or authorization.                                                                                                                                                                       |
| `verifyBeforeExecute`        | `allow: true` proves that document verification, binding, tenant, decision, quorum, freshness, optional organizational identity, and atomic replay reservation all succeeded.                                                     | It does not prove later execution success, Bitcoin-chain confirmation, or batch-signature verification.                                                                                                                                                                   |
| `verifyMerkleInclusion`      | `true` proves that the exact leaf, index, tree size and path reconstruct the exact root in the RFC 6962 tree.                                                                                                                     | It does not prove that the leaf is a particular document, nor OTS confirmation or batch signature.                                                                                                                                                                        |
| `verifyAnchor`               | `inclusion: true` proves only that the document leaf belongs to the Merkle batch; `confirmed` additionally proves only that the `.ots` file attests that Merkle root and embeds a Bitcoin attestation at a declared block height. | It does not prove that the block exists, is in the main chain or contains the commitment: the height is declarative until a block header is checked. It proves nothing about dates, batch identifier, attestation policy, document signatures or execution authorization. |
| `verifyProofV4`              | `valid: true` proves v4 envelope schema and coherence, dual signatures, key coverage, and requested expiry or keyset pinning.                                                                                                     | It does not prove member proofs, a complete bundle decision, anchor inclusion or confirmation, batch signature, or authorization.                                                                                                                                         |
| `hasProofV4Coherence`        | `true` proves only the structural v4 coherence rules implemented by the platform.                                                                                                                                                 | It proves no schema completeness, signature, member linkage, or authorization.                                                                                                                                                                                            |
| `verifyBundleMembers`        | `valid: true` proves that member proofs verify individually and satisfy the ordered linkage, tenant, approval, decision, expiry and distinctness rules.                                                                           | It does not prove the envelope's own signature or coherence, member or envelope anchors, batch signatures, or execution authorization.                                                                                                                                    |
| `verifyDocument`             | `VALID` proves that every requested offline check passed for the supplied proof, envelope or bundle and options.                                                                                                                  | It does not prove unrequested checks, key trust beyond supplied pinning or comparison, blockchain confirmation, tenant/quorum/replay policy, or execution authorization.                                                                                                  |
| `verifyBundle`               | `VALID` is the same high-level result as `verifyDocument` for a complete bundle.                                                                                                                                                  | It does not prove unrequested checks, blockchain confirmation, tenant/quorum/replay policy, or execution authorization.                                                                                                                                                   |
| `isBatchAttestation`         | `true` proves conformance to the batch-attestation schema and text canonicality.                                                                                                                                                  | It proves no signature, key trust, root equality, document inclusion, or date policy.                                                                                                                                                                                     |
| `checkBatchAttestation`      | `verified` proves only that the attestation signature verifies under the supplied public key and domain-separation context.                                                                                                       | It does not prove key trust, root equality, document inclusion, key validity windows, or batch policy.                                                                                                                                                                    |
| `isAnchorKeyset`             | `true` proves the anchor-keyset schema, exact public-key lengths, text canonicality and unique `kid` entries.                                                                                                                     | It does not prove trusted origin, period legitimacy, or any attestation signature.                                                                                                                                                                                        |
| `inSigningPeriod`            | `true` proves that the timestamp falls inside one supplied signing-period interval.                                                                                                                                               | It does not prove key validity, attestation presence, or attestation validity.                                                                                                                                                                                            |
| `verifyBatchSignature`       | `verified` proves that a schema-valid attestation signs the anchor root with a valid key and signature, passes the implemented date rules, and that the document is included in that batch tree.                                  | It does not prove the document's own signatures, independent blockchain confirmation, trusted origin of the keyset, or execution authorization.                                                                                                                           |
| `isPresenceBenchReport`      | `true` proves conformance to the PresenceBench report schema.                                                                                                                                                                     | It proves no report signature, key validity, anchor, or authorization.                                                                                                                                                                                                    |
| `isPresenceBenchKeyset`      | `true` proves the PresenceBench keyset schema, text canonicality and unique `kid` entries.                                                                                                                                        | It does not prove trusted origin, coverage of a report, or any signature.                                                                                                                                                                                                 |
| `verifyReport`               | `VALID` proves the bench report schema, dual signatures, key coverage, requested pinning, and requested anchor requirements.                                                                                                      | It does not prove independent blockchain confirmation, Witness proof validity, or any action authorization.                                                                                                                                                               |

Exported schemas include `proofV1Schema`, `proofV2Schema`,
`proofV3Schema`, `proofV4Schema`, their unsigned variants where
applicable, `bundleSchema` and `keysetSchema`. They are plain JSON
Schema documents usable with other validators; `additionalProperties:
false` is actually enforced by this package.

## v4 multi-approver envelopes and bundles

A v4 envelope is the signed final decision of a batch. It carries:

- `subject_refs`: opaque subject references;
- `required_approvals`: integer from 2 to 5, signed in the payload;
- `approvals`: ordered `{ approval_id, proof_id, sha256 }` references to
  member proofs;
- `approver_distinctness`: `credential` or `org_identity`;
- the usual action, context/display digests, decision, timestamps and
  dual signatures.

Offline coherence rules include unique subjects and member references,
`subject_refs.length >= required_approvals` and, for `approved`,
`approvals.length >= required_approvals` **and**
`approvals.length >= subject_refs.length`. The latter follows the
current platform implementation exactly.

A bundle is the self-contained export format:

```json
{
  "type": "hcs-witness-bundle",
  "version": 1,
  "envelope": { "v": 4 },
  "members": [{ "v": 3 }]
}
```

The member order must be exactly the order of `approvals`. Both
`members` and `approvals` are limited to five entries
(`MAX_BUNDLE_MEMBERS`): `verifyDocument` rejects an oversized bundle
immediately with `SCHEMA_INVALID` and `MEMBER_COUNT_MISMATCH`, before
any signature, member fingerprint, anchor or batch-signature work, and
`verifyBundleMembers` applies the same bound before walking the chain.
Non-object members or approval entries are invalid, never internal
errors. Every member is verified as a complete individual proof (without
requiring an anchor), its recomputed `proofFingerprint` must equal
`approvals[i].sha256`, and its `(action, context_sha256,
display_sha256)` triplet must equal the envelope's triplet. Since
2.4.2 the linkage also authenticates the tenant, approval and decision
relationships: `member.tenant_id` must equal `envelope.tenant_id`
(`MEMBER_TENANT_MISMATCH`), `member.approval_id` must equal
`approvals[i].approval_id` (`MEMBER_APPROVAL_MISMATCH`), an approved
envelope requires every member to be approved, and a denied envelope
requires at least one denied member (`MEMBER_DECISION_MISMATCH`).
Missing envelope fields are failures, never skipped checks. Since
2.4.3, a member whose signed `expires_at` is strictly before the
envelope's signed `issued_at` invalidates the bundle with
`MEMBER_EXPIRED_AT_ENVELOPE`; equality is accepted, and a missing or
unreadable envelope issuance date fails closed with the same code.
Member anchors are optional: absent or pending member anchors are
neutral, while a present but incoherent member anchor invalidates the
bundle with `MEMBER_ANCHOR_INVALID`.

### What `approver_distinctness` proves - and does not prove

- `credential`: the member proofs use distinct `subject_ref` values and
  distinct `human_factor.credential_id_sha256` digests. This does **not**
  prove that two different people acted: one person can hold several
  passkeys or subject references.
- `org_identity`: every member carries a signed
  `human_factor.org_identity` block and all organizational pseudonyms
  are distinct. This authenticates that the issuer signed distinct
  organizational identity bindings for the members. It does **not**
  prove that the identity-provider binding ceremony was performed
  correctly, nor real-world distinctness if the issuer, tenant policy or
  identity provider was compromised or misconfigured.

`org_identity` never contains plaintext identity data - no name, email,
UPN, raw subject/object identifier or raw issuer - only `v`, `key_v`,
`subject_kind` (`entra_oid` or `oidc_sub`), the issuer SHA-256 digest,
an opaque pseudonym and `bound_at`.

## Verify a Bitcoin anchor

If the proof or envelope carries `anchor.ots` (base64 OpenTimestamps
file attesting the Merkle root), offline parsing is included. The
anchor statuses are:

- `absent`: no anchor section;
- `invalid`: malformed, out of bounds, Merkle inclusion failed, or the
  `.ots` does not attest the Merkle root;
- `pending`: inclusion and `.ots` are coherent, but no Bitcoin
  attestation is embedded yet (or `.ots` is absent);
- `confirmed`: the `.ots` embeds a Bitcoin attestation at a reported
  block height.

`confirmed` means only that a Bitcoin attestation is embedded in the
`.ots` file. It is **not** independent proof that the block is in the
main chain. Confirm it separately with a node, an explorer, or the
public OpenTimestamps tooling:

```bash
ots verify anchors/<batch_id>.ots
```

Invalid top-level anchors make the document `INVALID`; pending top-level
anchors make it `INCONCLUSIVE` unless `--require-anchor` is used, in
which case they make it `INVALID`.

For legacy anchors without `leaf_count`, the verifier does not search
the batch size. It derives the unique RFC 6962 tree shape from
`(leaf_index, path.length)` and performs exactly one inclusion check;
out-of-range or inconsistent values are invalid. Block-header proof of
work also fails closed when the compact nBits sign bit is set: the
target is zero and the header cannot be accepted.

## Proof format and compatibility

- Format versions `v:1`, `v:2`, `v:3`, `v:4`, `v:5`, `v:6` and `v:7`
  are supported. The package version is **independent** of the
  proof-format version.
- `presence` appeared in v2; it is signed but **never** used for
  cryptographic validity and is reported for information only.
- v3 adds a mandatory enrollment history under `human_factor` and a
  mandatory `assurance` object (`{ level: "N1" | "N2", controls }`).
  `assurance.level` is declared by the issuer: the verifier only checks
  internal coherence, not the issuer's level-assignment rule.
- v3 internal coherence failures report `ASSURANCE_INCONSISTENT` plus a
  precise reason (`enrollment_confirmed_but_confirmed_at_null`,
  `enrollment_code_verified_but_flag_false`, or
  `confirmed_at_before_enrolled_at`).
- v4 is the multi-approver envelope format described above.
- v7 is v5 plus an optional `browserguard_presence` field (never `null`,
  never empty): a BrowserGuard presence attestation consumed and verified
  by the issuer at decision time, entirely under the issuer signature. It
  carries the raw JWT, the complete ES384 public JWK frozen at consumption
  time (the emitter rotates keys out of its public JWKS after 24 h), the
  five verified claims (`sub` — installation pseudonym `pi1_…`,
  `presence` as received, `iat`, `exp`, `jti` — no `iss`, no `aud`, no
  `nonce`, all three already inside the raw token), `consumed_at` and
  `nonce_salt` (base64url without padding of 32 random bytes drawn by
  the issuer, canonical encoding required). Verification is fully offline against the
  frozen key: the token signature is checked with both forms of `s`
  accepted (the emitter signs without low-S normalization, unlike issuer
  signatures which remain strict low-S), header and key must be coherent,
  decoded claims must match the recorded claims exactly, the frozen key's
  `kid` must be its RFC 7638 thumbprint, `iss` must be the pinned entry's
  issuer (or the production issuer for a self-declared key), `aud` must be
  among the expected audiences (the production Witness audience by
  default; `expectedAudiences` option or `--audience` for other
  instances), and the token `nonce` must equal exactly the offline
  token/approval binding: `base64url(SHA-256(JCS(["hcs-witness-nonce-v1",
approval_id, nonce_salt])))` without padding, recomputed with the
  signed `approval_id` of the proof (the root `approval_id` field of
  the v7 proof) and the inscribed salt. Witness derives this nonce for
  the approval, the emitter copies it into the token, and the verifier
  recomposes it offline: a token issued for one approval can never
  attest another, and any modified salt fails. `consumed_at` must fall
  inside the token validity window widened by
  an explicit **60-second tolerance on both sides** — the two clocks
  differ. Token expiry itself is never checked: proofs are long-lived.
  Failures report `BROWSERGUARD_ATTESTATION_INVALID` with a precise
  reason. An attestation signed by a key absent from the pinned list of
  known HCS Presence keys (`PINNED_PRESENCE_KEYS`) still verifies but
  carries the `BROWSERGUARD_SELF_DECLARED_KEY` warning — in the result,
  the report and the CLI output — never a silent VALID. An envelope v6
  accepts v5 and v7 members. The `requirePresenceAttestation` option
  (strict boolean, false by default, `TypeError` otherwise) reverses
  the default: at true, any proof without a `browserguard_presence`
  block is rejected with `BROWSERGUARD_ATTESTATION_REQUIRED`: v7
  proofs without the block, and v1 to v6 proofs which cannot carry
  one. It is transmitted to bundle members, and exposed on
  `verifyDocument`, `verifyProofV7`, `verifyBeforeExecute` and the CLI
  (`--require-presence`).
- Schema selection is driven by `v`; an unknown version is rejected with
  `UNSUPPORTED_VERSION`. `proofV1Schema`/`proofV2Schema` remain
  byte-for-byte compatible with previously emitted proofs.
- The ML-DSA context string `gateguard:proof:v1` and JCS (RFC 8785)
  canonicalization are part of the signed format - they are immutable
  and retained verbatim for all versions, including v4.
- A new verifier release keeps verifying all previously published format
  versions; dropping one requires a major release announced ≥ 12 months
  in advance.

The verifier does not prove issuer honesty, private-key custody,
identity-provider operation, revocation (the platform has no proof
revocation mechanism), real-world presence, or independent Bitcoin
chain inclusion. It proves only the cryptographic and structural
properties documented above.

## Publishing a release

The real publication process (described, not run from a working copy):

1. The maintainer signs an annotated tag `v<version>` exactly matching
   `package.json` `version` and pushes it.
2. `.github/workflows/release.yml` triggers on the tag: `npm ci` with
   npm 11.5.1 exactly, then the same controls as CI (`format:check`,
   `lint`, `typecheck`, `knip`, `build`, `test:cov`, npm audit and
   `npm pack --dry-run`). Guard steps fail if the tag does not equal the
   package version or if the tagged commit is not contained in `main`.
3. `npm publish --provenance --tag <dist-tag>` runs with **npm trusted
   publishing (OIDC)** - versions containing a hyphen use `next`,
   stable versions use `latest`; no npm access token exists anywhere.
4. The published tarball carries a **Sigstore provenance** statement
   linking it to the GitHub Actions run and commit; verifiable with
   `npm audit signatures`.

## Verify the package provenance

Every release is published from GitHub Actions via **npm trusted
publishing (OIDC)** with Sigstore provenance - no access token exists
anywhere.

```bash
npm audit signatures   # in a project that depends on @hcs-witness/verify
```

The package page on [npmjs.com/package/@hcs-witness/verify](https://www.npmjs.com/package/@hcs-witness/verify)
shows the provenance badge linking back to the exact GitHub Actions run
and commit in [hcs-witness/verify](https://github.com/hcs-witness/verify).

## Security

Vulnerability reports: **contact@ia-solution.fr** - see
[SECURITY.md](SECURITY.md). This package performs **zero network
access**: any network I/O is a security defect.

---

## Français

`@hcs-witness/verify` nécessite Node.js **≥ 22** et vérifie hors ligne les preuves HCS Witness :
signatures ES256 (P-256, low-S) et ML-DSA-65, fenêtres de validité des
clés, inclusion Merkle, ancres OpenTimestamps et bundles v4 à plusieurs
approbateurs - **sans aucun accès réseau**.

```bash
npm install --global @hcs-witness/verify
hcs-witness-verify proofs/<proof_id>.json --keys keys.json
```

- Entrées CLI : preuve individuelle `v:1` à `v:3`, enveloppe v4 seule ou
  bundle complet `{"type":"hcs-witness-bundle","version":1,…}`.
- Verdicts : `VALID` (toutes les vérifications demandées aboutissent),
  `INVALID` (document faux, malformé ou incohérent) et `INCONCLUSIVE`
  (rien de faux, mais vérification incomplète - membres absents,
  vérification `--envelope-only`, ancre de niveau supérieur pending).
- Codes de sortie : `0` VALID, `1` INVALID, `2` INCONCLUSIVE,
  `3` erreur d'usage, d'E/S ou interne.
- Options : `--now`, `--expected-keyset-sha256`, triplet
  `--action`/`--context`/`--display`, filtres sans état `--tenant`,
  `--require-approved` et `--max-age`, `--envelope-only`,
  `--require-anchor`, `--json`. Ces filtres ne font pas de la CLI une
  autorisation d'exécution : il manque toujours l'anti-rejeu et le quorum
  complet de `verifyBeforeExecute`.
- `--envelope-only` ne vérifie que l'enveloppe v4 ; même correctement
  signée, elle reste `INCONCLUSIVE` avec `MEMBERS_NOT_VERIFIED`, car les
  membres n'ont pas été vérifiés. Sans cette option, une enveloppe seule
  valide donne `MEMBERS_REQUIRED`.
- `--require-anchor` porte sur la preuve ou l'enveloppe de niveau
  supérieur. Pour un bundle, les membres n'ont pas besoin d'ancres
  individuelles : leurs empreintes sont engagées par l'enveloppe signée.
- Empreinte membre : `proofFingerprint` = SHA-256 hex de la
  sérialisation JCS RFC 8785 du document membre complet, signatures
  comprises, `anchor` racine exclue.
- Distinction des approbateurs : `credential` prouve seulement des
  `subject_ref` et credentials distincts - pas nécessairement deux
  personnes. `org_identity` exige un bloc `org_identity` signé dans
  chaque membre et des pseudonymes organisationnels distincts ; le
  vérificateur ne prouve ni la bonne exécution de la cérémonie IdP ni
  la distinction réelle des personnes en cas de compromission ou de
  mauvaise configuration. Le bloc ne contient jamais d'identité en clair.
- Ancre : `confirmed` signifie seulement qu'une attestation Bitcoin est
  embarquée dans le `.ots`, sans preuve indépendante que le bloc est
  dans la chaîne principale ; confirmer avec un nœud, un explorateur ou
  `ots verify`. Les lignes `anchor:` et `batch_id` portent
  `(not authenticated)` tant que la signature de lot n'est pas
  `verified` ; les rapports PresenceBench n'ont pas ce mécanisme, donc
  leurs lignes d'ancrage la portent toujours.
- Rapport JSON stable : `report_version: 1`, `verdict`,
  `input_kind`, `errors`, `inconclusive`, `members`, `anchor` et
  `binding` documentés dans la section anglaise.
- **Avertissement exécution** : `verifyDocument` seul ne suffit pas -
  il accepte un refus signé, une preuve d'un autre tenant et les rejeux.
  Pour autoriser une action, utiliser `verifyBeforeExecute` avec un
  `ReplayGuard` transactionnel fourni par l'appelant ; la section
  « Autoriser une exécution » donne un exemple PostgreSQL complet.
- Compatibilité : les formats `v:1` à `v:4` sont vérifiables ; le
  contexte signé `gateguard:proof:v1` et la canonicalisation JCS sont
  immuables. `verifyProof` reste le vérificateur bas niveau des preuves
  individuelles v1-v3 ; `verifyDocument` est le point d'entrée complet.
- Rapports de banc PresenceBench : la sous-commande
  `verify-report` vérifie hors ligne les rapports signés
  `presencebench:report:v1`, avec le jeu de clés de production embarqué
  dans le paquet (aucun réseau), `--keys` pour un autre jeu, `--ots`
  pour la preuve OpenTimestamps séparée et `--json` pour la sortie
  machine. Une ancre invalide est rapportée (`ANCHOR_INVALID`) sans
  rejeter le rapport signé ; une ancre en attente donne `INCONCLUSIVE`
  (`ANCHOR_UNCONFIRMED`), sauf sous `--require-confirmed-anchor`.
  Côté bibliothèque : `verifyReport`, `presenceBenchProductionKeyset`
  et les types TypeScript complets du document. Le contexte receveur de test
  des vecteurs (`receiver-context.json`) est marqué TEST ONLY et n'est
  jamais publié dans le paquet.
- Durcissement 2.4.1 : sortie texte et JSON des deux CLI produite par
  une écriture unique échappée, dates RFC3339 réellement validées,
  base64url canonique, entrées malformées refusées sans erreur interne,
  relecture après `DUPLICATE_MEMBER` bornée et itérative, et affichage
  `confirming` exact : signatures vérifiées, timestamp public pas encore
  confirmé.
- Sécurité 2.4.2 : plus aucune recherche exhaustive de `leaf_count` -
  la forme Merkle est dérivée puis vérifiée une seule fois ; les bundles
  v4 contrôlent tenant, identifiant d'approbation et cohérence des
  décisions (`MEMBER_TENANT_MISMATCH`, `MEMBER_APPROVAL_MISMATCH`,
  `MEMBER_DECISION_MISMATCH`), bornent membres et entrées à cinq avant
  tout calcul coûteux et rejettent proprement les membres non objets ;
  les erreurs agrégées sont dédupliquées et accumulées sans étalement
  variable ; `anchor.ots` est en base64 canonique strict ; `--now` et
  les empreintes hexadécimales des jeux de clés sont validés
  strictement ; le bit de signe nBits et les clés SLH-DSA de mauvaise
  longueur échouent fermé. Une suite permanente de déformation à
  graine fixe, shardée en huit workers, vérifie 20 000 documents mutés :
  aucune exception, jamais de verdict favorable quand le contenu signé
  diffère, et moins de deux secondes par document hostile.
- Sécurité 2.4.3 : les attestations de lot contrôlent maintenant la
  cohérence de `created_at` avec la date signée du document (60 s de
  tolérance d'antériorité, avertissement `BATCH_SIG_LATE` au-delà du
  délai de grâce) ; en mode strict, une attestation valide ne dispense
  plus du contrôle d'ancrage hors période. Les bundles v4 rejettent un
  membre expiré avant l'émission de l'enveloppe
  (`MEMBER_EXPIRED_AT_ENVELOPE`) et `execution_window` se ferme à la
  plus petite expiration réelle de l'enveloppe et des membres vérifiés.
  Les entrées publiques de type date, durée ou tableau échouent fermé :
  `TypeError` uniforme pour un `now` invalide, durées finies positives
  ou nulles, attestations en tableau, et `members` non tableau classé
  sans exception. La comparaison `org_identity` reste volontairement
  limitée au pseudonyme, qui dérive déjà du type de sujet et de
  l'émetteur côté plateforme.
- Provenance : `npm audit signatures` + badge de provenance sur la page
  npm ; publication par trusted publishing OIDC depuis GitHub Actions,
  sans aucun jeton.
- Sécurité : signalement à **contact@ia-solution.fr** (cf. SECURITY.md).
