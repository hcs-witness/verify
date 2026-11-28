# Changelog

Toutes les modifications notables de ce projet sont consignées ici.
Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/)
et le projet respecte [Semantic Versioning](https://semver.org/lang/fr/).

## [2.0.0-rc.2] - 2026-11-28

Préversion candidate regroupant VER2.1 (bornes d'ancrage et
`leaf_count`) et VER2.2 (identité organisationnelle v3 et publication
des préversions), sans modification des schémas `v:1` et `v:2` ni des
vecteurs de test épinglés.

### Ajouté

- Ancrage : propriété additive optionnelle `anchor.leaf_count` pour les
  nouveaux ancrages. Quand elle est présente, l'inclusion Merkle est
  vérifiée directement avec cette taille de lot, sans recherche ; une
  valeur incohérente invalide l'inclusion sans repli sur la recherche.
  Les anciens ancrages sans `leaf_count` restent acceptés.
- `human_factor.org_identity`, bloc signé optionnel des preuves `v:3`
  émis lorsque la plateforme lie un approbateur au fournisseur
  d'identité du tenant. Sa présence dans le payload signé authentifie
  le fait que l'émetteur a signé cette attestation de liaison ; le
  vérificateur n'en contrôle que la forme et ne prouve pas que la
  liaison IdP elle-même a été correctement effectuée.
- Forme stricte du bloc : `v` constant à 1, `key_v` entier ≥ 1,
  `subject_kind` limité à `entra_oid` ou `oidc_sub`,
  `idp_iss_sha256` et `pseudonym` en 64 hexadécimaux minuscules,
  `bound_at` au format horodatage UTC v3. Les six propriétés sont
  requises si le bloc est présent ; `additionalProperties: false` est
  conservé dans le bloc comme partout ailleurs.
- Le bloc ne contient jamais de donnée d'identité en clair : ni nom,
  adresse, UPN, sujet ou objet brut du fournisseur, ni émetteur brut —
  seulement l'empreinte SHA-256 de l'émetteur, un pseudonyme opaque et
  les métadonnées de versionnement/liaison.
- Type exporté `OrgIdentity` ; `HumanFactorV3.org_identity` optionnel.
- Tests de forme et test de bout en bout signé dynamiquement ;
  `org_identity` reste rejeté sur les preuves `v:1` et `v:2`.

### Modifié

- Vérification d'ancrage : rejet avant tout calcul des entrées hostiles
  hors bornes (`leaf_index >= 2^24` ou profondeur de chemin > 24) et,
  pour les anciens ancrages sans `leaf_count`, recherche de la taille de
  lot plafonnée aux bornes de la plateforme de référence. La correction
  supprime le cas de non-terminaison en temps utile sans changer l'API
  publique ni affecter les preuves existantes.
- Workflow de publication : les tags de préversion semver déclenchent
  la release ; toute version contenant un tiret est publiée sous
  l'étiquette npm `next`, les versions stables sous `latest`, avec
  provenance Sigstore conservée.

### Notes

- Le tag `v2.0.0-rc.1` existe sur GitHub mais n'a jamais été publié sur
  npm : la publication a été annulée car ce tag pointe hors de la
  branche principale. La présente entrée `2.0.0-rc.2` est la préversion
  publiable qui regroupe VER2.1 et VER2.2.

## [1.1.0] - 2026-XX-XX

Ajout compatible : format de preuve `v:3`, épinglage du jeu de clés et
liaison preuve/action dans la CLI. Aucun changement de comportement
pour les preuves `v:1` et `v:2` déjà émises — leurs schémas sont
inchangés octet pour octet (non-régression testée).

### Ajouté

- Schémas par version : `proofV1Schema` / `proofV2Schema` /
  `proofV3Schema` (et `unsignedProof*`), sélection sur le champ `v` ;
  version inconnue → erreur explicite `UNSUPPORTED_VERSION`.
- `v:3` = v2 plus, sous `human_factor`, l'historique d'enrôlement
  OBLIGATOIRE (`enrolled_at`, `confirmed_at`, `invited_by_ref`,
  `confirmed_by_ref`, `self_confirmed`, `enrollment_code_verified`)
  et l'objet `assurance` OBLIGATOIRE `{ level: "N1" | "N2",
controls }` (contrôles énumérés, sans doublon).
  `additionalProperties: false` à tous les niveaux, comme v1/v2.
- `keysetSha256(keyset)` : SHA-256 du JCS canonique du jeu de clés —
  la même valeur que l'ETag servi par
  `/.well-known/hcs-witness-keys.json`. L'empreinte se publie hors
  bande ; le document du jeu de clés est inchangé.
- `verifyProof` : option `expectedKeysetSha256` → erreur dédiée
  `KEYSET_PIN_MISMATCH` en cas de différence.
- CLI : `--expected-keyset-sha256 <hex>` (refus + sortie non nulle
  en cas de différence) et `--action` / `--context` / `--display`
  (les trois ensemble ou aucun ; contrôle via `checkActionBinding`,
  mismatch → sortie non nulle et message explicite). Codes de sortie
  documentés dans le README.
- Vecteur fixe signé `test/vectors/proof-v3-valid.json` +
  `keys-v3-test.json`, régénérable via
  `tools/gen-proof-v3-vector.ts` (clés seedées de test, présentes
  uniquement dans les tests), empreintes SHA-256 épinglées.
- Gardes et types : `isProofV1/V2/V3`, `isUnsignedProofV1/V2/V3`,
  `ProofV1/V2/V3`, `UnsignedProofV1/V2/V3`, `ProofAssurance`,
  `AssuranceControl`, `HumanFactorV3`.
- Évaluateur de schéma interne : support de `uniqueItems`.

- Cohérence interne v3 — ordre des contrôles : schéma → keyset/pin →
  signatures → cohérence → liaison. Une signature invalide rapporte son
  code seul, jamais `ASSURANCE_INCONSISTENT` (le contenu d'une preuve
  non authentifiée n'est pas analysé).
  erreur dédiée `ASSURANCE_INCONSISTENT` + motif précis dans
  `VerifyResult.reasons` et dans la sortie CLI (`reasons:`) —
  `enrollment_confirmed` listé alors que `confirmed_at` est null,
  `enrollment_code_verified` listé alors que le drapeau est false,
  `confirmed_at` antérieur à `enrolled_at`. v1/v2 non concernées.

### Notes

- Les émetteurs n'activent `v:3` que derrière un réglage de version
  de schéma côté serveur, après publication de ce vérificateur — une
  preuve v3 émise avant serait refusée `UNSUPPORTED_VERSION` par les
  vérificateurs publiés antérieurs.
- Voir la section « Publishing a release » du README pour le
  processus de publication réel (tag signé, trusted publishing OIDC,
  provenance Sigstore) — non exécuté dans ce commit.

## [1.0.0] - 2026-XX-XX

Première publication publique. Succède au paquet interne privé
`@gateguard/verify` (0.2.0) — même format de preuve, mêmes vérifications.

### Ajouté

- Vérification hors ligne de preuves HCS Witness v1 et v2 :
  signatures ES256 (P-256, low-S) et ML-DSA-65 (contexte
  `gateguard:proof:v1`), fenêtre de validité des clés, plafond
  `signals`, horodatages cohérents.
- Vérification d'ancrage : inclusion Merkle RFC 6962 (DTR),
  lecture des fichiers OpenTimestamps embarqués (attestation Bitcoin,
  calendriers en attente) — aucun accès réseau.
- `checkActionBinding` : lie la preuve à l'action, au contexte (JCS)
  et au texte affiché (NFC) avant exécution.
- CLI `hcs-witness-verify <proof.json> --keys <keys.json>
[--now <rfc3339>] [--json]`.
- Schémas JSON exportés (`proofSchema`, `unsignedProofSchema`,
  `keysetSchema`) et gardes de type (`isProof`, `isUnsignedProof`,
  `isKeyset`) — sans dépendance de validation.

### Sécurité / dépendances

- Dépendances d'exécution réduites à deux : `@noble/post-quantum` et
  `canonicalize` (épinglées en version exacte).
- ES256 et SHA-256 passent par `node:crypto` ; le validateur TypeBox
  interne est remplacé par un évaluateur JSON Schema dédié.

[2.0.0-rc.2]: https://github.com/hcs-witness/verify/releases/tag/v2.0.0-rc.2
[1.1.0]: https://github.com/hcs-witness/verify/releases/tag/v1.1.0
[1.0.0]: https://github.com/hcs-witness/verify/releases/tag/v1.0.0
