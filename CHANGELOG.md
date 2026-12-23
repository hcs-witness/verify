# Changelog

Toutes les modifications notables de ce projet sont consignées ici.
Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/)
et le projet respecte [Semantic Versioning](https://semver.org/lang/fr/).

## [2.6.3] - 2026-12-23

La version 2.6.2 n’a jamais été publiée : son tag a été posé par erreur sur le code de la 2.6.1. La 2.6.3 contient ce qui était prévu pour la 2.6.2.

Correctifs de sécurité du second regard indépendant sur l'inscription de l'attestation BrowserGuard (étape 5 de gateguard-platform). Aucune preuve v7 n'existe en production : les schémas v7 changent sans compatibilité à garder.

### Added

- `browserguard_presence.nonce_salt` (requis) : base64url sans padding de 32 octets aléatoires tirés par Witness (43 caractères, écriture canonique exigée). La liaison jeton ↔ approbation est recomposable hors ligne : `nonce = base64url(SHA-256(JCS(["hcs-witness-nonce-v1", approval_id, nonce_salt])))` sans padding, avec l'`approval_id` racine signé de la preuve v7. Witness dérive ce nonce pour l'approbation, l'émetteur le copie dans le claim `nonce` du jeton, et le vérificateur exige l'égalité stricte avec le nonce recomposé : un jeton émis pour une approbation ne peut pas en attester une autre, et tout sel modifié échoue. Vecteur fixe (calculé en Python indépendant, figé dans les tests) : approval_id `apr_00000000000000000000000001`, sel `t_PcJ-AQnAMWv7AITHjMTomxSR0AiXXBFAMyF7mmWAM`, JCS `["hcs-witness-nonce-v1","apr_00000000000000000000000001","t_PcJ-AQnAMWv7AITHjMTomxSR0AiXXBFAMyF7mmWAM"]`, nonce attendu `-gy8YfKVZ_xKsPehiaI07im8hDGr0syLxIfeXLYJxVc`.
- Vérification de `iss` et `aud` lus du jeton brut : `iss` doit être exactement celui de l'entrée épinglée dont la clé correspond, ou l'émetteur de production `https://api.hcs-u7.com/hv` même pour une clé auto-déclarée ; `aud` doit figurer parmi les audiences attendues — la constante de production `https://witness.hcs-u7.com` par défaut, remplaçable par l'option `expectedAudiences` du vérificateur (instances Witness autres que la publique) ou par `--audience` de la CLI.
- Le `kid` de la clé figée doit être l'empreinte RFC 7638 de la clé (`rfc7638Thumbprint` exporté) — sans quoi rien ne lie la clé à l'identifiant sous lequel elle a vérifié.
- Liste épinglée des clés HCS Presence connues (`PINNED_PRESENCE_KEYS`, `pinnedPresenceKeyFor`), chaque entrée porte `{ kid, jwk, iss }` ; correspondance sur la clé entière. Une attestation signée par une clé absente reste vérifiable mais porte l'avertissement `BROWSERGUARD_SELF_DECLARED_KEY` — dans `VerifyResult.warnings`, dans le rapport de `verifyDocument` et dans la sortie de la CLI, qu'elle vérifie ou non : jamais de VALID silencieux.
- `VerifyResult.warnings` et `VerifyOptions.expectedAudiences` (additifs) ; avertissements des preuves membres propagés dans la vérification de bundle.
- `checkActionBinding` accepte les preuves v7.
- `signedPayload` accepte `UnsignedProofV7` dans son type (omission de la 2.6.1 — le runtime était déjà générique).
- `VerifyBeforeExecuteOptions.expectedAudiences`, transmise à la vérification du document (instances Witness autres que la publique).
- `verifyBundleMembers` renvoie aussi les `warnings` des preuves membres : l'API simplifiée n'est plus un chemin de VALID silencieux.
- `assertPinnedPresenceKey` exporté : le garde à l'édition vérifie désormais chaque entrée de `PINNED_PRESENCE_KEYS` au chargement du module (kid égal à celui de la JWK et à son empreinte RFC 7638, émetteur présent).
- Option `additionalPresenceKeys` de `verifyDocument` et `verifyBeforeExecute`, et `--presence-key <fichier.json>` répétable de la CLI : clés HCS Presence reconnues en plus de la liste épinglée, au même format `{ kid, jwk, iss }` et sous les mêmes gardes (kid égal à l'empreinte RFC 7638 de la JWK, émetteur présent), pour reconnaître une clé nouvelle avant qu'une version du vérificateur l'épingle. Une entrée incohérente lève `TypeError` à l'appel ; un fichier incohérent fait échouer la CLI avant toute vérification.
- Le résultat `allow: true` de `verifyBeforeExecute` porte `warnings`, les avertissements du rapport de vérification : jamais d'ALLOW silencieux quand la preuve en porte (par exemple une clé auto-déclarée acceptée par option).
- Option `requirePresenceAttestation` (booléen strict, false par défaut, `TypeError` sinon) de `verifyDocument`, `verifyProofV7` et `verifyBeforeExecute`, et `--require-presence` de la CLI : à true, toute preuve sans bloc `browserguard_presence` est refusée avec le code `BROWSERGUARD_ATTESTATION_REQUIRED` : les preuves v7 sans bloc, et les preuves v1 à v6 qui ne peuvent pas en porter. L'exigence est transmise aux membres des bundles.

### Changed

- Le `sub` inscrit n'accepte plus que la forme `pi1_[A-Za-z0-9_-]{43}` — pseudonyme d'installation stable (lot N5 de l'émetteur) ; `pc1_` n'est plus jamais admis.
- `verifyBeforeExecute` refuse une preuve dont l'attestation BrowserGuard est signée par une clé absente de la liste épinglée (code `BROWSERGUARD_SELF_DECLARED_KEY`) : au moment d'exécuter une action, une clé auto-déclarée ne vaut rien. L'option explicite `allowSelfDeclaredPresenceKey: true` restaure le comportement d'avertissement seul. `verifyDocument` ne change pas : l'avertissement n'y est jamais une erreur.
- `PINNED_PRESENCE_KEYS`, chacune de ses entrées et chaque JWK sont gelés en profondeur au chargement du module : la liste est une constante de sécurité, toute mutation lève `TypeError`.
- `expectedAudiences` est validé à l'entrée de `verifyProofV7`, `verifyDocument` et `verifyBeforeExecute` : tableau non vide de chaînes non vides, toute autre forme lève `TypeError` (une chaîne seule en particulier, dont la correspondance de préfixe ouvrirait la porte à n'importe quelle audience la préfixant).

## [2.6.1] - 2026-12-22

La version 2.6.0 n'a jamais été publiée sur npm : son tag a été posé avant la fusion, et les tags de ce dépôt sont immuables. La 2.6.1 en reprend exactement le contenu.

### Added

- Preuve individuelle v7 : identique à v5, plus un champ optionnel
  `browserguard_presence` — attestation de présence BrowserGuard
  consommée et vérifiée par l'émetteur de preuves au moment de la
  décision, tout entier sous la signature Witness. Schémas fermés
  `proofV7Schema` et `unsignedProofV7Schema`, gardes `isProofV7` et
  `isUnsignedProofV7`, types `ProofV7` et `UnsignedProofV7`, fonction
  directe `verifyProofV7`. Prise en charge dans `verifyDocument`,
  `verifyBeforeExecute` et la CLI ; une enveloppe v6 admet des membres
  v5 et v7.
- Vérification hors ligne de l'attestation contre la clé publique JWK
  figée dans la preuve — rotation de clé couverte : la clé absente du
  JWKS public de l'émetteur n'empêche aucune vérification. Signature du
  jeton contrôlée en acceptant les deux formes de `s` (l'émetteur signe
  sans normalisation low-S) ; les signatures Witness restent strictement
  low-S. Concordance exacte des claims, cohérence en-tête/clé, forme des
  claims, aucun contrôle d'expiration ni de `iss`/`aud`. Cohérence de
  `consumed_at` dans la fenêtre du jeton élargie d'une tolérance
  explicite de 60 secondes de chaque côté
  (`BROWSERGUARD_CLOCK_TOLERANCE_SECONDS`), les deux horloges étant
  distinctes.
- Code d'erreur `BROWSERGUARD_ATTESTATION_INVALID`, accumulé avec un
  motif précis dans `reasons`.
- CLI : les faits de l'attestation affichés sont sa présence, le `kid`
  de la clé figée et `consumed_at` ; `sub` n'est jamais affiché.
- Vecteur figé `test/vectors/proof-v7-valid.json` avec sa liste de clés
  de test et la clé d'émission de test de l'attestation.

### Changed

- Rien pour les preuves v1 à v6 : leurs verdicts sont inchangés, la
  comparaison octet pour octet avec la sortie de la 2.5.0 publiée figure
  dans le rapport du lot.

## [2.5.0] - 2026-12-19

### Added

- Preuves signées ES384 (P-384, SHA-384) et ML-DSA-65 : preuve
  individuelle v5, enveloppe de lot v6, bundle `version: 2`. Vérifiées
  par `verifyDocument`, `verifyBeforeExecute`, `checkActionBinding` et la
  CLI ; fonctions directes `verifyProofV5` et `verifyProofV6`.
- Liste de clés v2 (`hcs-witness-keys-v2.json`) : `isKeysetV2`,
  `retainedKeysV2`, plafond de 1 Mio et de 64 entrées. Un algorithme
  inconnu y est ignoré et ne valide jamais rien ; une entrée ES256 ou mal
  formée invalide la liste.
- Codes `ES384_SIG_INVALID`, `ES384_HIGH_S` et `ES384_KID_UNKNOWN`.
  Valeurs `v6_envelope` et `v6_bundle` de `input_kind`.
- CLI : `--help`, et indication de la bonne liste de clés quand celle qui
  est fournie ne correspond pas au format du document.

### Changed

- Une version de document encore inconnue reste `UNSUPPORTED_VERSION` :
  `v: 5` et `v: 6` ne donnent plus ce code.

Les verdicts des formats v1 à v4 sont inchangés. Les versions 2.4.3 et
antérieures ne lisent ni les preuves v5 et v6, ni la liste v2.

## [2.4.3] - 2026-12-17

### Security

**Avis de sécurité - les versions 2.4.2 et antérieures peuvent accepter
une attestation de lot datée de façon incohérente, authentifier un
document qui n'est pas inclus dans le lot signé, laisser une attestation
valide dispenser à tort du contrôle strict d'ancrage hors période,
ignorer un membre de lot expiré avant l'émission de l'enveloppe,
surestimer la fenêtre d'exécution d'un lot v4, ou laisser des entrées
publiques de mauvais type désactiver un contrôle temporel.** Les preuves, lots et attestations émis par la plateforme
HCS Witness respectent ces cohérences ; le risque concerne les exports
modifiés en transit ou d'origine incertaine et les intégrations qui
passent des options mal typées. Tout verdict favorable obtenu par une
version antérieure dans ces cas doit être revérifié avec cette version.

Versions concernées, vérifiées dans l'historique Git et les tags :

- **1.0.0 à 2.4.2** : `verifyProof` acceptait une option `now` qui
  n'était pas une `Date` valide ; `new Date(NaN)` sautait le contrôle
  d'expiration au lieu d'échouer fermé. `verifyMerkleInclusion` ne
  contrôlait pas les types binaires de `leaf`, `root` et `path` : un
  objet non binaire mimant `Uint8Array` pouvait être accepté au lieu de
  produire `false`.
- **2.0.0 à 2.4.2** : la chaîne des membres v4 ne rejetait pas un
  membre dont `expires_at` était strictement antérieur à `issued_at` de
  l'enveloppe, et `verifyBundleMembers` ne classait pas proprement un
  argument `members` qui n'était pas un tableau.
- **2.1.0 à 2.4.2** : `verifyBeforeExecute` ne levait pas la `TypeError`
  uniforme pour `now` : une `Date` invalide produisait un message différent
  et une valeur non-`Date` une erreur accidentelle de type.
- **2.2.0 à 2.4.2** : `execution_window` ne prenait pas en compte les
  expirations des membres vérifiés d'un lot v4 ; la fenêtre rapportée
  pouvait rester ouverte jusqu'à l'expiration de l'enveloppe alors
  qu'un membre nécessaire expirait plus tôt.
- **2.3.0 à 2.4.2** : une attestation de lot antérieure de plus de 60
  secondes à la date signée du document n'était pas rejetée ; en mode
  strict et hors période, une attestation valide court-circuitait le
  contrôle d'ancrage OTS confirmé, d'en-tête de bloc, d'origine et de
  cohérence des dates ; aucun avertissement ne signalait une attestation
  créée plus de `graceMs` après la date signée ; `verifyBatchSignature`
  acceptait un `now` invalide, une liste `attestations` non tableau et
  des durées non finies ou négatives (`NaN` rendait le classement des
  délais de grâce et des tolérances arbitraire) ; la racine attestée
  était comparée à `anchor.merkle_root` sans vérifier que le document
  lui-même était une feuille incluse dans cet arbre, donc un document
  réécrit conservant l'ancre d'un vrai lot obtenait
  `batch_signature.status: "verified"` ; `inSigningPeriod` acceptait des
  entrées non tableau ou non finies ; `checkBatchAttestation` pouvait
  propager une erreur de type pour une clé publique non binaire au lieu
  de la classer. La présence du défaut d'inclusion en 2.3.0 a été
  vérifiée dans le tag `v2.3.0` : la comparaison de racine existait déjà
  sans contrôle d'inclusion du document.

Corrections :

- inclusion du document dans le lot attesté : une attestation ne peut
  plus rendre `verified` sur la seule égalité des racines. Juste après
  ce contrôle et avant la vérification SLH-DSA, le document doit être
  une feuille effectivement incluse dans l'arbre
  (`verifyAnchor(document).inclusion === true`). Sinon le statut est
  `invalid` dans tous les modes, avec `BATCH_SIG_INVALID` et le détail
  `document_not_in_batch`. Une ancre `pending` dont l'inclusion est vraie
  reste éligible à `verified` : c'est l'inclusion, pas la confirmation
  OTS, qui est exigée ici. La règle vaut en appel direct, dans
  `verifyDocument`, pour les membres v4 et dans l'affichage CLI, où la
  ligne de lot ne peut plus être présentée comme authentifiée quand
  l'inclusion est fausse ;
- cohérence des dates de lot : la constante exportée et documentée
  `ATTESTATION_PREDATES_DOCUMENT_TOLERANCE_MS` vaut 60 000 ms. Une
  attestation dont `created_at` précède le `issued_at` signé du document
  de plus de cette tolérance est invalide dans tous les modes, avec
  `BATCH_SIG_INVALID` et le détail `attestation_predates_document` ;
  exactement 60 secondes d'antériorité restent acceptées. Un
  `created_at` postérieur de plus de `graceMs` ajoute l'avertissement
  non invalidant `BATCH_SIG_LATE` dans tous les modes. La règle est
  appliquée au document principal et à chaque membre vérifié d'un lot
  v4 ;
- mode strict hors période : une attestation valide conserve le statut
  `verified` pour la signature de lot, mais ne dispense plus du contrôle
  strict d'ancrage prévu par ADR 0078 D9.3. Les erreurs d'ancrage OTS,
  d'en-tête de bloc, d'origine ou de cohérence temporelle sont remontées
  en plus. Hors strict, le cas légitime hors période reste `verified`
  sans erreur ; une attestation invalide reste `invalid` partout ;
- membres v4 : `MEMBER_EXPIRED_AT_ENVELOPE` invalide un membre dont
  `expires_at` est strictement antérieur à `issued_at` de l'enveloppe,
  avec ou sans `now`. L'égalité est acceptée. Un `issued_at` absent ou
  illisible sur l'enveloppe échoue fermé avec la même erreur, jamais en
  ignorant le contrôle ;
- fenêtre d'exécution v4 : pour un lot dont les membres sont vérifiés,
  `execution_window.closes_at` est la plus petite date réelle entre
  `expires_at` de l'enveloppe et de chaque membre, et `state` est calculé
  sur cette valeur. Une date illisible n'ouvre jamais la fenêtre. La
  vérification d'une enveloppe seule reste inchangée ;
- entrées publiques : `verifyProof`, `verifyProofV4`,
  `verifyBundleMembers`, `verifyBundleMembersDetailed`,
  `verifyBatchSignature`, `verifyBeforeExecute` et `verifyDocument`
  rejettent un `now` fourni qui n'est pas une `Date` valide par la même
  `TypeError` `<fonction>: now must be a valid Date`. `members` non
  tableau rend `valid: false` avec exactement `MEMBER_COUNT_MISMATCH`,
  sans exception. `attestations` non tableau est une `TypeError` claire.
  `graceMs`, `otsPastToleranceMs`, `otsFutureToleranceMs` et
  `batchSigGraceMs` doivent être des nombres finis et positifs ou nuls ;
  `NaN` ne désactive plus jamais une règle ;
- autres cas du même type trouvés pendant l'inventaire :
  `inSigningPeriod` exige un tableau de périodes et un instant fini,
  `checkBatchAttestation` classe `key_malformed` une clé publique qui
  n'est pas un `Uint8Array` de 48 octets au lieu de propager une erreur
  de type, et `verifyMerkleInclusion` rend `false` pour `leaf`, `root`,
  `path` ou un élément de `path` qui n'est pas un `Uint8Array` ;
- identité d'organisation : aucune règle ne change. La comparaison du
  seul pseudonyme est voulue parce qu'il dérive déjà du type de sujet et
  de l'émetteur côté plateforme ; comparer tout le triplet serait moins
  strict. Un commentaire et des tests verrouillent ce choix ;
- le test permanent de déformation couvre maintenant aussi les dates
  `issued_at`/`expires_at` de l'enveloppe et des membres, y compris un
  lot v4 valide dont la fenêtre membre diffère de celle de l'enveloppe.

### Non-régression

Toutes les preuves, lots et vecteurs valides existants gardent leur
verdict. Aucune dépendance n'est ajoutée, supprimée ou modifiée. Les
nouveaux codes documentés sont l'erreur `MEMBER_EXPIRED_AT_ENVELOPE` et
l'avertissement `BATCH_SIG_LATE`.

## [2.4.2] - 2026-12-16

### Security

**Avis de sécurité - les versions 2.4.1 et antérieures peuvent être
bloquées par un ancrage ou un lot hostile, voire terminer en erreur
interne, ou laisser passer des incohérences de lot v4 et des formes non
canoniques.** Les preuves et exports émis par la plateforme HCS Witness
respectent les formes canoniques et la cohérence lot/membres ; le
risque concerne les documents, paramètres, attestations ou en-têtes
modifiés en transit ou d'origine incertaine. Tout verdict `VALID`
obtenu par une version antérieure sur de tels fichiers doit être
revérifié avec cette version.

Versions concernées, vérifiées dans l'historique Git et les tags :

- **1.0.0 à 2.4.1** : quand `anchor.leaf_count` était absent, la
  recherche exhaustive de la taille du lot dépendait de la longueur du
  chemin lu dans le fichier ; avant 2.0.0 cette longueur n'était pas
  bornée, puis la borne de profondeur 24 laissait jusqu'à environ 2^24
  appels à `verifyMerkleInclusion`. `anchor.ots` était décodé par le
  base64 permissif de Node ; `--now` utilisait `Date.parse`, qui
  normalise des dates impossibles et accepte des formes hors RFC3339
  UTC strict.
- **1.1.0 à 2.4.1** : `--expected-keyset-sha256` n'était pas contraint
  à 64 hexadécimaux minuscules avant comparaison.
- **2.0.0 à 2.4.1** : la chaîne des membres v4 ne contrôlait pas
  l'égalité du tenant membre/enveloppe, ni celle de
  `member.approval_id` avec `approvals[i].approval_id`, ni la cohérence
  entre la décision signée de l'enveloppe et les décisions des membres ;
  `verifyDocument` ne séparait pas clairement les options `now` et
  `binding` malformées des verdicts de preuve. Les tableaux `members`
  et `approvals` n'étaient pas bornés avant les vérifications de
  liaison : un lot hostile déclenchait des empreintes, signatures et
  lectures d'ancres proportionnelles à sa taille, puis
  `errors.push(...chain.errors)` pouvait lever une `RangeError` ; les
  codes d'erreur agrégés pouvaient aussi être dupliqués.
- **2.2.0 à 2.4.1** : l'option `--expected-keyset-sha256` de
  `verify-report` acceptait des valeurs qui n'étaient pas 64
  hexadécimaux minuscules.
- **2.3.0 à 2.4.1** : `--expected-anchor-keyset-sha256` n'était pas
  contraint à 64 hexadécimaux minuscules ; le bit de signe compact
  nBits n'était pas traité comme une cible nulle ; une clé publique
  SLH-DSA de mauvaise longueur pouvait lever une exception dans
  `checkBatchAttestation` au lieu de produire un verdict invalide ;
  `verifyDocument` ne rejetait pas par une `TypeError` claire une option
  `attestations` qui n'était pas un tableau.
- **2.4.1** : un membre ou une entrée `approvals` qui n'était pas un
  objet (`null`, tableau, texte ou nombre) pouvait faire échapper la
  `TypeError` de `proofFingerprint` à `verifyBundleMembers`, donc une
  erreur interne au lieu d'un rejet `INVALID`. Ce défaut a été introduit
  en 2.4.1 avec le rejet typé des entrées non objets de
  `proofFingerprint`.

Corrections :

- ancien ancrage sans `leaf_count` : la taille représentative de
  l'arbre RFC 6962 est dérivée directement de `(leaf_index,
path.length)` selon la forme unique de l'arbre, sans décalage 32
  bits, puis une seule inclusion Merkle est vérifiée. `z < 0`, une
  taille dérivée supérieure à `MAX_LEAF_COUNT` ou une incohérence
  rendent l'ancre invalide. Les tests couvrent tous les arbres de 1 à
  300 feuilles et tous les index ; un chemin hostile de 24 éléments est
  refusé en moins d'une seconde ;
- inventaire des autres boucles contrôlées par le fichier :
  `splitK`/la récursion Merkle dépendent de `leaf_count` mais restent
  logarithmiques et bornés par `MAX_LEAF_COUNT` ; la dérivation
  parcourt les bits de `leaf_index`/`path.length`, tous deux bornés à
  24 ; le parseur OpenTimestamps suit des fourches et opérations lues
  dans le fichier mais est borné par 64 Kio, 256 niveaux, 8192
  nœuds, des varints de 9 octets et des messages de 4096 octets ; les
  parcours JSON/JCS, membres, clés et attestations sont proportionnels
  au nombre d'éléments réellement fournis, plafonné côté CLI par la
  lecture stricte de 16 Mi caractères. Aucune autre boucle n'itère
  jusqu'à une valeur numérique non bornée lue dans le fichier ;
- cohérence v4 : `MEMBER_TENANT_MISMATCH` si un tenant membre diffère
  de l'enveloppe, `MEMBER_APPROVAL_MISMATCH` si l'identifiant
  d'approbation du membre diffère de l'entrée signée de l'enveloppe,
  `MEMBER_DECISION_MISMATCH` si une enveloppe approuvée n'a pas que des
  membres approuvés ou si une enveloppe refusée n'a aucun membre
  refusé. Un champ enveloppe absent est un échec, jamais un contrôle
  ignoré. Ces erreurs sont des erreurs d'authenticité. Quatre nouveaux
  vecteurs invalides, réellement signés par des clés de test, sont
  ajoutés au manifeste v4 ; les vecteurs valides gardent leur verdict ;
- `verifyBundleMembers` exige désormais `tenant_id`, `decision` et
  `approval_id` dans la relation enveloppe/membres, comme documenté
  dans le README ;
- membres et entrées non objets : la liaison v4 les traite comme des
  valeurs invalides (`INVALID` ou les erreurs de chaîne existantes),
  sans laisser échapper de `TypeError` ;
- taille des lots : `members` et `approvals` sont bornés à cinq
  éléments (`MAX_BUNDLE_MEMBERS`). `verifyDocument` refuse un dépassement
  immédiatement avec `SCHEMA_INVALID` et `MEMBER_COUNT_MISMATCH`, avant
  toute signature, empreinte de membre, lecture d'ancre ou signature de
  lot ; `verifyBundleMembers` applique la même borne avant toute
  vérification de chaîne ;
- accumulation des erreurs : les derniers `push(...liste)` dont la
  longueur venait du fichier sont remplacés par des boucles dans
  `document.ts` et `ots.ts`, et chaque code n'apparaît plus qu'une fois
  dans les tableaux `errors` des vérifications de preuves, d'enveloppes
  et de lots ;
- test permanent de déformation : une graine fixe produit 20 000
  documents, répartis en huit shards déterministes pour rester
  parallélisable sous couverture, à partir des vecteurs v1, v2, v3,
  enveloppes v4 et bundles (1 à 4 remplacements, suppressions,
  duplications ou déplacements, ajouts et changements de type chacun ;
  clés déformées environ une
  fois sur six). Le test exige l'absence d'exception, interdit `VALID`
  et `INCONCLUSIVE` quand le contenu signé diffère de l'original, et
  contrôle que chaque document hostile est traité en moins de deux
  secondes ;
- `anchor.ots` exige le base64 standard canonique : alphabet exact,
  longueur multiple de quatre, remplissage terminal seul et bits de fin
  nuls. Les preuves ancrées des vecteurs existants passent encore ;
- `--now` utilise le contrôle strict partagé des dates RFC3339 UTC ;
  `--expected-keyset-sha256` et `--expected-anchor-keyset-sha256`
  exigent exactement 64 hexadécimaux minuscules, dans le CLI principal
  et, pour l'option homonyme, dans `verify-report` ;
- `targetFromBits` traite le bit de signe compact `0x00800000` comme
  une cible nulle, donc un en-tête impossible à accepter ;
- `checkBatchAttestation` renvoie le verdict `key_malformed` pour une
  clé SLH-DSA de mauvaise longueur au lieu de lever une exception ;
  `verifyBatchSignature` classe ce cas `slh_key_malformed` ;
  `verifyDocument` lève une `TypeError` claire pour `now` invalide,
  `attestations` non tableau ou `binding` mal formé.

### Non-régression

Toutes les preuves et tous les vecteurs valides gardent leur verdict.
L'option `--max-age` est inchangée : elle reste un filtre sans état de
fraîcheur de niveau supérieur, sans anti-rejeu, comme documenté. Les
lots v4 dont les membres sont authentiques mais incohérents avec
l'enveloppe peuvent maintenant recevoir les nouveaux codes précis en
plus des codes historiques.

## [2.4.1] - 2026-12-16

### Security

**Avis de sécurité - les versions 2.4.0 et antérieures peuvent être
manipulées par des entrées hostiles ou accepter des formes non
canoniques.** Les preuves et exports émis par la plateforme HCS Witness
respectent les formes canoniques et des dates réelles ; le risque
concerne les documents, clés, attestations, rapports ou paramètres
modifiés en transit ou d'origine incertaine. Tout verdict `VALID`
obtenu par une version antérieure sur de tels fichiers doit être
revérifié avec cette version.

Versions concernées, vérifiées dans l'historique Git et les tags :

- **1.0.0 à 2.4.0** : injection de contrôles de terminal par la sortie
  texte de la commande principale ; dates RFC3339 seulement syntaxiques,
  avec les `NaN` de `Date.parse` acceptés comme absence de borne dans
  les preuves et fenêtres de clés ; bits de fin non nuls acceptés en
  base64url ; champs obligatoires hérités du prototype acceptés ;
  bloc `presence` malformé capable de produire une erreur interne du CLI.
- **2.0.0 à 2.4.0** : valeur de signature v4 non contrainte au format
  base64url ; `proofFingerprint` acceptait `null`, les tableaux et les
  scalaires au lieu de refuser une entrée qui n'est pas un objet.
- **2.2.0 à 2.4.0** : `execution_window.closes_at` copiait une date
  indatable ou hostile au lieu de la masquer ; la sortie
  `verify-report` n'était pas couverte par une écriture terminal
  systématiquement échappée ; les fenêtres de clés des rapports
  PresenceBench acceptaient un `not_after` indatable ; les lignes
  d'ancrage des rapports PresenceBench ne signalaient pas l'absence
  d'authentification par signature de lot.
- **2.3.0 à 2.4.0** : dates indatables dans les attestations de lot,
  clés d'ancrage et périodes de signature ; clé publique
  SLH-DSA-SHA2-192s de mauvaise longueur acceptée ; objet
  `--block-header` sans validation hexadécimale stricte ; `batch_id` et
  lignes d'ancrage affichés sans mention d'authentification tant que la
  signature de lot n'était pas `verified`.
- **2.4.0** : un fichier refusé avec `DUPLICATE_MEMBER` gardait
  `authentic: true` dans le rapport machine et `authenticity: authentic`
  dans la sortie texte ; la relecture de secours après doublon utilisait
  `JSON.parse`, contournait la borne de 128 niveaux et pouvait finir en
  erreur interne ; l'état `confirming` marquait à tort `decision:` et
  `action:` comme non authentifiés alors que leurs signatures étaient
  vérifiées. Le défaut d'ambiguïté JSON lui-même concernait les versions
  antérieures et a été corrigé en 2.4.0 ; les présents correctifs
  concernent la borne de relecture et l'honnêteté de l'affichage.

Corrections :

- toute la sortie des deux CLI passe par une fonction d'écriture
  unique : lignes texte échappées par `escapeDisplay`, sortie JSON
  sérialisée puis débarrassée des caractères Cc/Cf/Zl/Zp/Cs bruts ; il
  ne reste aucun `process.stdout.write` direct dans `cli.ts` ni dans
  `presencebench/report-cli.ts` ;
- `execution_window.closes_at` vaut `null` quand `expires_at` n'est pas
  une date RFC3339 UTC réelle ;
- validation stricte partagée des dates RFC3339 UTC : mois 01-12, jour
  réel du mois avec années bissextiles, heure 00-23, minute et seconde
  00-59 ; une date impossible est rejetée avec les codes existants du
  document concerné (`SCHEMA_INVALID`, `KEYSET_INVALID` ou
  `ANCHOR_KEYS_INVALID`), et les contrôles de fenêtre refusent
  désormais tout `NaN` au lieu de l'assimiler à une absence de borne ;
- décodage base64url canonique : les bits de fin non nuls sont refusés,
  ce qui supprime les encodages multiples d'une même signature ou clé ;
  la valeur de signature v4 est contrainte au charset base64url ;
- les champs obligatoires du validateur de schéma interne exigent une
  propriété propre (`Object.hasOwn`) ;
- entrées malformées sans erreur interne : bloc `presence` affiché
  seulement si le schéma est valide, demi-paires UTF-16 isolées rejetées
  dans les clés, clés d'ancrage et attestations, clé publique SLH-DSA
  strictement de 48 octets, `--attestations` exigé en tableau,
  `--context` en objet, objet `--block-header` limité à 160 caractères
  hexadécimaux, et `proofFingerprint` lève `TypeError` pour `null`, un
  tableau ou une valeur simple ;
- affichage honnête : `DUPLICATE_MEMBER` force `authentic: false` et
  `authenticity: not_authentic` ; les lignes `batch_id` et `anchor`
  portent `(not authenticated)` tant que `batch_signature.status` n'est
  pas `verified` - toujours pour les rapports PresenceBench, qui n'ont
  pas de signature de lot ;
- la relecture nécessaire à un rapport riche après `DUPLICATE_MEMBER`
  n'utilise plus `JSON.parse` : un parcours itératif applique la même
  borne de 128 niveaux, refuse proprement les entrées trop profondes et
  ne peut plus transformer cette relecture en erreur interne ;
- quand la seule réserve d'authenticité est `ANCHOR_UNCONFIRMED`
  (`authenticity: confirming`), `decision:` et `action:` ne portent plus
  `(not authenticated)`, car les signatures ES256 et ML-DSA-65 sont
  vérifiées ; la sortie ajoute la ligne exacte
  `note: signatures verified, public timestamp not confirmed yet`.
  La mention `(not authenticated)` reste attachée aux erreurs de
  signature, de schéma, de clé et à `DUPLICATE_MEMBER`.

### Non-régression

Toutes les preuves et tous les vecteurs valides gardent leur verdict ;
la suite complète passe avec les vecteurs v1 à v4, bundles, attestations
et rapports PresenceBench. L'option `--max-age` est inchangée : elle
reste un filtre sans état de fraîcheur de niveau supérieur, sans
anti-rejeu, comme documenté. Les documents structurellement invalides
peuvent maintenant être refusés plus tôt avec le code de validation du
format concerné.

## [2.4.0] - 2026-12-16

### Sécurité

**Avis de sécurité — les versions antérieures acceptent les documents
JSON portant des noms de membres en double.** Le CLI lisait les fichiers
par `JSON.parse`, qui accepte les doublons et garde silencieusement la
dernière occurrence. Un faux membre placé avant le vrai — par exemple
`"decision": "denied"` inséré avant le `"decision": "approved"`
authentique — était donc invisible pour la vérification : le document
pouvait obtenir le verdict `VALID` alors que sa forme est ambiguë et
qu'un lecteur strict lui aurait donné un sens différent. Le RFC 8785,
sur lequel reposent toutes les signatures vérifiées par cette
bibliothèque, impose I-JSON (RFC 7493) et donc l'unicité des noms de
membres. **Tout verdict `VALID` produit par une version antérieure sur
un document lu depuis un fichier doit être revérifié avec cette
version.** Les preuves et exports émis par la plateforme HCS Witness
ne produisent jamais de doublons ; le risque concerne les documents
modifiés en transit ou les fichiers d'origine incertaine.

**Le même avis couvre deux autres défauts corrigés dans cette
version.** Un jeu de clés portant deux entrées de même `kid` était
accepté : la recherche prenait la première entrée et une clé
« retired » placée après restait invisible — le jeu est désormais
rejeté (`KEYSET_INVALID` / `ANCHOR_KEYS_INVALID`) dans les trois
formats (clés de preuve, clés d'ancrage, clés de rapports
PresenceBench). Et la sortie texte affichait bruts les caractères de
format Unicode — inversion de sens, isolats, espaces sans largeur —
permettant à un document hostile de manipuler ce que le terminal
présente comme verdict ; toute valeur affichée passe désormais par
`escapeDisplay` (catégories Cc, Cf, Zl, Zp, Cs).

Corrections :

- lecture stricte `parseStrictJson` exportée : même grammaire et même
  valeur que `JSON.parse`, mais tout nom de membre en double dans un
  même objet — comparé **après** décodage des échappements
  (`"dec\u0069sion"` entre en collision avec `"decision"`) — lève
  `DuplicateMemberError` ; `"__proto__"` est construit en propriété
  propre, jamais écrit dans le prototype ; profondeur bornée à 128
  niveaux (`TOO_DEEP`) et taille bornée à 16 Mi caractères (`TOO_LARGE`,
  constante `STRICT_JSON_MAX_INPUT_CHARS`) ;
- le CLI applique cette lecture à **tous** les fichiers qu'il charge —
  preuve ou bundle, clés, clés d'ancrage, attestations, contexte,
  en-tête de bloc, jeux de clés de comparaison et rapports
  PresenceBench : tout doublon rend le verdict `INVALID` avec le code
  `DUPLICATE_MEMBER`, quel que soit le contenu survivant ;
- la bibliothèque reçoit un objet déjà lu et ne peut pas détecter les
  doublons à elle seule : il est documenté que l'appelant DOIT utiliser
  `parseStrictJson` (voir README, « Strict JSON reading »).

### Ajouté

- La sortie texte affiche les valeurs effectivement vérifiées :
  `decision:` et `action:` figurent désormais sous `proof_id:` — le
  verdict `VALID` dit ce qu'il a validé. Les caractères de contrôle
  éventuels y sont échappés (`\n`, `\u00XX`) et ne peuvent ni casser
  les lignes ni manipuler le terminal.
- `parseStrictJson`, `StrictJsonError`, `DuplicateMemberError`,
  `escapeDisplay` et les constantes `STRICT_JSON_MAX_DEPTH` /
  `STRICT_JSON_MAX_INPUT_CHARS` sont exportés.
- Unicité des `kid` imposée dans `isKeyset`, `isAnchorKeyset` et
  `isPresenceBenchKeyset` (helper `hasDuplicateKid` exporté) — les jeux
  publiés réels, sans doublon, passent inchangés.
- Quand l'authenticité affichée n'est pas « authentic », les lignes
  `decision:` et `action:` portent la mention « (not authenticated) ».
- Un fichier portant un doublon suivi d'une malformation est refusé
  proprement en erreur d'usage — jamais d'« internal error ».
- Une demi-paire de substitution isolée dans un document v4 rend le
  verdict `INVALID` (`SCHEMA_INVALID`) au lieu de lever une erreur
  interne — le rejet est au point unique de la canonisation JCS
  (RFC 8785 n'opère que sur des scalaires Unicode), ce qui couvre
  toutes les versions de documents et les rapports.

### Non-régression

Tous les vecteurs existants donnent le même verdict qu'en 2.3.0 —
aucun document valide ne contient de doublon par construction.

## [2.3.0] - 2026-12-15

Vérification des attestations de lot SLH-DSA-SHA2-192s (ADR 0078 de la
plateforme) : troisième signature, fondée uniquement sur le hachage,
des racines Merkle des lots d'ancrage. Strictement additif — les
preuves v1 à v4, les verdicts, codes et champs historiques sont
inchangés ; sans les nouvelles options, le rapport est identique à
l'existant.

### Ajouté

- Attestation de lot détachée et versionnée
  `hcs-witness-batch-attestation/v1` : schéma fermé, contenu signé JCS
  `{format, batch_id, merkle_root, created_at}` (sans `leaf_count`,
  volume inter-tenants), contexte FIPS 205 `gateguard:anchor:v1`,
  vérification de la signature SLH-DSA-SHA2-192s, cohérence
  `batch_id`/racine avec l'ancre de la preuve, inclusion Merkle
  recalculée. Vecteurs officiels NIST ACVP SLH-DSA sigVer dans les
  tests.
- Jeu de clés d'ancrage séparé `hcs-witness-anchor-keys/v1`, publié
  hors du document de clés de preuves — un ajout à celui-ci casserait
  les versions figées du vérificateur. Porte les clés publiques et les
  périodes de signature `{start, end}`.
- Politique de mode strict : attestation exigée pour toute preuve scellée
  dans une période de signature et plus vieille que le délai de grâce
  (24 h par défaut) ; échec `BATCH_SIG_REQUIRED` pour les preuves sans
  ancre ; règle anti-antidatage `OTS_INCOHERENT` pour les preuves hors
  période (ancrage OTS confirmé dans un bloc Bitcoin cohérent avec la
  date signée, tolérances −2 h/+72 h paramétrables — le nTime de
  l'en-tête de bloc est la seule source de temps ; aucune conversion
  hauteur → instant, la hauteur lue dans le .ots étant déclarative).
- Confiance des clés : origine toujours déclarée dans le rapport
  (épinglées, publication, instantané d'export) ; l'instantané n'est
  pas une racine de confiance — le mode strict exige des clés épinglées
  ou comparées à une copie indépendante (`KEY_ORIGIN_INSUFFICIENT`,
  `KEY_COMPARISON_MISMATCH`, épinglage `ANCHOR_KEYS_PIN_MISMATCH`).
- En-tête de bloc Bitcoin exigé en mode strict pour la règle
  anti-antidatage (D9 amendée) : la hauteur lue dans le .ots est
  déclarative — la racine Merkle de l'en-tête doit être le message
  attesté du .ots et son nTime est la seule source de temps retenue.
  Preuve de travail vérifiée (double SHA-256 sous la cible compacte
  nBits, difficulté plancher documentée — quart de la difficulté du
  bloc mainnet 912095, cible de référence multipliée par quatre, pour
  ne pas refuser les en-têtes réels postérieurs à une baisse de
  difficulté)
  car un en-tête à racine et heure choisies est falsifiable à coût nul
  sans elle : `BLOCK_HEADER_INVALID`. Origine indépendante du dossier
  exigée en strict : `BLOCK_HEADER_ORIGIN_INSUFFICIENT`. Test positif
  sur le `.ots` réel `gdp2q25-2nd.pdf.ots` et le vrai en-tête du bloc 912095. En-tête absent : échec explicite `BLOCK_HEADER_REQUIRED` en
  strict, avertissement `BLOCK_HEADER_ABSENT` sinon ; engagement
  divergent : `BLOCK_HEADER_MISMATCH` ; origine de l'en-tête déclarée
  au rapport comme pour les clés. CLI : `--block-header`,
  `--block-header-origin`.
- Rendu honnêt des versions futures inconnues : `UNSUPPORTED_VERSION`
  est rendu « version trop récente, mettre à jour le vérificateur » —
  jamais comme une preuve fabriquée.
- CLI : `--attestations`, `--anchor-keys`, `--strict`, `--grace-hours`,
  `--expected-anchor-keyset-sha256`, `--compare-keys`,
  `--compare-anchor-keys`, `--key-origin`, `--anchor-key-origin`.
  Rapport : champs additifs `batch_signature`, `keys`, `warnings`.
  Avertissement `BATCH_SIG_OVERDUE` hors mode strict au-delà du délai
  de grâce.

## [2.2.0] - 2026-12-10

Version additive 2.2.0 : authenticité et fenêtre d'exécution (ADR 0073),
puis vérification hors ligne des rapports de banc
`presencebench:report:v1`. Les verdicts, codes, champs historiques et
vecteurs figés de 2.1.0 sont inchangés.

### Ajouté

- Vérification hors ligne des rapports de banc
  `presencebench:report:v1` du laboratoire PresenceBench, selon le
  contrat versé dans `docs/contracts/report-v1/` : schéma fermé du
  document, jeu de clés conforme au schéma publié, fenêtres de validité
  des clés à `issued_at`, octets signés JCS recalculés sans `sig` ni
  `anchor`, double signature ES256 (64 octets, low-S) et ML-DSA-65
  (3309 octets, contexte `presencebench:report:v1`), puis vérification
  de l'ancrage de la section 7.4 du contrat (forme v1 `leaf_index` 0 et
  `path` vide, racine égale à la feuille recalculée, condensé du fichier
  `.ots` séparé). Codes normatifs de la section 4 du contrat uniquement.
- API publique `verifyReport`, `isPresenceBenchReport`,
  `isPresenceBenchKeyset`, `reportSignedPayload`, les constantes
  `REPORT_TYPE_V1` et `REPORT_ML_DSA_CONTEXT`, les schémas versés
  `presenceBenchReportSchema` et `presenceBenchKeysetSchema`, le jeu de
  clés de production embarqué `presenceBenchProductionKeyset` et les
  types TypeScript complets du document (`PresenceBenchReport` et ses
  interfaces internes, générés depuis le schéma publié).
- Sous-commande CLI `verify-report` : fichier de rapport en entrée, jeu
  de clés de production embarqué par défaut, `--keys` pour un autre jeu,
  `--ots` pour la preuve OpenTimestamps séparée,
  `--require-confirmed-anchor`, `--expected-keyset-sha256` et `--json`,
  avec les mêmes codes de sortie que la commande principale. Une ancre
  invalide est rapportée sans rejeter le rapport signé (l'ancre est hors
  contenu signé et facultative dans cette version) ; une ancre en
  attente rend le verdict `INCONCLUSIVE` avec `ANCHOR_UNCONFIRMED`.
- Vecteurs du laboratoire versés dans `test/vectors/report-v1/` avec
  leur manifeste : chaque vecteur est vérifié contre le verdict et les
  codes exacts attendus, et indépendamment contre le schéma publié avec
  ajv en test. Le contexte receveur de test (`receiver-context.json`),
  marqué TEST ONLY, reste hors du paquet publié.
- L'évaluateur JSON Schema interne couvre désormais `minItems`
  (construction utilisée par le schéma du rapport) ; aucun schéma de
  preuve Witness n'en dépend.

- Rapport de vérification : champs additifs `authentic` et

- Rapport de vérification : champs additifs `authentic` et
  `execution_window` (`state: "open" | "closed"`, `closes_at`). Une
  expiration ne modifie jamais l'authenticité ; `PROOF_EXPIRED` reste
  dans `errors` pour compatibilité mais est classé comme fermeture de la
  fenêtre d'exécution.
- Types publics `ExecutionWindowStatus` et
  `VerificationExecutionWindow`.
- Sortie humaine de la CLI : état d'authenticité (`authentic`,
  `confirming`, `not_authentic`) et état de la fenêtre d'exécution. La
  sortie JSON contient les nouveaux champs ; les codes de sortie sont
  inchangés.
- Tests dédiés aux trois états, aux catégories signature, clé inconnue,
  contenu modifié et liaison de l'action, aux fenêtres ouvertes et
  closes, aux membres de bundle expirés, ainsi qu'une matrice de
  non-régression comparant tous les champs 2.1.0 à une empreinte
  produite avant ce lot.
- Test documentant que `verifyBeforeExecute` reste inchangé : une
  preuve authentique dont la fenêtre est close est refusée avec
  `PROOF_EXPIRED` avant toute réservation anti-rejeu.

### Modifié

- `SECURITY.md` est désormais en anglais, annonce la prise en charge de
  la ligne 2.x et conserve le processus de signalement existant.
- README : sémantique d'`authentic` et d'`execution_window`, exemple de
  sortie, distinction entre verdict historique et fenêtre évaluée à
  l'horloge quand `now` n'est pas fourni.

## [2.1.0] - 2026-12-02

Version additive 2.1.0 du lot Agents A1 (ADR 0065). Les verdicts de
`verifyDocument`, `verifyBundle` et des vérificateurs existants sont
inchangés ; les vecteurs figés v1-v4 existants sont inchangés.

### Ajouté

- API publique `verifyBeforeExecute` pour autoriser une exécution :
  décision `approved` exigée, tenant contrôlé au niveau supérieur et
  dans chaque membre, liaison action/contexte/texte obligatoire,
  ancienneté bornée par `maxAgeSeconds`, refus d'une émission dans le
  futur au-delà du décalage toléré, quorum de l'exécutant, refus de
  toute enveloppe v4 seule, contrôle optionnel
  `requireOrgIdentity`, puis consommation anti-rejeu atomique en
  dernier.
- Interface `ReplayGuard.consumeOnce(keys, retainUntil)`, sans mémoire
  de rejeu fournie par le paquet : l'appelant doit réserver toutes les
  clés en une seule opération tout ou rien. `retainUntil` vaut
  `min(expires_at, issued_at + maxAgeSeconds)`. Un conflit donne
  `ALREADY_USED` ; une erreur de la mémoire donne `REPLAY_GUARD_ERROR`.
- Codes d'autorisation `NOT_APPROVED`, `TENANT_MISMATCH`,
  `QUORUM_NOT_MET`, `ENVELOPE_ONLY`, `MEMBER_NOT_APPROVED`,
  `ORG_IDENTITY_REQUIRED`, `PROOF_TOO_OLD`, `ISSUED_IN_FUTURE`,
  `ALREADY_USED` et `REPLAY_GUARD_ERROR`, en plus des codes de
  vérification repris tels quels.
- Les attentes de liaison `context` et `displayText` acceptent soit la
  valeur en clair (calcul identique à `checkActionBinding`), soit une
  empreinte `{ sha256: "<64 hex minuscules>" }`.
- Types publics `GateCode`, `ReplayGuard`,
  `VerifyBeforeExecuteExpect`, `VerifyBeforeExecuteOptions`,
  `VerifyBeforeExecuteResult` et `Sha256Reference`.
- Options CLI sans état `--tenant`, `--require-approved` et
  `--max-age`. Elles peuvent rendre le verdict `INVALID` avec les codes
  correspondants, mais ne constituent pas une autorisation d'exécution :
  la CLI reste sans anti-rejeu et sans contrôle de quorum complet.
- Tests de `verifyBeforeExecute` produits avec le signataire de test
  du dépôt : preuves et bundles signés dynamiquement, cas positifs,
  tenant étranger, refus, rejeu, enveloppe seule, ancienneté, futur,
  erreur du garde, membre seul, membre d'un autre tenant, membre refusé,
  liaison différente, ordre d'appel de `consumeOnce` et réservation en
  un seul appel.

### Modifié

- `release.yml` exécute les mêmes contrôles que la CI
  (`format:check`, `lint`, `typecheck`, `knip`, `build`, `test:cov`,
  `npm audit --omit=dev --audit-level=high`, `npm pack --dry-run`),
  vérifie que le commit tagué est un ancêtre de `main`, utilise npm
  11.5.1 en version exacte pour trusted publishing et conserve la
  provenance Sigstore.
- README : section « Autoriser une exécution », avertissement explicite
  sur `verifyDocument` seul et exemple complet de `ReplayGuard`
  PostgreSQL transactionnel (`INSERT … ON CONFLICT DO NOTHING`), sans
  nouvelle dépendance.

### Points tranchés en A1

- `clockSkewSeconds` vaut 60 secondes par défaut et est borné à 300.
- `maxAgeSeconds` doit être positif et au plus 3600 secondes.
- `requiredApprovals: 1` exige une preuve individuelle v1-v3 ;
  `requiredApprovals` de 2 à 5 exige un bundle v4 complet dont le seuil
  signé et le nombre de membres approuvés distincts atteignent le
  quorum demandé.

## [2.0.0] - 2026-11-29

Version finale 2.0.0. Elle consolide les préversions `2.0.0-rc.2`
(VER2.1/VER2.2) et `2.0.0-rc.3` (VER2.3), validée côté plateforme par
la suite complète S13. Les vecteurs épinglés v1-v3 restent inchangés.

### Ajouté

- Ancrage : propriété additive optionnelle `anchor.leaf_count`. Quand
  elle est présente, l'inclusion Merkle est vérifiée directement avec
  cette taille de lot, sans recherche de repli ; les anciens ancrages
  sans `leaf_count` restent acceptés avec une recherche strictement
  bornée.
- `human_factor.org_identity`, bloc signé optionnel des preuves `v:3` :
  `v` constant à 1, `key_v` entier ≥ 1, `subject_kind` limité à
  `entra_oid` ou `oidc_sub`, `idp_iss_sha256` et `pseudonym` en 64
  hexadécimaux minuscules, `bound_at` au format UTC RFC 3339. Le bloc ne
  contient jamais de nom, adresse, UPN, sujet/objet brut ni émetteur
  brut. Type exporté `OrgIdentity` et champ `HumanFactorV3.org_identity`.
- Format v4 aligné sur gateguard-platform HEAD
  `71f23dad39753cd3f4be7392a84b5e82763f5fa8` : enveloppe signée avec
  `subject_refs`, `required_approvals` (entier 2..5), `approvals` et
  `approver_distinctness` (`credential` ou `org_identity`), signatures
  ES256 et ML-DSA-65 sur la charge canonique JCS avec le contexte ML-DSA
  immuable.
- Bundle autoportant strict
  `{"type":"hcs-witness-bundle","version":1,"envelope","members"}` :
  ordre identique à `approvals`, membres vérifiés comme preuves complètes
  sans exiger d'ancre, empreintes recalculées avec `proofFingerprint`
  (JCS RFC 8785 du document membre complet, signatures comprises,
  `anchor` racine exclue) et même triplet de décision
  `(action, context_sha256, display_sha256)`.
- Distinction signée des approbateurs : sujets et credentials distincts
  dans tous les cas ; en mode `org_identity`, tous les membres portent
  `org_identity` et leurs pseudonymes sont distincts. Une enveloppe
  `credential` contenant des membres déjà liés est rejetée comme
  incohérente.
- API publique : `verifyDocument` (point d'entrée complet v1-v4),
  `verifyProofV4`, `verifyBundle`, `verifyBundleMembers`,
  `proofFingerprint`, `proofV4Schema`, `unsignedProofV4Schema`,
  `bundleSchema`, types et gardes associés. `verifyProof` reste le
  vérificateur inchangé des preuves individuelles v1-v3.
- Verdicts `VALID`, `INVALID`, `INCONCLUSIVE` et rapport JSON stable
  `report_version: 1`, documenté dans le README.
- Options CLI `--envelope-only` et `--require-anchor`. Une enveloppe v4
  seule donne `MEMBERS_REQUIRED` ; avec `--envelope-only`, le verdict
  indique explicitement `MEMBERS_NOT_VERIFIED`.
- Verdicts d'ancrage `absent`/`invalid`/`pending`/`confirmed`. Une ancre
  de niveau supérieur incohérente est `INVALID` ; une ancre pending est
  `INCONCLUSIVE`, ou `INVALID` avec `--require-anchor`. Les ancres
  membres absentes ou pending sont neutres ; une ancre membre présente
  mais incohérente donne `MEMBER_ANCHOR_INVALID`.
- Vecteurs partagés `test/vectors/v4/` copiés depuis la plateforme, sans
  régénération ; sha256 de chaque fichier contrôlé contre le manifeste
  et sha256 du manifeste épinglé.
- Test `test/merkle-internal-error.test.ts` : injection d'une erreur
  inattendue dans le hachage d'un nœud Merkle sur une entrée par ailleurs
  bien formée. Le test prouve que l'exception remonte au lieu d'être
  convertie en `false`, que `verifyDocument` ne la transforme pas en
  verdict `INVALID`, et que la CLI sort `3` avec un objet d'erreur
  distinct en `--json`, sans trace de pile ni donnée de la preuve.

### Modifié

- CLI : codes de sortie `0` VALID, `1` INVALID, `2` INCONCLUSIVE,
  `3` erreur interne ou d'usage.
- En cas d'erreur interne, le diagnostic JSON de la CLI est volontairement
  générique (`internal error`) : le message d'exception interne n'est pas
  repris, afin de ne pas exposer de trace de pile ni de donnée de preuve.
  Les erreurs d'usage conservent un diagnostic lisible.
- Les contrôles externes v1-v3 s'appliquent aussi à l'enveloppe v4 :
  keyset valide, épinglage, fenêtres des clés couvrant `issued_at`,
  `expires_at > issued_at`, expiration à `now`, horodatages au format
  UTC RFC 3339.
- `verifyAnchor` accepte les v1-v4 et expose `status`. Les erreurs
  `OtsError` attendues sur un `.ots` malformé donnent une ancre invalide ;
  les exceptions internes ne sont pas converties en verdict.
- `verifyMerkleInclusion` ne jette plus pour un chemin trop court et ne
  contient plus de `catch` général : une entrée hostile retourne `false`,
  tandis qu'une erreur interne remonte comme erreur interne.
- `checkActionBinding` accepte les enveloppes v4.
- Workflow de publication : les tags de préversion semver déclenchent la
  release ; toute version contenant un tiret est publiée sous l'étiquette
  npm `next`, les versions stables sous `latest`, avec provenance
  Sigstore conservée.

### Ruptures par rapport à 1.1.0

- CLI : les erreurs d'usage/E/S passent du code `2` au code `3` ;
  `2` signifie désormais `INCONCLUSIVE`.
- CLI `--json` n'émet plus directement `{valid,errors}` : le champ
  booléen `valid` est remplacé par le verdict à trois états du rapport
  versionné `report_version: 1`.
- Une ancre incohérente n'est plus seulement informative : elle rend le
  document `INVALID` ; une ancre pending peut rendre le résultat
  `INCONCLUSIVE`.
- `verifyMerkleInclusion` ne masque plus les erreurs internes derrière
  un simple `false`.
- Les entrées d'ancrage hostiles hors bornes sont rejetées avant calcul
  au lieu de pouvoir provoquer une recherche non bornée ; ce durcissement
  ne change pas le résultat des ancrages bien formés.

### Notes

- Le tag `v2.0.0-rc.1` existe sur GitHub mais n'a jamais été publié sur
  npm : la publication a été annulée car ce tag pointe hors de la branche
  principale. Les préversions effectivement publiées sont `2.0.0-rc.2`
  et `2.0.0-rc.3` sous l'étiquette `next`.
- Pour `approved`, le vérificateur suit l'implémentation plateforme :
  `approvals.length >= subject_refs.length` et
  `approvals.length >= required_approvals`.
- Le schéma v4 applique réellement `additionalProperties: false` à tous
  les niveaux.
- `confirmed` signifie qu'une attestation Bitcoin est embarquée dans le
  fichier `.ots`, sans preuve indépendante que le bloc est dans la chaîne
  principale.

## [2.0.0-rc.3] - 2026-XX-XX

Préversion candidate VER2.3 : preuves d'enveloppe v4 à plusieurs
approbateurs, bundles autoportants, verdicts à trois états et codes de
sortie différenciant les erreurs d'usage/internes. Les vecteurs v1-v3
épinglés sont inchangés.

### Ajouté

- Format v4 aligné sur gateguard-platform HEAD
  `71f23dad39753cd3f4be7392a84b5e82763f5fa8` : enveloppe signée avec
  `subject_refs`, `required_approvals` (entier 2..5), `approvals` et
  `approver_distinctness` (`credential` ou `org_identity`), signatures
  ES256 et ML-DSA-65 sur la même charge canonique JCS et avec le même
  contexte ML-DSA immuable.
- Bundle autoportant strict
  `{"type":"hcs-witness-bundle","version":1,"envelope","members"}` :
  ordre identique à `approvals`, membres vérifiés comme preuves complètes
  sans exiger d'ancre, empreintes recalculées avec `proofFingerprint`
  (JCS RFC 8785 du document membre complet, signatures comprises,
  `anchor` racine exclue) et même triplet de décision
  `(action, context_sha256, display_sha256)`.
- Distinction signée des approbateurs : sujets et credentials distincts
  dans tous les cas ; en mode `org_identity`, tous les membres portent
  `org_identity` et leurs pseudonymes sont distincts. Une enveloppe
  `credential` contenant des membres déjà liés est rejetée comme
  incohérente.
- API publique : `verifyDocument` (point d'entrée complet v1-v4),
  `verifyProofV4`, `verifyBundle`, `verifyBundleMembers`,
  `proofFingerprint`, `proofV4Schema`, `unsignedProofV4Schema`,
  `bundleSchema`, types et gardes associés. `verifyProof` reste le
  vérificateur inchangé des preuves individuelles v1-v3.
- Verdicts `VALID`, `INVALID`, `INCONCLUSIVE` et rapport JSON stable
  `report_version: 1`, documenté dans le README.
- Options CLI `--envelope-only` et `--require-anchor`. Une enveloppe v4
  seule donne `MEMBERS_REQUIRED` ; avec `--envelope-only`, le verdict
  indique explicitement `MEMBERS_NOT_VERIFIED`.
- Verdicts d'ancrage `absent`/`invalid`/`pending`/`confirmed`. Une ancre
  de niveau supérieur incohérente est `INVALID` ; une ancre pending est
  `INCONCLUSIVE`, ou `INVALID` avec `--require-anchor`. Les ancres
  membres absentes ou pending sont neutres ; une ancre membre présente
  mais incohérente donne `MEMBER_ANCHOR_INVALID`.
- Vecteurs partagés `test/vectors/v4/` copiés depuis la plateforme, sans
  régénération ; sha256 de chaque fichier contrôlé contre le manifeste
  et sha256 du manifeste épinglé.

### Modifié

- CLI : codes de sortie `0` VALID, `1` INVALID, `2` INCONCLUSIVE,
  `3` erreur interne ou d'usage.
- Les contrôles externes v1-v3 s'appliquent aussi à l'enveloppe v4 :
  keyset valide, épinglage, fenêtres des clés couvrant `issued_at`,
  `expires_at > issued_at`, expiration à `now`, horodatages au format
  UTC RFC 3339.
- `verifyAnchor` accepte les v1-v4 et expose `status`. Les erreurs
  `OtsError` attendues sur un `.ots` malformé donnent une ancre
  invalide ; les exceptions internes ne sont pas converties en verdict.
- `verifyMerkleInclusion` ne jette plus pour un chemin trop court et ne
  contient plus de `catch` général : une entrée hostile retourne
  `false`, tandis qu'une erreur interne remonte comme erreur interne.
- `checkActionBinding` accepte les enveloppes v4.

### Ruptures

- CLI : les erreurs d'usage/E/S passent du code `2` au code `3` ;
  `2` signifie désormais `INCONCLUSIVE`.
- CLI `--json` n'émet plus directement `{valid,errors}` : le champ
  booléen `valid` est remplacé par le verdict à trois états du rapport
  versionné.
- Une ancre incohérente n'est plus seulement informative : elle rend le
  document `INVALID` ; une ancre pending peut rendre le résultat
  `INCONCLUSIVE`.
- `verifyMerkleInclusion` ne masque plus les erreurs internes derrière
  un simple `false`.

### Notes de conformité plateforme

- Pour `approved`, le vérificateur suit l'implémentation plateforme :
  `approvals.length >= subject_refs.length` et
  `approvals.length >= required_approvals`. Ce point est volontairement
  consigné ici ; l'ADR plateforme doit être corrigée pour refléter
  l'implémentation.
- Le schéma v4 applique réellement `additionalProperties: false` à tous
  les niveaux.
- `confirmed` signifie qu'une attestation Bitcoin est embarquée dans le
  fichier `.ots`, sans preuve indépendante que le bloc est dans la
  chaîne principale.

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
  adresse, UPN, sujet ou objet brut du fournisseur, ni émetteur brut -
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
pour les preuves `v:1` et `v:2` déjà émises - leurs schémas sont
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
- `keysetSha256(keyset)` : SHA-256 du JCS canonique du jeu de clés -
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

- Cohérence interne v3 - ordre des contrôles : schéma → keyset/pin →
  signatures → cohérence → liaison. Une signature invalide rapporte son
  code seul, jamais `ASSURANCE_INCONSISTENT` (le contenu d'une preuve
  non authentifiée n'est pas analysé).
  erreur dédiée `ASSURANCE_INCONSISTENT` + motif précis dans
  `VerifyResult.reasons` et dans la sortie CLI (`reasons:`) -
  `enrollment_confirmed` listé alors que `confirmed_at` est null,
  `enrollment_code_verified` listé alors que le drapeau est false,
  `confirmed_at` antérieur à `enrolled_at`. v1/v2 non concernées.

### Notes

- Les émetteurs n'activent `v:3` que derrière un réglage de version
  de schéma côté serveur, après publication de ce vérificateur - une
  preuve v3 émise avant serait refusée `UNSUPPORTED_VERSION` par les
  vérificateurs publiés antérieurs.
- Voir la section « Publishing a release » du README pour le
  processus de publication réel (tag signé, trusted publishing OIDC,
  provenance Sigstore) - non exécuté dans ce commit.

## [1.0.0] - 2026-XX-XX

Première publication publique. Succède au paquet interne privé
`@gateguard/verify` (0.2.0) - même format de preuve, mêmes vérifications.

### Ajouté

- Vérification hors ligne de preuves HCS Witness v1 et v2 :
  signatures ES256 (P-256, low-S) et ML-DSA-65 (contexte
  `gateguard:proof:v1`), fenêtre de validité des clés, plafond
  `signals`, horodatages cohérents.
- Vérification d'ancrage : inclusion Merkle RFC 6962 (DTR),
  lecture des fichiers OpenTimestamps embarqués (attestation Bitcoin,
  calendriers en attente) - aucun accès réseau.
- `checkActionBinding` : lie la preuve à l'action, au contexte (JCS)
  et au texte affiché (NFC) avant exécution.
- CLI `hcs-witness-verify <proof.json> --keys <keys.json>
[--now <rfc3339>] [--json]`.
- Schémas JSON exportés (`proofSchema`, `unsignedProofSchema`,
  `keysetSchema`) et gardes de type (`isProof`, `isUnsignedProof`,
  `isKeyset`) - sans dépendance de validation.

### Sécurité / dépendances

- Dépendances d'exécution réduites à deux : `@noble/post-quantum` et
  `canonicalize` (épinglées en version exacte).
- ES256 et SHA-256 passent par `node:crypto` ; le validateur TypeBox
  interne est remplacé par un évaluateur JSON Schema dédié.

[2.0.0]: https://github.com/hcs-witness/verify/releases/tag/v2.0.0
[2.0.0-rc.3]: https://github.com/hcs-witness/verify/releases/tag/v2.0.0-rc.3
[2.0.0-rc.2]: https://github.com/hcs-witness/verify/releases/tag/v2.0.0-rc.2
[1.1.0]: https://github.com/hcs-witness/verify/releases/tag/v1.1.0
[1.0.0]: https://github.com/hcs-witness/verify/releases/tag/v1.0.0
