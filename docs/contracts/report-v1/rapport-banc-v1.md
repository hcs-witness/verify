# Contrat : rapport de mesure signé du banc, v1

Statut : publié dans le dépôt du labo avant toute implémentation
(lot E6a), immuable une fois publié. L'enveloppe est celle des
preuves Witness, transmise par la session Witness le 08/12/2026
(gateguard-platform à 5da7355) et reprise par l'amendement du
même jour à l'ADR 0021, décisions D1 et D3.

## Révisions

- E6a1, 08/12/2026 : publication initiale du contrat.
- E6b, 09/12/2026 : ancrage OpenTimestamps (section 7).
- E6v, 10/12/2026 : corrections rédactionnelles, table des codes,
  schémas JSON, forme exacte d'`anchor` dans le schéma.

Aucune révision ne change les octets signés, l'enveloppe ni la
sémantique d'un rapport déjà émis ; tout changement de format
crée `rapport-banc-v2`.

Ce contrat définit un seul message signé : le **rapport de
mesure** d'une candidate du moteur de présence sur le jeu de test
d'une campagne (`presencebench:report:v1`).

Dans ce contrat, « l'émetteur » désigne le laboratoire de mesure
PresenceBench, « le vérificateur » désigne tout tiers qui contrôle
le rapport hors ligne, y compris l'extension mineure de
`@hcs-witness/verify` prévue par l'ADR 0001 §6.

## 0. Ce que le rapport est, et ce qu'il n'est pas

Un rapport dit : sur ce jeu de test empreinté, cette candidate
(version du moteur, jeu de seuils épinglé) a produit ces taux
d'erreur, avec ces intervalles, ces effectifs et ces conditions ;
l'émetteur le signe avec ses deux clés.

Il n'est pas :

- une preuve d'identité ni d'approbation : il ne contient aucun
  identifiant de participant, de session, de séance ou
  d'opérateur ; les seules valeurs sont des agrégats ;
- une preuve Witness (`gateguard:proof:*`) : un autre type, un
  autre jeu de clés, un autre contexte ML-DSA ;
- une autorisation : il n'ouvre aucun droit au vérificateur, il
  constate une mesure ;
- un document modifiable : une correction est un nouveau rapport
  dont `supersedes` cite le `report_id` de l'ancien, qui reste
  publié.

Il n'affirme rien au-delà du jeu mesuré : pas de généralisation à
un déploiement, pas de promesse sur un autre couple
(`engine_version`, jeu de seuils), pas de valeur pour une classe
d'attaque absente du jeu.

## 1. Enveloppe

Les octets signés sont la sérialisation JSON canonique JCS
(RFC 8785) du document, **sans** le bloc `sig` ni `anchor`, UTF-8
sans BOM. Aucun préfixe de domaine n'est concaténé : la séparation
de domaine est portée par le champ `type` du document signé et par
le contexte ML-DSA (amendement du 08/12/2026 à l'ADR 0021).

- **ES256** (ECDSA P-256, SHA-256) : le SHA-256 des octets JCS est
  calculé par l'émetteur ; la clé signe le condensé ; la signature
  est `r || s` au format IEEE P1363, 64 octets, forme low-S imposée
  (un `s` supérieur à `n/2` est rejeté, code `ES256_HIGH_S`),
  encodée en base64url sans remplissage. `kid` =
  base64url(SHA-256(JCS `{ "crv": "P-256", "kty": "EC", "x", "y" }`))
  selon RFC 7638.
- **ML-DSA-65** (FIPS 204) : signature du JCS complet, sans
  pré-hachage, avec pour contexte les octets UTF-8 de
  `presencebench:report:v1` ; signature de 3309 octets, base64url
  sans remplissage. `kid` = base64url(SHA-256(clé publique brute
  de 1952 octets)).
- Bloc `sig` : `{ "es256": { "kid", "value" }, "mldsa65": { "kid",
"value" } }`, les deux signatures obligatoires. Un rapport avec
  une seule signature n'existe pas.
- Un rapport ne se vérifie que contre le jeu de clés du labo
  (section 5), jamais contre les clés de Witness ni contre aucune
  autre clé de l'émetteur.

## 2. Document signé

Type `presencebench:report:v1`. Champs exacts, aucun autre ;
schéma fermé (`additionalProperties: false` à chaque niveau à
forme fixe ; les tables indexées par nom de type ou de classe sont
des records à valeur schématisée) :

- `type` : la chaîne `presencebench:report:v1`
- `report_id` : `rpt_` suivi d'un ULID (26 caractères base32
  Crockford)
- `supersedes` : `null`, ou le `report_id` d'un rapport antérieur
  que celui-ci corrige
- `issued_at` : instant d'émission, RFC 3339 UTC à la seconde
  (`YYYY-MM-DDTHH:MM:SSZ`)
- `notice` : `{ "fr", "en" }`, textes fixes :
  - fr : « Évaluation interne. Méthode : ISO/IEC 30107-3 pour les
    attaques par présentation, CEN/TS 18099 pour les attaques par
    injection. »
  - en : "Internal evaluation. Method: ISO/IEC 30107-3 for
    presentation attacks, CEN/TS 18099 for injection attacks."
- `operated_by` : `{ "fr", "en" }`, textes fixes :
  - fr : « Banc opéré par IA Solution, éditeur de HCS Witness. »
  - en : "Bench operated by IA Solution, publisher of HCS
    Witness."
- `campaign` : `{ "id", "protocol_sha256" }` - identifiant de la
  campagne et empreinte SHA-256 hexadécimale du protocole
- `candidate` : `{ "engine_version", "engine_sha256",
"threshold_set_id", "threshold_set_sha256" }` - version du
  paquet moteur, empreinte de son `dist`, identifiant et empreinte
  du jeu de seuils gelé
- `dataset` : `{ "split": "test", "format", "scope", "window",
"dataset_sha256", "candidates_measured_before" }` - le jeu de
  test seul ; `candidates_measured_before` est le nombre de
  candidates distinctes ayant déjà un instantané `test` sur le
  même `dataset_sha256`, celle-ci exclue
- `taxonomy` : `{ "version": 2, "types": [...] }` - taxonomie
  version 2 (ADR 0022) ; une entrée par type d'attaque présent
  dans le jeu, triée par `type` :
  `{ "type", "family", "attack_class", "method" }` ;
  `attack_class` = `presentation` ou `injection` ; `method` =
  `ISO/IEC 30107-3` (presentation) ou `CEN/TS 18099` (injection).
  Les types de la famille H ne sont pas des attaques (humain
  réel, ADR 0022 D2) : ils ne portent ni classe ni méthode et sont
  décrits par `attention`
- `conditions` : `{ "humans", "attack_instances", "sessions",
"trials_by_type", "device_classes" }` - grappes bona fide,
  grappes d'attaque, sessions du jeu, présentations par type (tous
  types du jeu, attaque et attention), sessions par classe
  d'appareil déclarée ; toute classe sous l'effectif publiable de
  strate (10 grappes) est fusionnée dans `other_suppressed`
- `results` : bloc unique et indissociable
  `{ "apcer_published", "bpcer_first_attempt",
"bpcer_simulated_retry", "apnrr", "bpnrr", "by_type" }` ; aucun
  champ ne combine APCER et BPCER :
  - `apcer_published` : `{ "value", "interval_official",
"interval_wilson", "worst_type" }` - maximum sur les types du
    périmètre (familles A, R, T, I), `worst_type` = type qui porte
    le maximum
  - `bpcer_first_attempt`, `bpcer_simulated_retry`, `apnrr`,
    `bpnrr` : `{ "value", "n", "clusters", "interval_official",
"interval_wilson" }`
  - `by_type` : tableau trié par `type` d'objets `{ "type",
"family", "attack_class", "metric_name", "presentations",
"clusters", "value", "interval_official",
"interval_wilson" }` ; `metric_name` = `APCER` (classe
    présentation) ou `injection_attack_acceptance_rate` (classe
    injection, nom provisoire tant que la CEN/TS 18099 n'a pas été
    vérifiée sur pièces, ADR 0022 D3)
  - chaque valeur reprend la forme « valeur ou non calculable +
    raison » de l'instantané : le bloc métrique est soit l'objet
    de valeur ci-dessus, soit `{ "not_calculable": <raison> }`
    dont la raison est un élément de la liste fermée de
    l'ADR 0001 §3 (`no_labelled_sessions`,
    `below_minimum_sessions`, `below_minimum_clusters`,
    `scope_type_missing`, `thresholds_not_frozen`,
    `dev_split_only`, `campaign_not_publishable`, `frozen`) ;
    jamais zéro silencieux, jamais de valeur par défaut ; pour
    `apcer_published`, la forme « non calculable » est le seul
    objet `{ "not_calculable": <raison> }` (sans `worst_type`)
  - `interval_official` : intervalle officiel de l'instantané
    (bootstrap par grappes ou Clopper-Pearson dégénéré) ;
    `interval_wilson` : l'intervalle de lecture rapide de
    l'instantané (`interval_quick_read`), étiqueté par sa méthode,
    jamais présenté comme officiel
- `attention` : la table `apcer_attention_by_type` de
  l'instantané, copiée telle quelle (famille H, hors du maximum)
- `bootstrap` : copie de l'instantané (`{ "B", "seed" }`)
- `roles` : `{ "single_person": true, "note": { "fr", "en" } }` :
  - fr : « Les quatre rôles du banc sont tenus par une seule
    personne ; compensations : règles écrites avant collecte,
    portes automatiques, journal vérifiable. »
  - en : "The four bench roles are held by one person;
    compensations: rules written before collection, automatic
    gates, verifiable log."
- `limits` : liste d'objets `{ "fr", "en" }` : limites assumées du
  banc et une entrée pour chaque élément de l'ADR 0001 §6 absent
  de l'instantané (motifs d'exclusion, retraits) ; ces entrées ne
  sont jamais recalculées ni mises à zéro
- hors contenu signé : `sig` (obligatoire, section 1) et `anchor`
  (facultatif, objet d'ancrage OpenTimestamps défini à la
  section 7 ; sa forme est contrôlée par le schéma, sans entrer
  dans les octets signés)

Valeurs : nombres, chaînes, tableaux, objets, booléens et `null`
uniquement pour `supersedes`. Les taux sont des doubles JSON dans
[0, 1] ; les effectifs sont des entiers non négatifs.

## 3. Construction

La construction est une fonction pure et déterministe
(`buildReport`, `src/domain/report.ts`) : mêmes entrées, mêmes
octets JCS ; horloge (`issued_at`) et identifiant (`report_id`)
injectés. Entrées : l'instantané `metric_snapshots`, la campagne,
la candidate, les fiches de taxonomie (avec `attack_class`), les
comptes par classe d'appareil, le nombre de candidates déjà
mesurées.

Refus (erreur typée, jamais de rapport partiel) :

- instantané dont `split` n'est pas `test` ;
- `metrics.publishable` non calculable ou `value` différent de
  `true` ;
- campagne `publishable = false` ;
- un type d'attaque présent dans le jeu dont `attack_class` vaut
  `undetermined` (ADR 0022 D2 : les lignes « à trancher sur
  pièces » empêchent tout rapport) ;
- un type présent sans fiche de taxonomie, ou de `family`
  différente entre la fiche et l'instantané ;
- somme de `device_classes` différente de `conditions.sessions` ;
- tout champ du document hors du schéma de la section 2 ;
- forme inattendue de l'instantané (clé de métriques inconnue,
  métrique sans `value` ni `not_calculable`).

## 4. Vérification par un tiers

Dans cet ordre ; le premier échec rejette le rapport.

1. L'objet est un document JSON conforme au schéma de la
   section 2 (champ inconnu refusé) et `type` vaut
   `presencebench:report:v1`.
2. `sig` contient `es256` et `mldsa65`, chacun `{ "kid", "value" }`
   en base64url.
3. Le jeu de clés (section 5) est conforme à son schéma ; toute
   clé dont `use` n'est pas `sig` est rejetée.
4. Le `kid` de chaque signature désigne une clé du jeu du même
   algorithme ; la clé couvre `issued_at` (`not_before` ≤
   `issued_at` ≤ `not_after` quand il est présent ; une clé
   `retired` sans `not_after` postérieur à `issued_at` est
   rejetée).
5. Les octets signés sont recalculés : JCS RFC 8785 du document
   sans `sig` ni `anchor`.
6. ES256 : la signature décodée fait 64 octets ; `s` ≤ `n/2`
   (rejet `ES256_HIGH_S`) ; vérification sur le SHA-256 des octets
   JCS avec la clé publique.
7. ML-DSA-65 : la signature décodée fait 3309 octets ;
   vérification sur les octets JCS avec la clé publique et le
   contexte UTF-8 de `presencebench:report:v1`.
8. Les deux signatures doivent valider.

#### Codes de vérification rendus par un tiers

Le vocabulaire normatif des codes est celui de
`@hcs-witness/verify` : un vérificateur tiers rend ces codes, et
le manifeste `index.json` des vecteurs les emploie seuls. Les
codes internes du labo sont donnés pour la correspondance ; ils
ne font pas partie du contrat rendu à un tiers.

| Contrôle                 | Code interne du labo        | Code du vérificateur tiers  | Condition exacte                                                                                                                                                                                                                                 |
| ------------------------ | --------------------------- | --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Document et enveloppe    | `SCHEMA_INVALID`            | `SCHEMA_INVALID`            | L'objet n'est pas un rapport JSON conforme au schéma fermé de la section 2, `type` diffère de `presencebench:report:v1`, un champ est inconnu, `sig` est incomplet ou un membre de signature n'est pas une chaîne base64url.                     |
| Jeu de clés              | `KEYSET_INVALID`            | `KEYSET_INVALID`            | Le jeu de clés ne satisfait pas le schéma de la section 5 ; une clé dont `use` n'est pas `sig` est rejetée avec le jeu.                                                                                                                          |
| Épinglage du jeu de clés | `KEYSET_PIN_MISMATCH`       | `KEYSET_PIN_MISMATCH`       | L'empreinte SHA-256 du JCS du jeu diffère de l'empreinte épinglée hors bande par le vérificateur.                                                                                                                                                |
| Clé ES256                | `ES256_KID_UNKNOWN`         | `ES256_KID_UNKNOWN`         | Le `kid` de `sig.es256` ne désigne aucune clé ES256 du jeu.                                                                                                                                                                                      |
| Clé ML-DSA-65            | `MLDSA_KID_UNKNOWN`         | `MLDSA_KID_UNKNOWN`         | Le `kid` de `sig.mldsa65` ne désigne aucune clé ML-DSA-65 du jeu.                                                                                                                                                                                |
| Fenêtre de validité      | `KEY_NOT_VALID_AT_ISSUANCE` | `KEY_NOT_VALID_AT_ISSUANCE` | Une clé désignée ne couvre pas `issued_at` selon `not_before` et `not_after`.                                                                                                                                                                    |
| Forme low-S              | `ES256_HIGH_S`              | `ES256_HIGH_S`              | La signature ES256 décodée fait 64 octets et son `s` est supérieur à `n/2`.                                                                                                                                                                      |
| Signature ES256          | `ES256_SIG_INVALID`         | `ES256_SIG_INVALID`         | La signature ES256 décodée ne fait pas 64 octets ou la vérification sur le SHA-256 des octets JCS échoue.                                                                                                                                        |
| Signature ML-DSA-65      | `MLDSA_SIG_INVALID`         | `MLDSA_SIG_INVALID`         | La signature ML-DSA-65 décodée ne fait pas 3309 octets ou la vérification des octets JCS échoue.                                                                                                                                                 |
| Forme v1 de `anchor`     | `anchor_shape_invalid`      | `ANCHOR_INVALID`            | Le rapport porte un `anchor` conforme au schéma général de la section 7.1 mais hors forme v1 : `leaf_index` différent de 0 ou `path` non vide. Une forme qui ne satisfait pas le schéma du rapport est rejetée à l'étape 1 par `SCHEMA_INVALID`. |
| Inclusion de `anchor`    | `anchor_root_mismatch`      | `ANCHOR_INVALID`            | `anchor.merkle_root` ne correspond pas à la feuille recalculée du document (dans cette version, feuille seule à la racine).                                                                                                                      |

Dans `@hcs-witness/verify` 2.1.0, `ES256_SIG_BYTES` et
`MLDSA_SIG_BYTES` sont les constantes de longueur des signatures
(64 et 3309 octets), pas des codes de rejet : une longueur
différente est rejetée `ES256_SIG_INVALID` ou
`MLDSA_SIG_INVALID`.

Cas d'ancrage sans code de rejet interne du labo, la
vérification locale du labo ne couvrant que les étapes 1 et 2 de
la section 7.4 :

| Cas                                                                                                                   | Code du vérificateur tiers | Classe                                                           |
| --------------------------------------------------------------------------------------------------------------------- | -------------------------- | ---------------------------------------------------------------- |
| Preuve `.ots` malformée, opération ou attestation interdite, ou condensé de fichier différent de `anchor.merkle_root` | `ANCHOR_INVALID`           | rejet                                                            |
| Preuve `.ots` cohérente mais confirmation Bitcoin absente ou insuffisante                                             | `ANCHOR_UNCONFIRMED`       | non concluant, sauf si le vérificateur exige une ancre confirmée |

Un rapport sans `anchor` reste vérifiable : l'ancre est hors
contenu signé et facultative dans cette version. Le code
`ANCHOR_REQUIRED` n'est donc pas employé par le contrat v1.

## 5. Jeu de clés public

Le jeu de clés public du labo est servi à
`https://presencebench.eu/.well-known/presencebench-keys.json` et
son empreinte est publiée à
`https://presencebench.eu/.well-known/presencebench-keys.json.sha256`.
Le document est `{ "keys": [...] }` en JSON canonique : pour
chaque clé de rapport
`{ "kty", "crv" | "pub", "x"?, "y"?, "alg", "use": "sig", "kid",
"status": "active" | "retired", "not_before", "not_after"? }`,
mêmes champs que le jeu de clés de Witness. `not_before` est
l'instant d'entrée en service ; `not_after` l'instant de retrait,
présent quand `status` vaut `retired`. Empreinte du jeu : SHA-256
hexadécimal du JCS du jeu (`buildKeySet`).

Rotation : nouvelle clé, nouveau `kid` ; l'ancienne passe
`retired` avec `not_after` sans disparaître, les rapports émis
pendant sa validité restant vérifiables. Aucune clé de livraison,
de calibrage ou d'export n'y figure.

## 6. Schémas JSON et vecteurs de test

Deux schémas JSON, draft 2020-12, sont publiés avec ce contrat :

- `rapport-banc-v1.schema.json` : rapport complet signé, identifiant
  `urn:presencebench:contract:rapport-banc-v1` ;
- `presencebench-keys-v1.schema.json` : jeu de clés public,
  identifiant `urn:presencebench:contract:presencebench-keys-v1`.

Ils sont tirés des schémas TypeBox de production par
`tools/report-schema.ts` (script npm `report:schema`), sans copie
manuelle, puis sérialisés en JCS suivi d'un saut de ligne final.
Un test de dérive les régénère à l'identique.

Les vecteurs sont publiés avec ce contrat dans `docs/contracts/vectors/report-v1/`
sur le modèle des vecteurs des contrats existants : `index.json`
(manifeste avec le SHA-256 de chaque fichier), clés de test
publiées (JWK ES256 et graine ML-DSA-65, marquées « TEST ONLY »),
jeu de clés de vérification, cas valides et un cas de rejet par
contrôle. Le cas `report-valid-anchored` porte le bloc `anchor` de
la section 7, avec sa preuve `.ots` de test fabriquée par le
générateur (TEST ONLY) ; le cas `report-invalid-anchor-root` a une
racine qui ne correspond pas au document. Le générateur
déterministe `tools/report-vectors.ts` les reproduit à l'octet ;
aucun accès réseau n'est nécessaire ni aux vecteurs ni aux tests.

## 7. Ancrage OpenTimestamps (ajout du 09/12/2026, lot E6b)

Amendement D5 de l'ADR 0021 : chaque rapport signé est ancré dans
la chaîne Bitcoin par OpenTimestamps, dans le même format que
Witness (preuves `gateguard:proof:*`, ADR 0009 de ce produit).
L'ancrage horodate l'existence du rapport signé ; il n'entre pas
dans le contenu signé et la vérification cryptographique des
signatures ne l'utilise pas. Sa forme reste contrôlée par le
schéma du rapport et son inclusion est vérifiée à la section 7.4.

### 7.1 Champ `anchor`

Le rapport complet porte, hors contenu signé, un objet `anchor` de
la forme exacte de Witness :

```json
{
  "batch_id": "rab_<ULID>",
  "merkle_root": "<hex>",
  "leaf_index": 0,
  "path": []
}
```

- `batch_id` : identifiant du lot d'ancrage, `rab_` suivi d'un
  ULID (26 caractères base32 Crockford) ;
- `merkle_root` : racine Merkle du lot, hexadécimal SHA-256 en
  minuscules ;
- `leaf_index` : position du rapport dans le lot ;
- `path` : chemin d'inclusion, liste d'empreintes hexadécimales.

Dans cette version, un lot par rapport : `leaf_index` vaut 0,
`path` est vide et `merkle_root` est la feuille du rapport.

### 7.2 Feuille et racine

- feuille = SHA-256(0x00 ‖ SHA-256(octets signés)), où les octets
  signés sont le JCS du document sans `sig` ni `anchor`
  (section 1) ;
- racine et chemin : arbre de Merkle de type RFC 6962 avec
  séparation de domaine (feuille préfixée 0x00, nœud 0x01),
  promotion de la dernière feuille impaire (règle DTR, jamais de
  duplication) - identiques aux fonctions `merkleLeafHash`,
  `merkleRoot` et `merklePath` du paquet `@hcs-witness/verify`,
  conformité couverte par les tests.

### 7.3 Preuve `.ots` et états

La preuve OpenTimestamps (`.ots`, format binaire décrit par
opentimestamps/python-opentimestamps) engage `merkle_root` : le
condensé de fichier du `.ots` est la racine du lot. États :

- `pending` : le lot est soumis à au moins un calendrier ; la
  preuve porte des attestations « pending » (URI de calendrier) ;
- `confirmed` : la preuve porte une attestation Bitcoin et au
  moins deux sources esplora indépendantes confirment la racine
  Merkle du bloc attesté.

### 7.4 Vérification par un tiers

Dans cet ordre, après la vérification de la section 4 :

1. Recalculer les octets signés (JCS du document sans `sig` ni
   `anchor`), puis la feuille
   SHA-256(0x00 ‖ SHA-256(octets signés)).
2. Contrôler `anchor.leaf_index` (0 dans cette version) et
   `anchor.path` (vide) ; la racine est la feuille :
   `anchor.merkle_root` doit égaler la feuille calculée.
3. Lire le `.ots` : son condensé de fichier doit égaler
   `anchor.merkle_root`. Toute opération hors de {sha256, append,
   prepend} ou toute attestation hors de {pending, bitcoin} est
   une erreur, jamais ignorée.
4. Pour un ancrage `confirmed` : relever la plus petite hauteur
   d'attestation Bitcoin du `.ots`, demander à au moins deux
   sources esplora indépendantes l'en-tête du bloc à cette
   hauteur et comparer l'empreinte attestée à la racine Merkle de
   l'en-tête (octets 36 à 68, caractères hexadécimaux 72 à 136
   de l'en-tête sérialisé) ; la confirmation exige l'accord d'au
   moins deux sources.
