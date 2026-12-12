<!-- translation: lang=fr source=plugins/governance-and-compliance/skills/privacy-dsar-pii-retention/SKILL.md source-sha256=946919c9a2dd status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Vie privée : inventaire des données personnelles, demandes des personnes concernées et conservation

Une évaluation collecte des informations personnelles : des noms d'hôtes comme le nom de l'ordinateur portable d'une personne, des noms d'utilisateur, des membres de groupes d'administration, des adresses e-mail et des adresses IP. Au sens du NZ Privacy Act 2020 et du RGPD, ce sont des informations personnelles, et la personne qui mène l'évaluation doit en prendre soin. Cette compétence aide à accomplir trois tâches, **uniquement sur le dossier de mission** :

1. **Inventaire** : quelles informations personnelles se trouvent dans le dossier, et avec quel niveau de sensibilité.
2. **Demandes des personnes concernées** : retrouver, et sur demande effacer, les données d'une personne.
3. **Conservation** : supprimer les données brutes à la fin de la durée de conservation et en garder une trace.

Elle ne décide pas si une organisation respecte une loi sur la protection de la vie privée, et ce n'est pas un conseil juridique. Pour une demande réelle émanant d'une personne, c'est le responsable de la protection des données de l'organisation qui décide quoi communiquer ou effacer, et dans quel délai (Nouvelle-Zélande : en général sous 20 jours ouvrables ; RGPD : en général sous un mois).

## Avant de commencer

- Confirmez de quel dossier de mission il s'agit, et que l'utilisateur est autorisé à traiter ces données.
- Si l'utilisateur hésite, travaillez d'abord sur une **copie**. L'effacement et la conservation modifient des fichiers, de façon irréversible.
- Les commandes affichent des nombres et des noms de fichiers, pas les données personnelles elles-mêmes. N'affichez pas de valeurs brutes de données personnelles dans la conversation. Si l'utilisateur préfère que vous ne voyiez pas du tout l'identifiant d'une personne, laissez-le lancer les commandes dans son propre terminal.

Il n'existe **pas encore de panneau dans l'interface** pour ces tâches. Elles s'exécutent en ligne de commande. Lancez les commandes Python depuis le dossier `tools/` (la racine d'import Python), ou définissez `PYTHONPATH=tools` depuis la racine du dépôt.

## 1. Inventaire des données personnelles (lecture seule)

```
python -c "import json,sys; from axoltek.compliance import PiiClassifier; r=PiiClassifier().scan_engagement(sys.argv[1]); print(json.dumps({k: r[k] for k in ('total_pii_records','tier_counts','category_counts')}, indent=2))" <engagement>
```

| Niveau | Ce qu'il trouve |
|---|---|
| `TIER_1_CRITICAL` | Clés d'API et jetons, valeurs de type `password=`, numéros de cartes de paiement |
| `TIER_2_HIGH` | Adresses e-mail, numéros au format du National Health Index (NHI) néo-zélandais |
| `TIER_3_OPERATIONAL` | Adresses IP, adresses MAC |

Soyez honnête sur ses limites : il s'agit de reconnaissance de motifs. Il ne trouve **pas** les noms de personnes, les noms d'utilisateur ni les noms d'hôtes, il peut confondre d'autres codes avec des numéros NHI ou de carte, et il ignore les fichiers `.log` et `.tsv`. Utilisez-le comme point de départ, pas comme preuve qu'un dossier est exempt de données personnelles. Toute détection `TIER_1_CRITICAL` signifie qu'un secret est peut-être stocké en clair : dites-le à l'utilisateur et suivez la compétence `secrets-and-exposure-scanning`.

## 2. Demande d'une personne concernée (DSAR)

**Recherchez d'abord (lecture seule).** La recherche liste les fichiers qui mentionnent la personne et le nombre d'occurrences :

```
python -c "import json,sys; from axoltek.compliance import DsarManager; r=DsarManager(sys.argv[1]).search_subject(sys.argv[2]); print(json.dumps({'files_scanned': r.get('files_scanned'), 'total_matches': r.get('total_matches'), 'files': [[h['file'], h['match_count']] for h in r.get('hits', [])], 'error': r.get('error')}, indent=2))" <engagement> "<identifier>"
```

Utilisez l'identifiant le plus précis dont vous disposez (adresse e-mail complète, nom d'utilisateur complet). La recherche est une correspondance de texte insensible à la casse d'au moins 3 caractères ; un mot court ou courant correspond donc aussi à l'intérieur d'autres mots. Elle lit uniquement les fichiers texte (`.md`, `.json`, `.jsonl`, `.txt`, `.html`, `.xml`, `.yml`, `.yaml`, `.csv`, `.tsv`, `.log`) ; les captures de paquets et autres fichiers binaires ne sont pas parcourus et doivent être vérifiés à la main.

**N'effacez que sur demande confirmée.** Cette opération modifie les fichiers sur place. Obtenez un « go » clair de l'utilisateur (Tier 2 : cela modifie des données) et montrez-lui d'abord le résultat de la recherche.

```
python -c "import json,sys; from axoltek.compliance import DsarManager; r=DsarManager(sys.argv[1]).erase_subject(sys.argv[2], operator=sys.argv[3]); print(json.dumps({k: r.get(k) for k in ('ok','status','receipt_id','modified_files_count','total_redactions','failed_files','log_file','message')}, indent=2))" <engagement> "<identifier>" "<operator id>"
```

Ce que fait la commande : elle remplace chaque correspondance par `[REDACTED-DSAR]` et ajoute un reçu à `assets/dsar-erasure-log.json` (identifiant du reçu, heure, opérateur, motif, fichiers modifiés, `complete` ou `partial`). Le reçu conserve un hachage SHA-256 de l'identifiant, pas l'identifiant lui-même. Le hachage utilise un sel fixe : toute personne qui connaît déjà l'identifiant peut donc confirmer que c'est bien celui qui a été effacé ; traitez aussi ce journal comme une donnée personnelle.

Avertissez l'utilisateur avant l'effacement :

- **Il casse les empreintes des preuves.** Les fichiers de preuves modifiés apparaissent comme TAMPERED dans un dossier pour l'auditeur généré ultérieurement. Générez d'abord tout dossier pour l'auditeur dont vous avez encore besoin, et notez l'effacement (identifiant du reçu) dans les notes de la mission.
- **Fichiers de contrôle.** Si la recherche trouve des correspondances dans `scope.json`, `approvals.json` ou `activity-log.md`, l'effacement modifie l'enregistrement d'autorisation et invalide les signatures de l'opérateur (`scope.json.sig`). Arrêtez-vous et demandez à l'utilisateur comment il souhaite traiter ces fichiers ; souvent, la bonne réponse consiste à conserver l'enregistrement d'autorisation et à documenter pourquoi. **La commande d'effacement ne peut pas ignorer de fichiers. Elle réécrit chaque fichier trouvé par la recherche.** Si la recherche trouve `scope.json`, `scope.json.sig`, `approvals.json` ou `activity-log.md` et que l'utilisateur veut conserver l'enregistrement d'autorisation, **ne lancez pas** la commande d'effacement. Expurgez les autres fichiers listés à la main (ou sur une copie), et consignez la décision et les modifications dans les notes de la mission.
- **Résultats partiels.** `status: partial` liste les fichiers qui n'ont pas pu être réécrits (pas du texte UTF-8 / UTF-16). Ils doivent être effacés à la main.
- **Copies ailleurs.** Les rapports envoyés, les dossiers pour l'auditeur, les lots de clôture, les sauvegardes et l'historique de synchronisation cloud sont hors du dossier. Listez-les pour que l'utilisateur s'en charge.

## 3. Application de la durée de conservation

La durée de conservation est enregistrée à la création d'une mission (`tools/new-engagement.ps1 -RetentionDays <n>`, 90 par défaut, écrit `retention.json`).

```powershell
# Dry run (the default): shows each engagement, days left, and what would be deleted
./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder with engagements>

# Enforce: only after the user confirms (Tier 2: it deletes files)
./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder> -DryRun:$false -Operator "<operator id>"
```

`-EngagementsDir` peut désigner un dossier de mission ou un dossier contenant des missions. Le script nécessite `uv` dans le PATH (il exécute Python via l'environnement d'exécution du projet, verrouillé par hachage). Évitez les apostrophes dans `-Operator` et dans le chemin du dossier.

Ce que fait l'application, pour que vous puissiez l'expliquer fidèlement :

- Elle supprime uniquement les fichiers de capture bruts dans `evidence/` et `assets/` : `*.pcap`, `*.cap`, `*.dmp`, `*.raw` et les noms contenant `unmasked`. Les constats, les rapports, le journal d'activité et le reste du dossier sont conservés. Pour supprimer toute la mission, utilisez la procédure de clôture (`tools/new-engagement.ps1 -Archive ... -DestroyAfterArchive`, voir le guide de traitement des données).
- Elle écrit `retention-destruction-record.json` : ce qui a été supprimé, les fichiers qui n'ont pas pu l'être, et les hachages SHA-256 du rapport, du manifeste des preuves et du périmètre conservés. Son champ `tombstone_signature` est une simple empreinte SHA-256, **pas** une signature cryptographique ; ne le décrivez pas comme signé.
- Supprimer un fichier est une suppression logique. La corbeille, l'historique des versions dans le cloud, les résidus sur SSD et les sauvegardes nécessitent toujours les étapes manuelles du guide de traitement des données.

**Limite connue (à signaler à l'utilisateur).** Le script lit la date de destruction dans `scope.json` (`retention.destroyBy`, `retention.retentionDays` ou `destroyBy`). Il ne lit **pas encore** `retention.json`, qui est l'endroit où `new-engagement.ps1` l'écrit. Si `scope.json` ne contient pas de date, le script utilise `createdAt` / `startDate`, ou à défaut la date de dernière modification du dossier, plus 90 jours. Avec ce repli sur la date du dossier, l'échéance avance chaque fois qu'un fichier est ajouté ou supprimé dans le dossier principal de la mission ; une mission peut donc rester ACTIVE indéfiniment, et une simulation peut afficher une date plus tardive que la veille. Tant que le script ne lit pas `retention.json`, ajoutez `"retention": {"destroyBy": "<date from retention.json>"}` à `scope.json` (cela modifie `scope.json`, dont la signature d'opérateur doit alors être refaite) ou suivez la date à la main. Comparez toujours les dates de la simulation avec `retention.json` avant d'appliquer. Pour vérifier directement la date d'une mission :

```
python -c "import json,sys; from axoltek.compliance import check_engagement_expiry; print(json.dumps(check_engagement_expiry(sys.argv[1]), indent=2))" <engagement>
```

## Exécuter avec Axoltek

**Via l'interface graphique.** Rien pour l'instant ; ligne de commande uniquement (voir ci-dessus). Le dossier pour l'auditeur de l'interface (compétence `auditor-evidence-pack`) exclut par défaut les fichiers de preuves, ce qui tient les données personnelles à l'écart de ce que vous envoyez.

**Ligne de commande.** `./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder>` lance le contrôle de conservation. Sans `-DryRun:$false`, ce n'est qu'une simulation : il affiche chaque mission, les jours restants et le nombre de fichiers qui seraient supprimés, sans rien supprimer. Le script nécessite PowerShell 7 et `uv` (voir la section 3).

**Où se trouvent les résultats.** L'inventaire et la recherche s'affichent uniquement à l'écran. L'effacement écrit `<engagement>/assets/dsar-erasure-log.json` (ou un nouveau journal daté si l'ancien est illisible). La conservation écrit `<engagement>/retention-destruction-record.json`.

**Tier.** L'inventaire, la recherche et la simulation de conservation relèvent du Tier 1 (lecture seule, en local). L'effacement et l'application de la conservation modifient ou suppriment des données locales ; traitez-les donc comme du Tier 2 : présentez exactement ce qui va changer et attendez un « go » explicite. Aucune de ces opérations ne touche au réseau ni à une cible.

**Comment vérifier le résultat.** Après un effacement, relancez la recherche : elle ne doit rien trouver. Après l'application, ouvrez `retention-destruction-record.json` et confirmez que `purge_failures` est vide.

## Règles

- Données de la mission uniquement. N'utilisez jamais ces outils pour rechercher, copier ou effacer des données sur les systèmes du client.
- Affichez dans la conversation des nombres et des noms de fichiers, jamais de données personnelles brutes.
- L'effacement et l'application de la conservation exigent une confirmation explicite, après une recherche ou une simulation.
- Ne présentez jamais le résultat comme une décision de conformité juridique.
- Modèles pour la documentation : `docs/templates/dpia_template.md`, `docs/templates/gdpr_art30_record.md` et `docs/templates/nz_privacy_act_breach_procedure.md`.

Plus de détails : [docs/DATA-HANDLING.md](../../../../../docs/DATA-HANDLING.md) (sections 2, 4 et 5) et [docs/LEGAL.md](../../../../../docs/LEGAL.md).

---

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers et noms de compétences restent en anglais. Le tableau ci-dessous donne le texte exact des libellés de l'interface.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
<!-- labels:end -->
