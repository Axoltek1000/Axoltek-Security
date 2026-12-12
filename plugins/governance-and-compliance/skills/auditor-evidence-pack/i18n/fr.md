<!-- translation: lang=fr source=plugins/governance-and-compliance/skills/auditor-evidence-pack/SKILL.md source-sha256=b7fcf1caff08 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Dossier de preuves pour l'auditeur

Le dossier rassemble dans un seul fichier zip tout ce qu'un auditeur demande habituellement, avec une empreinte (SHA-256) de chaque fichier afin que toute modification ultérieure puisse être détectée. Il permet de **détecter toute altération** (tamper-evident) ; il n'est ni « inviolable », ni « forensiquement solide », ni « recevable en justice ». N'employez jamais ces termes.

Le dossier aide un auditeur à planifier son propre travail. Ce n'est **pas** une opinion d'audit, une certification, une attestation, un rapport SOC 2, une analyse ASV, une évaluation QSA ni une déclaration d'applicabilité (Statement of Applicability). Dites-le clairement à l'utilisateur avant qu'il ne l'envoie.

## Avant de le générer

1. **D'abord le rapport.** Le dossier utilise `report/report-model.json`. Si ce fichier manque, le dossier construit lui-même le modèle, mais générer d'abord le rapport (voir la compétence `compliance-framework-mapping`) permet à l'utilisateur de relire les constats avant que quoi que ce soit ne quitte son ordinateur.
2. **Référentiels.** La matrice et les fiches de préparation couvrent les référentiels choisis pour le rapport. Si aucun n'a été choisi, le dossier se rabat sur le profil de l'organisation, ou sur ISO 27001 + SOC 2 + PCI DSS + NIST CSF.
3. **Données personnelles.** Demandez si l'auditeur a vraiment besoin des fichiers de preuves. Les preuves peuvent contenir des noms, des adresses et des noms de comptes. Par défaut, elles sont exclues ; le dossier liste tout de même leurs empreintes. Ne les incluez que si l'auditeur en a besoin et que l'utilisateur est autorisé à les communiquer.
4. **Signature (facultative).** La signature prouve quelle clé d'opérateur a produit le dossier. Elle nécessite la clé Ed25519 de l'opérateur. La phrase secrète est saisie par l'utilisateur dans l'interface, ou fournie à la ligne de commande via la variable d'environnement `AXOLTEK_KEY_PASSPHRASE` ou `--passphrase-stdin`. Ne demandez jamais à l'utilisateur de saisir une phrase secrète ou un mot de passe dans la conversation, et n'en placez jamais sur une ligne de commande.

## Contenu

| Élément | Ce que c'est |
|---|---|
| `README.html` / `README.md` | Ce qu'est le dossier et ce qu'il n'est pas ; avertissement de langue (« la version anglaise fait référence ») |
| `00-pack-manifest.json` | Chaque fichier avec son SHA-256 et sa taille, les versions du catalogue et de la table de correspondance, les dates des flux, la langue, le mode de masquage, `pack_sha256` |
| `00-pack-manifest.json.sig` | Uniquement si le dossier est signé : signature Ed25519 du manifeste |
| `01-scope-and-authorization/` | Résumé de l'enregistrement d'autorisation, résumé du périmètre, fenêtre de test et tiers |
| `02-methodology.html` / `.md` | Comment les vérifications ont été menées, les flux et leurs dates, déclaration d'utilisation de l'IA |
| `03-limitations.md` | Ce qu'une analyse ne peut pas évaluer, lacunes de couverture, avertissements ASV / QSA / CPA |
| `04-control-evidence-matrix.csv` / `.json` / `.html` | Contrôle, état, fondement (direct ou hérité), vérifications, constats, empreinte de la preuve et résultat de la vérification |
| `05-readiness/<framework>.csv` / `.html` | Fiche de préparation au format d'une déclaration d'applicabilité, avec des colonnes vides que l'organisation complète elle-même |
| `06-findings.csv`, `06-unmapped-findings.csv` | Constats, et constats non rattachés à un contrôle |
| `07-evidence-verification.json` | Nouveau calcul de l'empreinte de chaque fichier de preuve (VERIFIED, MISSING, TAMPERED ou REJECTED) et parcours de la chaîne de hachage |
| `08-chain-of-custody.md` / `.json` | Qui a généré le dossier et quand, plus un registre de transfert vierge |
| `09-attributions-and-notices.md` | Attributions des référentiels et des sources de données, avis Apache-2.0 |
| `report-model.json` | Les données du rapport, masquées |
| `evidence/` | Uniquement si les fichiers de preuves ont été inclus |

Les identités sont masquées, sauf si `reporting.credentialDisclosure` de la mission vaut `full`. En mode masqué, le manifeste brut des preuves est exclu ; une copie masquée et le résultat de la vérification de la chaîne sont inclus à la place, ce qu'indique le README.

## Exécuter avec Axoltek

**Via l'interface graphique.** Ouvrez l'interface (`easy-gui.bat` sous Windows, `./easy-gui.sh` sous Linux/macOS), choisissez la mission et allez à la carte **04 · Livrables & hub exécutif** (clé de libellé `gui.card_deliverables`, aide `deliverables`). Sous **Dossier de preuves pour l'auditeur** (`wiz.pack_title`, aide `auditorpack`) :

1. Choisissez la **Langue du dossier** (`wiz.pack_lang`). Les identifiants de contrôles et les lignes d'attribution restent en anglais.
2. Cochez **Inclure les fichiers de preuves** (`wiz.pack_evidence`) uniquement si l'auditeur en a besoin. Un avertissement sur les données personnelles s'affiche lorsque vous cochez la case.
3. Cochez éventuellement **Signer le dossier avec ma clé d'opérateur** (`wiz.pack_sign`) et saisissez la phrase secrète de la clé dans le champ si la clé en a une.
4. Appuyez sur **Générer le dossier de preuves pour l'auditeur** (`wiz.pack_build`), puis sur **Télécharger le dossier** (`wiz.pack_download`).

**En ligne de commande.** Depuis le dossier `tools/` (la racine d'import Python), ou en définissant `PYTHONPATH=tools` depuis la racine du dépôt.

| Tâche | Commande |
|---|---|
| Générer le dossier | `python -m axoltek.report.cli auditor-pack <engagement>` |
| Choisir les référentiels et la langue | ajoutez `--frameworks ISO-27001-2022,SOC2-TSC --lang fr` |
| L'écrire aussi en version décompressée | ajoutez `--dir <engagement>/report/auditor-pack-review` (dossier nouveau ou vide) |
| Inclure les fichiers de preuves | ajoutez `--include-evidence` (voir l'avertissement sur les données personnelles ci-dessus) |
| Inclure le document d'autorisation signé | ajoutez `--include-authorization-doc` |
| Le signer | ajoutez `--sign --signing-key <operator key PEM>` ; phrase secrète via `AXOLTEK_KEY_PASSPHRASE` ou `--passphrase-stdin` |

`python -m axoltek.report.auditor_pack <engagement>` accepte les mêmes options.

**Où se trouvent les résultats.** Par défaut `<engagement>/report/auditor-evidence-pack.zip` (l'interface le nomme `auditor-pack-<UTC time>.zip`). Dans la mission, un zip ne peut être placé que sous `report/`, et jamais sous `evidence/`. La commande affiche le `pack_sha256` du dossier.

**Tier.** Tier 1. La génération lit des fichiers locaux de la mission et écrit uniquement le dossier. Elle ne touche jamais au réseau ni à une cible.

## Vérifier un dossier (avant l'envoi, et du côté de l'auditeur)

Il n'existe pas encore de commande dédiée ; utilisez l'utilitaire Python (depuis `tools/`) :

```
python -c "import json,sys; from axoltek.report.auditor_pack import verify_pack; print(json.dumps(verify_pack(sys.argv[1]), indent=2))" <pack.zip or folder>
```

Pour vérifier aussi le signataire, passez le fichier de clé publique de l'opérateur en second argument :

```
python -c "import json,sys; from axoltek.report.auditor_pack import verify_pack; print(json.dumps(verify_pack(sys.argv[1], public_key=sys.argv[2]), indent=2))" <pack.zip> <operator.pub>
```

Lisez le résultat en termes simples :

- `ok: true` et `pack_sha256_ok: true` : chaque fichier listé correspond, rien n'a été ajouté ni retiré, et les déclarations du manifeste sont inchangées.
- `mismatched`, `missing` ou `unlisted` non vides : le dossier a été modifié après sa génération. Ne vous y fiez pas ; générez-le à nouveau.
- `signature: valid` avec `key_trusted: true` : signé par la clé que vous avez fournie.
- `signature: valid-embedded-key-unverified` : le manifeste correspond à la clé contenue dans le fichier de signature. Cela prouve l'intégrité, **pas** l'identité du signataire. Comparez le `key_fingerprint` avec l'opérateur par un canal distinct (téléphone, en personne).
- `signature: absent` : le dossier a été généré sans signature (par défaut). C'est acceptable ; l'intégrité repose sur le `pack_sha256` que vous envoyez à l'auditeur par un canal distinct.
- `signature: missing` ou `invalid` : considérez le dossier comme non fiable.

## Remise

1. Remettez le zip à l'auditeur et, par un **canal différent**, son `pack_sha256` (et l'empreinte de la clé de l'opérateur s'il est signé).
2. Consignez la remise (remis par, reçu par, date, moyen, SHA-256 du dossier) en utilisant comme modèle le registre de transfert vierge de `08-chain-of-custody.md`. Conservez cet enregistrement **hors** du dossier : modifier un fichier à l'intérieur du dossier change ses empreintes, et le dossier échoue alors à la vérification.
3. Le zip n'est **pas chiffré**. S'il quitte l'organisation, chiffrez-le (par exemple une archive 7-Zip AES-256 ou le portail sécurisé de l'auditeur) et envoyez le mot de passe de l'archive par un canal distinct.
4. Rappelez à l'auditeur que les colonnes d'applicabilité, de justification et d'état de mise en œuvre des fiches de préparation sont à compléter par l'organisation.

## Règles

- Employez uniquement « permet de détecter toute altération » (tamper-evident). Ne revendiquez jamais de certification, de conformité ni d'opinion.
- Les fichiers de preuves restent exclus, sauf si l'utilisateur confirme que l'auditeur en a besoin.
- Ne demandez ni ne manipulez jamais de phrase secrète ou de mot de passe dans la conversation.
- Les dossiers traduits automatiquement indiquent que la version anglaise fait référence ; conservez cet avertissement lorsque vous résumez.
- Pour la signification des états de la matrice, utilisez la compétence `compliance-framework-mapping`.

Plus de détails : [docs/COMPLIANCE.md](../../../../../docs/COMPLIANCE.md) (section 5) et [docs/DATA-HANDLING.md](../../../../../docs/DATA-HANDLING.md) (section 6.4).

---

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers et noms de compétences restent en anglais. Le tableau ci-dessous donne le texte exact des libellés de l'interface.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Livrables (rapports) |
| `wiz.pack_title` | Findings pack for an auditor | Dossier des constats pour l'auditeur |
| `help.auditorpack.title` | Auditor evidence pack | Dossier de preuves pour l'auditeur |
| `wiz.pack_lang` | Language of the pack | Langue du dossier |
| `wiz.pack_evidence` | Include the evidence files | Inclure les fichiers de preuves |
| `wiz.pack_sign` | Sign the pack with my operator key | Signer le dossier avec ma clé d'opérateur |
| `wiz.pack_build` | Build auditor evidence pack | Générer le dossier de preuves pour l'auditeur |
| `wiz.pack_download` | Download the pack | Télécharger le dossier |
<!-- labels:end -->
