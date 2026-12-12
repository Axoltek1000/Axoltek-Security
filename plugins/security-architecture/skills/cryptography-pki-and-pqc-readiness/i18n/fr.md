<!-- translation: lang=fr source=plugins/security-architecture/skills/cryptography-pki-and-pqc-readiness/SKILL.md source-sha256=d506f9386a84 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Agilité cryptographique, PKI interne et préparation post-quantique (PQC)

Des adversaires mènent activement des collectes **Harvest-Now, Decrypt-Later (HNDL)** (« collecter maintenant, déchiffrer plus tard ») visant la propriété intellectuelle à longue durée de vie, les secrets d'État, les dossiers financiers et les données de santé, tandis que des attaquants internes exploitent régulièrement des modèles mal configurés des services de certificats Active Directory (ADCS) pour passer d'utilisateur du domaine à Domain Admin en quelques secondes.

**Prérequis :** `scope-and-authorization` validé et travail sous `safety-ruleset`.

## Tier 1 : audit cryptographique et PKI autonome, en lecture seule

1. **Hygiène de la couche transport et des suites de chiffrement (TLS / SSH / SMB) :**
   - Contrôlez les points de terminaison externes et internes à la recherche de protocoles obsolètes : SSLv2/v3, TLS 1.0, TLS 1.1, SSHv1, et SMB/HTTP/Telnet/FTP non chiffrés.
   - Signalez les suites de chiffrement faibles (RC4, 3DES, NULL, EXPORT, chiffrements en mode CBC sans EtM, échange de clés RSA sans confidentialité persistante) et les groupes DH faibles (< 2048 bits).
   - Vérifiez la validité des certificats, la longueur des clés (signalez RSA < 2048 bits ou ECC < P-256), les hachages de signature faibles (MD5, SHA-1) et les certificats génériques (wildcard) ou autosignés sur les services de production.
2. **Hygiène des services de certificats Active Directory (ADCS) et de la PKI interne :**
   - Inspectez en lecture seule via LDAP les modèles de certificats de `CN=Configuration,DC=...` (`pKIExtendedKeyUsage`, `msPKI-Certificate-Name-Flag`, `msPKI-Enrollment-Flag`) pour repérer les expositions classiques **ESC1 à ESC8** :
     - **ESC1 :** modèle d'authentification client permettant à des utilisateurs peu privilégiés d'indiquer un `SubjectAltName` arbitraire (`ENROLLEE_SUPPLIES_SUBJECT`), ce qui permet d'usurper immédiatement un Domain Admin.
     - **ESC2 / ESC3 :** modèles avec EKU « Any Purpose » ou « Certificate Request Agent » ouverts aux utilisateurs standard.
     - **ESC4 :** ACL trop permissives (`WriteOwner`, `WriteDacl`, `WriteProperty`) sur les objets modèles de certificats.
     - **ESC8 :** inscription web en HTTP clair (`/certsrv/`) vulnérable au relais NTLM (`MITRE T1557.001`).
3. **Inventaire et préparation post-quantique (CBOM) :**
   - Établissez une nomenclature cryptographique (CBOM) identifiant les systèmes qui dépendent d'algorithmes asymétriques vulnérables au quantique (RSA, ECDH, ECDSA, Ed25519) pour protéger des données dont la confidentialité doit durer plus de 5 ans.
   - Vérifiez si les passerelles web externes, les CDN, les VPN et les piles TLS modernes prennent en charge l'échange de clés hybride post-quantique (par exemple `X25519MLKEM768` / `X25519Kyber768` selon NIST FIPS 203).

## Tier 2 : validation approfondie des chiffrements et des modèles, approuvée par l'opérateur

Exige une approbation explicite de l'opérateur dans `approvals.json` :

1. **Énumération complète des négociations TLS/SSH (`testssl.sh` / `nmap --script ssl-enum-ciphers`) :**
   - Lancez une énumération contrôlée des chiffrements sur les passerelles et équilibreurs de charge applicatifs du périmètre, pour vérifier un ordre strict des chiffrements TLS 1.2/1.3 et l'application de HSTS.

## Tier 3 : vérification finale très encadrée du durcissement et de la télémétrie PKI

Exige la double validation Admin + RSSI (CISO), l'information du SOC et une fenêtre de changement :

1. **Vérification de la détection des anomalies d'inscription et de certificats ADCS :**
   - Demandez un certificat de test inoffensif sans SAN privilégié et vérifiez que le SIEM alerte sur les événements Windows `4886` / `4887` (demande reçue / approuvée et certificat émis par les services de certificats) lorsque des SAN ou EKU anormaux sont présents.

## Références

- **Normes NIST de cryptographie post-quantique :** FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`), FIPS 205 (`SLH-DSA`), NIST SP 800-52r2, CNSA 2.0
- **NZISM :** chapitre 17 (cryptographie : algorithmes approuvés, TLS et gestion des certificats)
- **CIS Controls v8 et ISO 27001 :** CIS 3.10 (les données sensibles ne circulent que sous forme chiffrée), ISO/IEC 27001:2022 A.8.24 (recours encadré et documenté à la cryptographie)
- **MITRE ATT&CK :** `T1649` (vol ou falsification de certificats d'authentification), `T1557` (adversaire au milieu)

## Exécuter avec Axoltek

L'automatisation est ici partielle. Indiquez clairement à l'utilisateur ce qui a réellement été mesuré.

| Contrôle | Ce que fait Axoltek aujourd'hui |
|---|---|
| TLS 1.0/1.1 hérités et chiffrement SMB | Lus dans les paramètres Windows **de l'ordinateur d'évaluation lui-même** (Tier 1). Un hôte hors périmètre est signalé comme une lacune de couverture, pas comme un constat client. |
| Analyse TLS/chiffrements des points de terminaison du périmètre | Non exécutée automatiquement. Si l'équipe lance testssl.sh via l'enveloppe protégée `tools/runner/Invoke-SafeScan.ps1` et enregistre son JSON sous `<eng>/evidence/*testssl*.json`, l'étape des constats l'importe (gravité Low et au-delà, 40 au plus par fichier). |
| Paramètres des hôtes distants (SMBv1, signature SMB, NTLMv1/LM, WDigest, connexion SSH par mot de passe et en root, services d'accès distant en clair) | Couverts par les règles de durcissement authentifiées ; voir `host-hardening-benchmark` et `credentialed-host-collection`. |
| Revue des modèles ADCS ESC1-ESC8 | Non mesurée. Le rapport l'indique comme « Not assessed » (non évalué). Faites-la à la main en LDAP lecture seule, comme décrit plus haut. |
| Échange de clés hybride post-quantique (ML-KEM) | Non mesuré. Le rapport l'indique comme « Not assessed » (non évalué). |
| Tâche Tier 2 `T2-CRYPTO-CIPHERS-01` | Relit le fichier de posture cryptographique collecté et consigne un verdict. Malgré son titre, elle n'énumère **pas** elle-même les chiffrements. |
| Tâche Tier 3 `T3-CRYPTO-CANARY-01` | Consigne « Not executed » (non exécutée) : il n'existe pas de leurre automatisé. L'opérateur réalise l'inscription approuvée et consigne le résultat du SIEM. |

**Dans l'interface.** Ouvrez l'interface (`easy-gui.bat` sous Windows, `./easy-gui.sh` sous Linux/macOS).

1. Une exécution Tier 1 normale collecte la posture cryptographique locale. Appuyez sur **« Lancer l'évaluation de sécurité »** (`gui.btn_run`, aide `run.controls`).
2. Pour la tâche Tier 2 : dans **« 02 · Niveau d'exécution & gouvernance »** (`gui.card_tier`, aide `tier`), choisissez Tier 2 et cochez `T2-CRYPTO-CIPHERS-01` sous **« Tâches Tier-2 que vous approuvez »** (`gui.legend_t2`, aide `tier.tasks`).
3. Ouvrez les constats dans **« 04 · Livrables & hub exécutif »** (`gui.card_deliverables`, aide `deliverables`). Les constats cryptographiques utilisent l'axe de travail `crypto` ; les éléments « Not assessed » apparaissent dans la liste des lacunes de couverture.

**En ligne de commande.** Lancez depuis la racine du dépôt. Avant les commandes `python -m axoltek...`, définissez `$env:PYTHONPATH='tools'` dans PowerShell ou `PYTHONPATH=tools` dans bash.

| Tâche | Commande |
|---|---|
| Exécution Tier 1 (inclut le module de posture cryptographique) | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 1` |
| Tier 2 avec la tâche cryptographique approuvée | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 2 -AdminName "<approver name>" -ApproveTasks T2-CRYPTO-CIPHERS-01` |
| Reconstruire le rapport | `python -m axoltek.report.cli render <eng>` |

**Où se trouvent les résultats.** `<eng>/assets/crypto-pqc-posture.json` (valeurs mesurées ; `null` signifie non évalué). Enregistrements des tâches Tier 2 et 3 : `<eng>/assets/tier23-validation-results.json`. Constats : `<eng>/findings/`. Rapport : `<eng>/report/`.

**Niveau.** La lecture de la posture locale relève du Tier 1. L'analyse active des chiffrements d'autres systèmes et la tâche cryptographique relèvent du Tier 2. Le leurre d'inscription ADCS relève du Tier 3 et reste manuel.

**Comment vérifier.** Ouvrez `crypto-pqc-posture.json` et contrôlez chaque valeur : `true`/`false` a été mesuré, `null` ne l'a pas été. Vérifiez que chaque `null` apparaît comme « Not assessed » dans le rapport et jamais comme une réussite. Ne présentez jamais la préparation PQC ou l'hygiène ADCS comme vérifiées, sauf si l'équipe l'a fait à la main et a consigné la preuve.

---

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers et noms de compétences restent en anglais. Le tableau ci-dessous donne le texte exact des libellés de l'interface.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Lancer l'évaluation de sécurité |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Lancer, Arrêt d'urgence et Recommencer |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Niveau d'exécution & gouvernance |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Tâches Tier-2 que vous approuvez (aucune approuvée par défaut) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Approbation des tâches Tier 2 / Tier 3 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Livrables (rapports) |
<!-- labels:end -->
