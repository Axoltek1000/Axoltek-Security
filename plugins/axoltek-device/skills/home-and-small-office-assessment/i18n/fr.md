<!-- translation: lang=fr source=plugins/axoltek-device/skills/home-and-small-office-assessment/SKILL.md source-sha256=22dc27fe1604 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Évaluation du domicile et du petit bureau

Cette compétence couvre deux tâches :

1. **Une vérification de sécurité adaptée à un domicile ou à un petit bureau.** Courte, Tier 1 (lecture seule), expliquée avec des mots de tous les jours, avec quelques corrections claires plutôt qu'une longue liste technique.
2. **Smart Home Assist.** L'appareil portable Axoltek peut servir de télécommande pour le téléviseur, le projecteur, le ventilateur, les lumières et la pompe à chaleur de l'utilisateur. Cette compétence explique comment cela fonctionne et, surtout, les règles de sécurité qui encadrent l'envoi de signaux.

**Prérequis :** `scope-and-authorization` est validé (l'utilisateur est propriétaire du domicile ou du bureau, ou dispose d'une autorisation écrite), et vous travaillez sous `safety-ruleset`. Ne demandez ni ne conservez jamais d'informations sur les personnes qui y vivent ou y travaillent. Dans tout ce que vous rédigez (constats, exemples, tests, documentation), utilisez des noms génériques comme « Domicile 1 », « Salon », « TV 1 » ; jamais de vrais noms, d'adresses, de noms de réseaux ni de description du foyer de quelqu'un.

## Partie 1 : la vérification du domicile ou du petit bureau

### Étape 1 : choisir le profil

Utilisez `tools/axoltek/profiles.py` (`recommend_profile(seats, ...)`) avec `data/org-profiles.json` et confirmez le choix avec l'utilisateur :

| Profil | Quand | Versions du rapport | Référentiels | Analyse |
|---|---|---|---|---|
| `home` | Un foyer | `home-plain-language`, `it-admin-monday` | NIST CSF 2.0 | Quick |
| `small-office` | Environ 1 à 20 postes | `executive`, `it-admin-monday` | NIST CSF 2.0, ASD Essential Eight, CIS Controls v8 | Quick |

Les deux profils ont tous leurs connecteurs externes désactivés (pas de SIEM, d'EDR, de ticketing ni de notifications) et restent au Tier 1 par défaut. Les correctifs automatiques sont limités aux postes de travail et ordinateurs portables, dans une fenêtre approuvée ; le confinement et les leurres ne sont pas disponibles.

### Étape 2 : lancer les vérifications (orienter vers les compétences spécialisées)

| Domaine | Orienter vers | Domicile | Petit bureau |
|---|---|---|---|
| Ce qui est connecté au réseau (y compris les objets connectés de la maison) | `asset-discovery` | Oui | Oui |
| Paramètres du Wi-Fi et du routeur | `wifi-assessment` ; avec l'appareil, `axoltek-device-and-rf-assessment` | Oui | Oui |
| Faiblesses connues et mises à jour manquantes | `vulnerability-scanning`, `patch-and-eol-review` | Oui | Oui |
| Téléviseurs connectés, caméras, prises et autres objets IoT | `ot-ics-and-iot-security` (partie IoT) | Oui | Oui |
| Domaine de messagerie (SPF, DKIM, DMARC) | `email-and-domain-security` | Si le foyer possède un domaine | Oui |
| Secrets et mots de passe divulgués | `secrets-and-exposure-scanning`, `password-and-credential-audit` | Oui | Oui |
| Outils et agents d'IA utilisés | `ai-llm-and-agentic-posture` | Oui | Oui |
| Comptes Microsoft 365 / Google | `entra-m365-review` | Facultatif | Oui |
| Ce qu'Internet peut voir | `external-exposure-and-ddos-resilience` | Facultatif | Oui |
| Sauvegardes et rançongiciels | `backup-and-ransomware-resilience` | Facultatif | Oui |
| Prestataires informatiques externes et applications | `third-party-and-saas-risk` | Non | Oui |

Tout ce qui n'a pas été vérifié est signalé comme **« Non évalué »**, jamais comme réussi.

### Étape 3 : rendre compte avec des mots simples

Générez la version `home-plain-language` pour un foyer et `executive` pour un petit bureau, chacune avec `it-admin-monday` pour la personne qui effectue les corrections (`report-cli-and-variants`, `posture-report-generator`). Commencez par les trois à cinq corrections les plus importantes, indiquez le temps nécessaire pour chacune et évitez le jargon. Si l'utilisateur s'est servi de l'appareil, le rapport comporte aussi la section Smart Home Assist (partie 2, étape 5).

## Partie 2 : Smart Home Assist (télécommandes de la maison)

Le micrologiciel de l'appareil est propriétaire et ne se trouve pas dans ce dépôt (il n'est pas publié et n'est pas couvert par l'Apache License 2.0). Tout ce qui suit concerne la partie ouverte de la plateforme dans `tools/axoltek/home/` et la page du guide de l'appareil `docs/axoltek-tutorial/<lang>/infrared.md`. Le PC n'envoie jamais de signal : il vérifie, prépare et transfère par USB, et **chaque envoi est un appui physique sur la molette de l'appareil**.

### Étape 1 : les règles de sécurité (à toujours indiquer à l'utilisateur)

Ces règles sont appliquées sur l'appareil et reproduites côté PC par `home/txgate.py` (`policy`, `pair_gate`), `home/region.py` et `home/raw_policy.py`. Ne proposez jamais de moyen de les contourner et ne décrivez jamais de contournement.

- **Jamais : sécurité et accès.** Les alarmes, les équipements de sécurité des personnes, les portails, les portes de garage, les serrures et les véhicules n'émettent jamais et ne sont jamais appairés. Leurs télécommandes sont classées dans la catégorie sécurité, et leurs signaux bruts ne sont jamais conservés ni partagés.
- **Chauffages : uniquement l'ARRÊT, sauf depuis la page de l'appareil.** Depuis l'interface, les scènes, les balayages et tout autre chemin, les radiateurs, poêles à gaz, couvertures chauffantes, appareils de cuisson, bouilloires, sèche-linge et fers à repasser ne peuvent être qu'**éteints**, avec un code ARRÊT distinct et vérifié. Pour en allumer un, il faut un appui physique sur la molette depuis la page propre à cet appareil sur le boîtier, par une personne qui voit l'appareil. Les chauffe-eau, bornes de recharge de véhicules électriques et pompes exigent cet appui physique pour chaque envoi.
- **Les pompes à chaleur / climatiseurs** forment la catégorie « climat » : l'état complet (mode, consigne de 16 à 31 °C) uniquement depuis l'écran de télécommande de pompe à chaleur de l'appareil, avec un appui physique. Les balayages et les scènes restent limités à l'ARRÊT. Il n'y a ni minuterie de mise en marche ni planification ; uniquement la minuterie d'arrêt propre à l'unité.
- **Appuyer pour envoyer.** Aucun envoi planifié, par le réseau local, MQTT, Home Assistant, télécommande web ou répéteur dans cette version. Un envoi saisi dans l'interface exige une confirmation saisie.
- **L'appairage avec des récepteurs radio** est désactivé dans cette version, et même lorsqu'il est activé, il est réservé aux unités de climatisation, ventilateurs, lumières, prises, stores et sonnettes, après un avertissement, une confirmation saisie et un appui sur le bouton PROG / apprentissage de l'appareil concerné.
- **Région d'émission.** Les envois Sub-GHz sont vérifiés par rapport à la liste des bandes de la région (par exemple, 315 MHz est refusé en Nouvelle-Zélande). Le changement de région se fait uniquement par le câble USB : saisissez le nom de la région, puis appuyez sur la molette de l'appareil. Une région différente du pays du domicile apparaît comme un élément de gravité Moyenne dans le rapport.
- À utiliser uniquement sur le propre équipement de l'utilisateur. Lisez [docs/LEGAL.md section 3](../../../../../docs/LEGAL.md) avec l'utilisateur avant le premier envoi.

### Étape 2 : ajouter une télécommande

Dans le panneau **Télécommandes maison (Trouver mon code, import, télécommandes installées)** de l'interface, avec l'appareil branché en USB :

- **Trouver mon code :** choisissez l'appareil et la marque (ou « Je ne connais pas la marque ») et appuyez sur **Démarrer sur l'appareil**. L'appareil affiche un candidat à la fois ; l'utilisateur appuie sur la molette pour l'envoyer et répond OUI ou NON sur l'appareil. Il ne passe jamais au suivant de lui-même. OUI enregistre la télécommande complète.
- **Importer des codes depuis un fichier :** choisissez **Format**, **Type d'appareil**, **Provenance du fichier** et **Nom**, choisissez le fichier de codes (512 Ko au maximum), appuyez sur **Vérifier le fichier**, puis sur **Installer sur l'appareil**. La vérification et l'installation n'envoient jamais rien. Les fichiers JSON de climatisation sont conservés uniquement pour l'apprentissage ; utilisez plutôt la télécommande de pompe à chaleur de l'appareil.
- **Pompe à chaleur / climatiseur :** sur l'appareil, `5. Infrared > 2. Universal Remote > Heat pump / AC > Full remote set-up` : choisissez la marque, puis un test d'ARRÊT par famille de modèles. Si aucun ne fonctionne, utilisez l'apprentissage d'une télécommande (les boutons de pompe à chaleur appris restent limités à l'ARRÊT).
- **Pièces et portée :** placez une télécommande dans une pièce (Salon, Chambre, Bureau, etc.) et utilisez le **Test de portée infrarouge (1, 3 et 5 m)** pour vérifier qu'elle fonctionne depuis l'endroit où l'utilisateur est assis.

### Étape 3 : licences et provenance des codes

`home/bundle.py` décide de ce qui peut être partagé ou distribué :

- **IRDB CSV** a sa propre licence restrictive : l'utilisateur doit cocher « J'ai obtenu ce fichier moi-même et je ne l'utiliserai que sur mes propres appareils ». Les données IRDB ne sont jamais distribuées, exportées ni partagées.
- Les fichiers d'origine inconnue (« import utilisateur ») restent uniquement sur le PC et l'appareil de l'utilisateur. Les codes que l'utilisateur a appris sur l'appareil sont considérés comme les siens.
- La bibliothèque de télécommandes universelles fournie dans `tools/axoltek/home/data/universal/` indique la source et la licence de chaque jeu dans `PROVENANCE.csv` et `NOTICE.txt`.

### Étape 4 : outils du mainteneur (ne téléchargent jamais rien)

- `python -m axoltek.home.libdata --check` exécute les vérifications de publication de la bibliothèque fournie.
- `python -m axoltek.home.libbuild --out <dir> ...` reconstruit la bibliothèque à partir de clones git locaux réalisés par le mainteneur ; les sources sont lues comme des données non fiables et `--exclude-licence GPL-3.0-only` produit une version uniquement sous licences permissives.
- `python -m axoltek.home.pack verify <file.axopack>` vérifie un paquet de bibliothèque signé (`build` et `keygen` sont réservés au mainteneur ; la clé privée reste hors ligne). L'appareil refuse tout paquet tant que le mainteneur n'a pas créé de clé de publication, et un paquet ne contient jamais de catégories d'appareils de chauffage ou de sécurité.
- `python -m axoltek.home.menu_manifest` vérifie que les tables de menus de l'appareil correspondent à `home/menu_manifest.json`.

### Étape 5 : ce qui parvient au rapport

`home/report_log.py` conserve des lignes dans `<engagement>/assets/home-assist-log.jsonl` : changements de région, appairages, envois refusés (nombre uniquement), état du stockage de l'appareil et horloge de l'appareil non réglée. Chaque ligne passe d'abord par `raw_policy.sanitize_record()`, de sorte qu'aucune durée de signal brut n'atteint jamais le journal ni le rapport. Le modèle du rapport les présente dans la section Smart Home Assist. Les verdicts des captures de l'appareil passent par `axoltek-device-and-rf-assessment`.

## Exécuter avec Axoltek

- **Via l'interface graphique :** sélecteur de profil d'organisation (`home` ou `small-office`), puis le déroulement habituel d'analyse et de rapport ; pour Smart Home Assist, le panneau **Télécommandes maison** de l'onglet sans fil (`home.title`).
- **Guide de l'appareil :** `docs/axoltek-tutorial/<lang>/infrared.md` (Trouver mon code, import, télécommandes de la maison, pompe à chaleur / climatiseur, pièces).
- **Résultats :** les constats et le rapport de la mission ; `assets/home-assist-log.jsonl`.
- **Tier :** la vérification relève du Tier 1. Chaque envoi est une action de l'utilisateur sur l'appareil et n'est jamais automatisé.
- **Aspects juridiques :** [docs/LEGAL.md section 3](../../../../../docs/LEGAL.md) (radio et émission) et section 9 (licence de l'appareil et du micrologiciel).

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers et noms de compétences restent en anglais. Le tableau ci-dessous donne le texte exact des libellés de l'interface.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `home.title` | Home remotes (Find my code, import, installed remotes) | Télécommandes maison (Trouver mon code, import, télécommandes installées) |
<!-- labels:end -->
