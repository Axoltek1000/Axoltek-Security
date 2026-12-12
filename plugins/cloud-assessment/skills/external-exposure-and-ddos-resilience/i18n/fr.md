<!-- translation: lang=fr source=plugins/cloud-assessment/skills/external-exposure-and-ddos-resilience/SKILL.md source-sha256=e0786a7d1de3 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Exposition externe et résilience aux attaques DDoS

Ce qui fait face à Internet est ce qu'un attaquant voit en premier. Cette compétence inventorie
de façon non intrusive la surface d'attaque externe de l'organisation elle-même, puis évalue si
sa périphérie *résisterait* à une inondation volumétrique ou applicative, en s'appuyant
entièrement sur une revue d'architecture et de configuration, sans générer de charge.

**Prérequis :** périmètre validé, domaines/plages IP/services du périmètre listés dans
`engagement/scope.md`, et travail sous `safety-ruleset`. La reconnaissance passive et la revue
de configuration/d'architecture en lecture seule relèvent du Tier 1 (autonome). Toute sonde
active au-delà de la reconnaissance passive (analyse de ports, interrogation de services) relève
du Tier 2 (approbation humaine) et doit respecter la politique de tests du fournisseur. **La
résilience aux attaques DDoS s'évalue UNIQUEMENT par une revue de conception et de
configuration.** Lancer ou simuler une attaque par déni de service, faire des tests de charge
jusqu'à la panne ou mener tout test de stress/d'inondation réel contre l'environnement est
interdit à tous les tiers, sans exception.

## Cartographier la surface d'attaque externe (non intrusif)

1. **D'abord la découverte passive.** OSINT, journaux de transparence des certificats, DNS
   passif, WHOIS et recherche publique pour énumérer les domaines, sous-domaines et hôtes, et
   faire ressortir les actifs oubliés ou fantômes sans les toucher.
2. **Services exposés.** À partir de sources passives et de registres, cataloguez les services,
   ports et interfaces d'administration exposés sur Internet qui ne devraient pas être publics.
   L'analyse active des ports/services pour confirmer relève du Tier 2 : obtenez l'approbation et
   respectez les règles de test d'AWS/Azure/GCP (certaines analyses exigent une notification
   préalable au fournisseur).
3. **Posture TLS/DNS/messagerie.** Versions TLS, suites de chiffrement et hygiène des
   certificats ; DNSSEC ; et authentification de la messagerie : alignement et stratégie SPF,
   DKIM, DMARC.

## Évaluer la résilience DDoS (revue d'architecture, aucune attaque)

Examinez la *conception*, preuves de configuration et documentation à l'appui :

- **Absorption en amont.** Présence et couverture d'un CDN / WAF / service géré de protection
  DDoS (par exemple protection DDoS native du cloud, fournisseur de nettoyage de trafic) devant
  les serveurs d'origine ; distribution anycast.
- **Protection de l'origine.** Masquage de l'origine (origines non résolvables/routables
  directement), liste d'autorisation d'IP limitée au CDN/au service de nettoyage, et fuite
  éventuelle de chemins directs vers l'origine.
- **Élasticité et marge.** Stratégies de mise à l'échelle automatique, marge de capacité et
  limitation de débit / limites de connexions au niveau 7.
- **Processus.** Procédures d'incident, SLA et voies d'escalade des fournisseurs, et bascule
  testée : la résilience relève de Respond/Recover, pas seulement de la prévention.

## Évaluer les défenses contre les bots et au niveau applicatif

Couverture des règles WAF, limitation du débit des requêtes et défenses contre le bourrage
d'identifiants (credential stuffing) et l'extraction automatisée (scraping) ; posture CAPTCHA /
défi JavaScript. Notez les mesures de sécurité existantes comme facteurs compensatoires : des
pare-feu périmétriques et un courtier d'accès zero trust (par exemple Zscaler) placé devant les
applications internes réduisent l'exposition directe et doivent être pris en compte là où ils
s'appliquent réellement.

## Consigner les constats

Écrivez chacun dans `engagement/findings/` selon le schéma de `risk-scoring` : quoi, où
(actif/domaine masqué), preuve (source passive ou référence de configuration/d'architecture,
jamais la sortie d'une attaque), impact métier, correction et références aux référentiels :
NZISM ; CIS Controls v8 12 (Network Infrastructure Management) et 13 (Network Monitoring and
Defense) ; NIST CSF 2.0 Protect/Detect/Respond/Recover (résilience) ; NZ PSR. Dédupliquez par
cause racine et marquez les éléments non vérifiés comme `candidate` (plausibles).

## Garde-fous

- Pas de test de charge jusqu'à la panne, pas de DoS/stress/inondation réel, pas de simulation
  de botnet ou d'amplification, jamais (interdit). Les conclusions sur la résilience viennent de
  la conception et de la configuration.
- Restez passif par défaut ; toute sonde active relève du Tier 2 et est soumise à la politique de
  tests d'intrusion du fournisseur, avec notification si nécessaire.
- Ne soumettez jamais de formulaires, d'identifiants ni de données à des points d'accès
  découverts. Consignez les étapes actives dans `activity-log.md`.
- Associez cette compétence à `cloud-posture-review` pour l'exposition du plan de contrôle,
  tirez l'inventaire de `asset-discovery`, notez via `risk-scoring` et rendez compte à
  `engagement-orchestrator`.

## L'exécuter avec Axoltek

Axoltek automatise une partie de la cartographie de l'exposition. **La résilience aux DDoS et
aux bots ne relève que de la méthode, sans automatisation intégrée** : Axoltek ne génère jamais
de charge et n'a aucune fonction de stress ou d'inondation.

**1. Prouvez d'abord la propriété.** Axoltek refuse de toucher une adresse ou un domaine public
sur Internet, à n'importe quel tier, tant que l'opérateur n'a pas prouvé qu'il en est
propriétaire. La preuve est un enregistrement DNS TXT `axoltek-verify=<token>` (ou un fichier
`/.well-known/axoltek-verify.txt` sur un hôte) et reste valable 30 jours. C'est la protection
qui empêche d'utiliser la boîte à outils contre les systèmes de quelqu'un d'autre : ne suggérez
jamais de moyen de la contourner.

- Interface graphique : **Défense contre les adversaires IA** (`aad.title`, help id `aad`) →
  **Vérification de propriété (cibles publiques)** (`aad.own_title`, help id `aad.ownership`).
  Cliquez sur **Créer un jeton (s'il manque)** (`aad.own_new_token`), publiez l'enregistrement
  TXT, puis cliquez sur **Vérifier le DNS TXT maintenant** (`aad.own_verify`).
- Ligne de commande, depuis le dossier `tools` :
  `python -m axoltek.ownership.verify new-token --scope <engagement>/scope.json`, puis
  `python -m axoltek.ownership.verify verify --scope <engagement>/scope.json`, et
  `python -m axoltek.ownership.verify check --scope <engagement>/scope.json --target <host or address>`
  pour savoir si une cible donnée est autorisée.
- Résultat : `ownership/ownership-verification.json` dans le dossier de la mission.

**2. Ce qui s'exécute automatiquement.**

- *Posture de messagerie et DNS* (SPF, DMARC, sélecteurs DKIM courants, MTA-STS, DNSSEC) pour les
  domaines de `inScopeDomains`, au Tier 1. Voir `email-and-domain-security` pour le détail et
  les lacunes.
- *Règles de pare-feu cloud ouvertes sur Internet* (groupes de sécurité AWS et NSG Azure qui
  autorisent `0.0.0.0/0` vers des ports d'administration ou de base de données) : elles
  proviennent des collecteurs cloud en lecture seule, au Tier 2. Voir
  `cloud-control-plane-collection`.
- *Découverte des ports et services* des cibles publiques du périmètre : elle fait partie de
  l'évaluation normale une fois la propriété prouvée. Axoltek l'autorise au Tier 1 pour les
  cibles possédées, mais cette compétence conserve la règle plus stricte ci-dessus : obtenez
  l'approbation explicite d'une personne avant de diriger une analyse vers des adresses
  publiques, et respectez la politique de tests du fournisseur cloud.

**3. Ce qui n'est pas automatisé.** La découverte de portails oubliés par la transparence des
certificats n'existe que sous forme de fonction de bibliothèque verrouillée, sans client réseau
intégré ni point d'entrée dans l'interface graphique ou en ligne de commande ; elle est décrite
dans `cloud-control-plane-collection`. Le DNS passif, WHOIS, l'OSINT, la revue des suites de
chiffrement TLS en périphérie, la revue du WAF et de la gestion des bots, ainsi que toute la
revue d'architecture DDoS restent manuels, comme décrit dans les sections ci-dessus.

**Tier.** Preuve de propriété et revue passive : Tier 1. Collecte cloud : Tier 2 (authentifiée).
Sonde active au-delà de l'analyse normale des cibles possédées : Tier 2, approuvé par une
personne. Tout test de charge ou d'inondation : interdit.

**Parcours dans l'interface graphique pour l'exécution.** **01 · Périmètre & mission**
(`gui.card_scope`, help id `scope`) → **02 · Niveau d'exécution & gouvernance**
(`gui.card_tier`, help id `tier`) → **Lancer l'évaluation de sécurité** (`gui.btn_run`) →
résultats dans **04 · Livrables & hub exécutif** (`gui.card_deliverables`, help id
`deliverables`).

**Ligne de commande pour l'exécution.** Depuis le dossier `tools` : `./easy-run.ps1 -Tier 1`
(ajoutez `-ScanProfile Quick` pour un premier passage plus léger), puis
`./build-report.ps1 -EngagementDir <engagement>` pour régénérer le rapport.

**Où se trouvent les résultats.** `ownership/ownership-verification.json`,
`assets/inventory.json` (hôtes et ports découverts), `assets/email-domain-posture.json`,
`findings/` (un fichier Markdown par constat) et `report/posture-report.html`.

**Comment vérifier.**
`python -m axoltek.ownership.verify status --scope <engagement>/scope.json` liste chaque preuve
comme `VALID` ou `INVALID/EXPIRED`. Une cible publique sans preuve valide est refusée par la
protection d'analyse (le refus apparaît dans le journal d'exécution). Une cible refusée n'a pas
été évaluée : ne la signalez jamais comme « saine ». Consignez vous-même les preuves de la revue
DDoS (schémas d'architecture, paramètres des fournisseurs, procédures) sous
`engagement/findings/`.

---

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers
et noms de compétences restent en anglais. Le fichier `SKILL.md` en anglais fait foi.

## Libellés de l'interface graphique

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `aad.title` | AI-Adversary Defence | Défense contre les adversaires IA |
| `help.aad.title` | AI-Adversary Defence | Défense contre les adversaires IA |
| `aad.own_title` | Ownership verification (public targets) | Vérification de propriété (cibles publiques) |
| `help.aad.ownership.title` | Ownership verification | Vérification de propriété |
| `aad.own_new_token` | Create token (if missing) | Créer un jeton (s'il manque) |
| `aad.own_verify` | Check DNS TXT now | Vérifier le DNS TXT maintenant |
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Périmètre & mission |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Périmètre & mission |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Niveau d'exécution & gouvernance |
| `help.tier.title` | 02 · Execution Tier | 02 · Niveau d'exécution |
| `gui.btn_run` | Run Security Assessment | Lancer l'évaluation de sécurité |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Livrables (rapports) |
<!-- labels:end -->
