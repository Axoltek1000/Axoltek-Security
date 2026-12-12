<!-- translation: lang=fr source=plugins/network-assessment/skills/ot-ics-and-iot-security/SKILL.md source-sha256=5c7088d05e6f status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Posture de sécurité OT / ICS, bâtiment intelligent et IoT

Les technologies opérationnelles (OT), les systèmes de gestion technique du bâtiment (CVC,
contrôle d'accès par badge, vidéosurveillance, onduleurs, ascenseurs) et les systèmes de
contrôle industriel (automates PLC, RTU, IHM) convergent de plus en plus avec les réseaux
informatiques de l'entreprise. Or les protocoles OT historiques (Modbus, BACnet, DNP3,
S7comm, EtherNet/IP) n'ont pas d'authentification native, et les piles TCP/IP embarquées
fragiles peuvent planter ou mettre en défaut des machines physiques si elles subissent des
analyses de ports ou de vulnérabilités agressives.

**Prérequis :** `scope-and-authorization` validé et travail sous `safety-ruleset`. **RÈGLE DE
SÉCURITÉ CRITIQUE :** l'analyse active des versions (`nmap -sV`, `-O`, `--script vuln`) est
**strictement interdite** contre les sous-réseaux OT/ICS/SCADA, sauf si elle est
explicitement incluse dans le périmètre et approuvée dans le cadre de la gestion des
changements Tier 3, pendant un arrêt programmé de l'installation.

## Tier 1 — Revue passive et non intrusive de l'architecture et de la segmentation
1. **Audit de la frontière IT / OT et de la segmentation selon le modèle de Purdue :**
   - Examinez les règles de pare-feu, les ACL des routeurs et les tables de VLAN entre
     l'informatique d'entreprise (niveaux Purdue 4/5), la DMZ industrielle (niveau 3.5), la
     supervision (niveau 3) et les équipements de contrôle/de terrain (niveaux 0–2).
   - Vérifiez qu'**aucune connexion Internet directe, entrante ou sortante,** n'existe depuis
     les sous-réseaux OT/GTB, et que tous les flux de télémétrie IT vers OT traversent une
     diode de données, un hôte de rebond ou un intermédiaire durci dans la DMZ industrielle.
2. **Découverte passive et détection des débordements sur le LAN d'entreprise :**
   - Depuis le réseau informatique de l'entreprise (sans sonder directement les sous-réseaux
     OT), consultez les caches ARP, les baux DHCP, les diffusions mDNS/SSDP et les tables MAC
     des commutateurs (recherche du fabricant par OUI) pour repérer les équipements OT/IoT
     branchés par erreur sur des VLAN standard d'entreprise/utilisateurs.
   - Identifiez les ports industriels/de gestion du bâtiment exposés et joignables depuis les
     postes de travail de l'entreprise : Modbus TCP (`:502`), Siemens S7comm (`:102`),
     BACnet/IP (`:47808` UDP), EtherNet/IP (`:44818`), DNP3 (`:20000`), OPC UA (`:4840`),
     MQTT (`:1883/:8883`), caméras RTSP (`:554`) et SNMPv1/v2c (`:161`).
3. **Accès à distance des prestataires et postes d'ingénierie :**
   - Auditez la façon dont les prestataires tiers (CVC, ascenseurs, production) se connectent
     (signalez les comptes TeamViewer/AnyDesk partagés ou les VPN non surveillés ; exigez une
     MFA résistante à l'hameçonnage et un enregistrement des sessions juste-à-temps via un
     bastion PAM).

## Tier 2 — Vérification de la frontière approuvée par l'opérateur
Nécessite une approbation explicite de l'opérateur dans `approvals.json` :
1. **Vérification des ACL du pare-feu entre zones (depuis l'IT vers le pare-feu de frontière
   OT) :**
   - Vérifiez depuis un poste de travail d'entreprise standard que le pare-feu de frontière
     OT rejette les tentatives de connexion TCP non autorisées vers les ports de contrôle
     industriel (`:102`, `:502`, `:44818`, `:47808`).

## Tier 3 — Vérification de la télémétrie OT, fortement restreinte, pendant une fenêtre d'arrêt
Nécessite la double validation Administrateur + RSSI + responsable d'usine/des installations,
l'information du SOC et une fenêtre de maintenance programmée :
1. **Vérification de la NDR OT et de la détection d'anomalies de protocole :**
   - Rejouez une capture sûre (safepcap) ou exécutez une requête d'état IHM en lecture seule
     approuvée par le fournisseur pour confirmer que la solution de détection et réponse
     réseau OT (Nozomi, Claroty, Dragos, Defender for IoT) alerte le SOC.

## Références aux référentiels
- **ISA/IEC 62443 :** zones et conduits, exigences fondamentales (FR 1–7), niveaux de sécurité
  (SL 1–4)
- **NIST SP 800-82 Rev. 3 :** guide de sécurité des technologies opérationnelles (OT) et
  architecture de référence de Purdue
- **MITRE ATT&CK for ICS :** `T0886` (Remote Services), `T0855` (Unauthorized Command
  Message), `T0866` (Exploitation of Remote Services)
- **CIS Controls v8 et NZISM :** Control 1 (inventaire des actifs de l'entreprise), Control 12
  (gestion de l'infrastructure réseau), Control 13 (surveillance du réseau)


## L'exécuter avec Axoltek

**Méthodologie uniquement, sans automatisation intégrée** pour les contrôles des protocoles
OT. Axoltek ne dispose d'aucune sonde Modbus, BACnet, S7comm, DNP3 ou EtherNet/IP, et ne doit
pas être dirigé vers des sous-réseaux OT avec une analyse active des versions (voir la règle de
sécurité ci-dessus).

Ce en quoi Axoltek aide :

- **Garder l'OT hors de l'analyse.** Placez les sous-réseaux OT/ICS/GTB sous `outOfScope`
  dans `engagement/scope.json` via **01 · Périmètre & mission** (clé de libellé
  `gui.card_scope`, help id `scope`). Le hors-périmètre l'emporte toujours ; le contrôle
  refuse donc toute commande qui les toucherait.
- **Détection des débordements depuis le côté IT.** Une exécution Tier 1 normale (**Lancer
  l'évaluation de sécurité**, `gui.btn_run`, help id `run.controls`) sur les plages de
  l'entreprise consigne dans `assets/inventory.json` tout port industriel ou de gestion du
  bâtiment exposé. Examinez ce fichier à la recherche de `502`, `102`, `47808`, `44818`,
  `20000`, `4840`, `1883`/`8883`, `554` et `161`. Axoltek ne produit pas de constat OT dédié
  pour ces ports : rédigez le constat à la main.
- **Jamais de modification automatique.** Les planificateurs de remédiation et d'anneaux de
  correctifs classent les actifs OT comme à ne jamais toucher automatiquement : toute
  modification les concernant nécessite une approbation Tier 3.

**En ligne de commande.** `./tools/easy-run.ps1 -Tier 1` uniquement sur les plages IT.
N'utilisez pas `Invoke-SafeScan.ps1` contre des adresses OT.

**Où se trouvent les résultats.** `assets/inventory.json`, `evidence/`, `activity-log.md` ;
vos constats rédigés à la main vont dans `findings/`.

**Tier.** La revue passive relève du Tier 1, la vérification de la frontière du Tier 2, et
toute vérification de la télémétrie OT du Tier 3 avec les validations indiquées ci-dessus.

**Comment vérifier.** Confirmez que les plages OT apparaissent sous `outOfScope` dans
`scope.json` et que `activity-log.md` ne montre aucune commande les visant.

---

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers
et noms de compétences restent en anglais. Le fichier `SKILL.md` en anglais fait foi.

## Libellés de l'interface graphique

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Périmètre & mission |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Périmètre & mission |
| `gui.btn_run` | Run Security Assessment | Lancer l'évaluation de sécurité |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Lancer, Arrêt d'urgence et Recommencer |
<!-- labels:end -->
