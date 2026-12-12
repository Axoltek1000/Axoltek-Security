<!-- translation: lang=fr source=plugins/assessment-orchestrator/skills/distributed-scanning/SKILL.md source-sha256=a98bcdb3ebbb status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Analyse distribuée (plusieurs sites, un seul rapport)

Certains réseaux ne peuvent pas être observés depuis un seul endroit : un siège, un VLAN de
centre de données et une agence, chacun derrière son propre pare-feu. L'analyse distribuée
place un petit ordinateur **collecteur** dans chaque segment et conserve un **agrégateur** au
centre. Chaque collecteur exécute la mission habituelle, protégée par le contrôle, pour sa
propre part du périmètre. L'agrégateur se contente de lire ce que les collecteurs renvoient,
vérifie que rien n'a été modifié en route et produit un seul rapport.

**Prérequis :** `scope-and-authorization` a été validé pour **l'ensemble** du parc et le
périmètre maître est signé par un humain. Chaque collecteur respecte `safety-ruleset`
exactement comme une exécution locale.

## Le principe de sécurité en une ligne

La distribution **découpe** le périmètre autorisé ; elle ne **l'élargit** jamais. Une part qui
mentionne une adresse hors du périmètre maître fait refuser tout le découpage, sans aucune
sortie partielle. Le contrôle de chaque collecteur applique ensuite sa part comme n'importe
quel périmètre local.

Ce qui est transmis tel quel à chaque collecteur : la liste hors périmètre, le plafond de
débit, la fenêtre de test et les périodes d'interdiction, la conservation, la gouvernance
Tier 3, l'indicateur `STOP` (par collecteur), le verrou de collecte authentifiée
(`credentialedScope`, l'enregistrement `authorization` et le choix des référentiels), ainsi que
le registre de preuves en ajout seul et chaîné par hachage.

Ce qui ne voyage jamais dans une part ou un paquet : les mots de passe, les clés ou les
phrases secrètes. L'opérateur de chaque collecteur saisit les informations de connexion pour
sa propre exécution, dans l'interface graphique ou dans son propre terminal. Ne les demandez
jamais dans la conversation.

## Fonctionnement

1. **Planifier le découpage.** Rédigez `scope.master.json` (schéma
   `axoltek.distributed-scope/1`) : l'ensemble du parc autorisé plus une liste `collectors`
   qui attribue à chaque collecteur un `id`, une étiquette `site` et ses `inScopeCidrs` /
   `inScopeHosts`. Un humain le relit.
2. **Approuver les identités des serveurs une seule fois, de façon centralisée (contrôles
   authentifiés Linux uniquement).** Les clés d'hôte SSH sont approuvées sur la mission
   maître. Le découpage ne transmet à chaque collecteur que les clés approuvées de ses propres
   hôtes et lie ce fichier à la part signée ; ainsi, un fichier de clés substitué en transit
   bloque le collecteur SSH. Un collecteur dont la part est arrivée avec des clés ne peut pas
   approuver de nouvelles clés localement : approuvez-les sur la mission maître et refaites le
   découpage.
3. **Découper et signer.** `New-CollectorScope.ps1` écrit un `<id>/scope.json` par collecteur
   et, avec `-SignWith`, signe chacun avec la clé de l'opérateur afin que le contrôle du
   collecteur vérifie la signature avant toute exécution. Signez toujours : un dossier de part
   non signé pourrait être altéré en transit.
4. **Exécuter chaque collecteur.** Copiez la part sur le collecteur et lancez-y la mission
   habituelle (interface graphique ou `run-engagement.ps1`). Les règles de tier s'appliquent
   par collecteur : les tâches Tier 2 nécessitent l'approbation humaine propre à ce
   collecteur.
5. **Exporter un paquet signé.** `Export-CollectorBundle.ps1` regroupe la mission terminée
   (part du périmètre, chaîne et fichiers de preuves, actifs, constats, journal d'activité)
   dans un seul `.tgz` et signe son manifeste avec la clé du collecteur. Il refuse d'écrire
   dans un dossier synchronisé avec le cloud.
6. **Déplacer les paquets hors ligne.** Copiez les fichiers `.tgz` vers l'agrégateur au moyen
   d'un support amovible ou d'un autre transfert de fichiers approuvé. Aucun transport réseau
   entre les collecteurs et l'agrégateur n'existe encore.
7. **Agréger.** `Invoke-Aggregator.ps1` vérifie la signature de chaque paquet avec la clé
   publique épinglée de ce collecteur, revérifie le hachage du contenu, parcourt la chaîne de
   hachage des preuves et recalcule le hachage de chaque fichier. Un paquet qui échoue à une
   vérification est **mis en quarantaine** et exclu du rapport, et le code de sortie est non
   nul. Les paquets valides sont fusionnés par collecteur (`evidence/collectors/<id>/`,
   `assets/<id>/` et fichiers `findings/<id>__<name>`), la chaîne de chaque collecteur est
   conservée octet pour octet, et l'agrégateur écrit par-dessus sa propre chaîne de
   pointeurs. Il exécute ensuite la correspondance de vulnérabilités hors ligne sur les données
   fusionnées (aucun contact avec une cible) et produit un seul rapport comprenant une section
   de couverture par collecteur.

## Un rapport honnête

- Indiquez quels collecteurs ont été acceptés et lesquels ont été mis en quarantaine, et
  pourquoi. Un site en quarantaine est **non évalué** dans ce rapport, et non « sain ».
- L'ensemble des « plages évaluées » est l'union de ce que les collecteurs ont réellement
  exécuté, jamais le périmètre maître par défaut.
- Les hôtes qu'un collecteur a trouvés hors de sa part restent des **propositions** sur ce
  collecteur. Pour les couvrir, un humain élargit le périmètre maître et refait le découpage.
- Une signature montre qu'un paquet provient du détenteur de la clé de ce collecteur et n'a
  pas été modifié ensuite. Elle ne prouve pas que l'ordinateur collecteur lui-même était
  digne de confiance.

## L'exécuter avec Axoltek

**Dans l'interface graphique.** Il n'existe pas encore de carte d'analyse distribuée dans
l'interface graphique. Chaque collecteur utilise l'interface habituelle pour sa propre
exécution (**01 · Périmètre & mission**, `gui.card_scope`, help id `scope` ; **Lancer
l'évaluation de sécurité**, `gui.btn_run`, help id `run.controls`), avec sa part copiée comme
`scope.json` de la mission. Le découpage, l'export et l'agrégation se font aujourd'hui en
ligne de commande.

**En ligne de commande.** Exécutez depuis la racine du dépôt (les commandes `python -m`
depuis `tools/`) :

| Étape | Commande |
|---|---|
| Découper le périmètre maître (refus par défaut) et signer chaque part | `./tools/runner/New-CollectorScope.ps1 -MasterPath <master>/scope.master.json -OutDir <slices folder> -SignWith <operator key PEM> -PromptPassphrase` |
| Même découpage sans signature (laboratoire uniquement) | `python -m axoltek.distributed.scope_split <master>/scope.master.json <slices folder>` |
| Exécuter sur chaque collecteur : planifier, puis exécuter | `./tools/runner/run-engagement.ps1 -EngagementDir <folder> -ScopePath <folder>/scope.json`, puis ajoutez `-Execute` |
| Exporter le paquet signé sur chaque collecteur | `./tools/runner/Export-CollectorBundle.ps1 -EngagementDir <folder> -CollectorId <id> -OutDir <bundle folder> -Site <site label> -KeyPath <collector key PEM> -PromptPassphrase` |
| Vérifier un paquet avant de l'envoyer | `python -m axoltek.distributed.bundle verify --bundle <file>.tgz --collector-id <id> --pubkey <collector public key PEM>` |
| Agréger et produire un seul rapport | `./tools/aggregator/Invoke-Aggregator.ps1 -TrustFile <collectors.trust.json> -MergedDir <merged folder> -RenderHtml <bundle1>.tgz <bundle2>.tgz` |
| Vérifier n'importe quelle chaîne de preuves | `python -m axoltek.distributed.chain_verify <folder>/evidence/evidence-manifest.jsonl` |
| Exercice avec des données fictives (aucune analyse, pas un livrable) | `python -m axoltek.distributed.demo <empty practice folder>` |

Le fichier de confiance liste la clé publique de chaque collecteur :
`{"schema": "axoltek.collector-trust/1", "collectors": [{"id": "<id>", "pubkey": "<path to .pem>"}]}`.
Il n'existe pas encore de commande de génération de clés : créez les clés Ed25519 du
collecteur et de l'opérateur avec les outils de gestion de clés habituels de votre
organisation, et gardez les clés privées hors des dossiers partagés ou synchronisés.
N'utilisez jamais `-AllowUnsigned` ni `-DemoMode` sur une mission réelle.

**Où se trouvent les résultats.** Parts : `<slices folder>/<id>/scope.json` (plus
`scope.json.sig` et, lorsque des clés ont été approuvées sur la mission maître, le fichier
filtré `credentialed/ssh-host-keys.json`). Paquets :
`<bundle folder>/collector-<id>-<engagement>-<time>.tgz`. Mission fusionnée :
`<merged folder>/evidence/collectors/<id>/evidence-manifest.jsonl` (chaque chaîne d'origine),
`<merged folder>/evidence/evidence-manifest.jsonl` (la chaîne de pointeurs de l'agrégateur)
et le rapport dans `<merged folder>/report/`.

**Tier.** Le découpage, l'export, la vérification et l'agrégation ne touchent aucune cible et
ne nécessitent aucun tier. Chaque exécution de collecteur est en Tier 1, 2 ou 3 selon sa
propre part et ses propres approbations.

**Comment vérifier.** `New-CollectorScope.ps1` refuse, sans aucune sortie, dès qu'une part
dépasse le périmètre maître. `Invoke-Aggregator.ps1` renvoie un code non nul si un paquet a
été mis en quarantaine ; lisez sa sortie JSON (`accepted` et `quarantined` ; chaque entrée en
quarantaine liste ses `errors`). La section d'intégrité des preuves du rapport montre la chaîne
de chaque collecteur accepté comme intacte. `chain_verify` et `bundle verify` ne renvoient `0`
que si tout est vérifié.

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
