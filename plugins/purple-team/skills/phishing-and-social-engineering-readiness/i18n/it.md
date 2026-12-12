<!-- translation: lang=it source=plugins/purple-team/skills/phishing-and-social-engineering-readiness/SKILL.md source-sha256=4bca49188b2b status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Preparazione contro phishing e ingegneria sociale (Phishing and Social Engineering Readiness)

> Traduzione automatica, in attesa di revisione da parte di un madrelingua. Fa fede il file `SKILL.md` in inglese. Comandi, opzioni, nomi di file e nomi delle skill restano in inglese. Le etichette esatte dell'interfaccia grafica sono nella tabella «Etichette dell'interfaccia grafica» in fondo.

Il phishing è il principale vettore reale di accesso iniziale per la pubblica amministrazione,
quindi il livello umano va misurato come qualsiasi altro controllo. Questa skill esegue
simulazioni di phishing autorizzate e misurazioni della consapevolezza per capire come
reagiscono le persone (quante cliccano, quante segnalano, con quale rapidità) e trasforma il
risultato in formazione e processi migliori, trattando il personale come la difesa
dell'organizzazione e non come il suo bersaglio.

**Prerequisiti:** il controllo del perimetro è superato; la popolazione destinataria, le
esclusioni e le approvazioni sono registrate in `engagement/scope.md`; si opera nel rispetto
di `safety-ruleset`. Progettare le campagne e analizzare i risultati aggregati è lavoro
preparatorio. **Inviare qualsiasi cosa a personale reale è Tier 2**: approvazione esplicita
prima del lancio, con il via libera di direzione, HR e comunicazione interna (e, dove
pertinente, informando sindacati o rappresentanze dei lavoratori). Le pagine di destinazione
non devono mai acquisire password reali: raccogliere solo l'evento di clic/invio, non
conservare mai credenziali (Vietato). Nessun bersaglio punitivo verso persone nominate;
riferire in forma aggregata.

## Progettare la campagna in modo etico

- Ottenere prima le approvazioni: lo sponsor dirigenziale, HR e la comunicazione interna
  devono approvare perimetro, tempistica e messaggi; informare sindacati o rappresentanze dei
  lavoratori dove pertinente.
- Progettare scenari di difficoltà realistica legati a minacce reali ed evitare esche dannose
  (esuberi, bonus, lutti, salute) che compromettono fiducia e benessere.
- Concordare in anticipo il piano per il benessere: nessuna umiliazione, risultati riservati e
  un messaggio chiaro che l'esercizio misura il sistema, non il valore delle singole persone.

## Eseguire simulazioni autorizzate in sicurezza

- Strumenti gestiti dal team: Gophish per l'invio autorizzato delle campagne e il
  tracciamento degli eventi. Registrare strumento + versione e lo scenario usato.
- Le pagine di destinazione acquisiscono solo l'evento comportamentale (visita della pagina,
  clic sul link e "avrebbe inviato") e non devono accettare, trasmettere o conservare alcuna
  credenziale reale. Eliminare e scartare qualsiasi cosa venga digitata in un campo.
- Rendere la formazione immediata: al clic, reindirizzare a una pagina formativa breve e
  incoraggiante invece che a un vicolo cieco.

## Misurare e guidare la formazione, non la punizione

- Misurare il tasso di clic, il tasso di segnalazione (la metrica più importante: le persone
  usano il pulsante di segnalazione?) e il tasso simulato di invio delle credenziali, oltre al
  tempo di segnalazione.
- Riferire a livello di team o aggregato; non classificare né nominare mai le singole persone.
  Usare i risultati per mirare la formazione sulla consapevolezza, ottimizzare il flusso di
  segnalazione e giustificare i controlli tecnici (MFA, filtraggio della posta), non per
  sanzionare qualcuno.

## Registrare i rilievi

Scrivere ciascun rilievo in `engagement/findings/` secondo lo schema di `risk-scoring`: che
cosa, dove (popolazione aggregata e fasce per reparto, nessuna persona nominata), evidenza
(tassi di clic/segnalazione/invio, tempo di segnalazione; mai credenziali acquisite), impatto
sul business (probabilità di accesso iniziale), risoluzione (formazione sulla consapevolezza,
adozione del pulsante di segnalazione, MFA e filtraggio della posta) e riferimenti ai framework
(NIST CSF 2.0 Protect — consapevolezza e formazione, CIS Control 14 "Security Awareness and
Skills Training", sicurezza del personale NZISM, NZ PSR).

## Eseguirlo con Axoltek

Solo metodologia, nessuna automazione integrata. Axoltek non invia, non traccia e non valuta
campagne di phishing e non ha alcuna attività Tier 2 per questa skill.

Che cosa offre:

- La scheda **"Strumenti di sicurezza"** (etichetta `gui.card_tools`, help `tools`; avviare la
  dashboard con `tools/easy-run.ps1 -Gui`) può installare Gophish, proposto con un avviso di uso
  autorizzato. Eseguire una campagna resta un passaggio Tier 2 gestito dal team, con le
  approvazioni indicate sopra.
- Registri a mano i risultati della campagna come rilievi aggregati in `engagement/findings/`
  (nessun nome, nessuna credenziale acquisita). Poi rigeneri il report con
  `./tools/build-report.ps1 -EngagementDir ./engagement`; i report generati finiscono in
  `report/`.
- Per verificare che la protezione contro lo spoofing delle e-mail funzioni (SPF, DKIM, DMARC),
  il che riduce la probabilità che un phishing reale arrivi a destinazione, usi
  `email-and-domain-security`. L'attività Tier 2 di Axoltek `T2-EMAIL-SPOOFCHECK-01`
  appartiene a quella skill.

**Come verificare il risultato:** il report mostra i Suoi rilievi aggregati esattamente come li
ha registrati. Axoltek non verifica i numeri della campagna, quindi indichi nel campo evidenza
da dove provengono (strumento, versione, date della campagna).

## Tutele

- Non inviare nulla a personale reale senza approvazione Tier 2 e via libera di
  direzione/HR/comunicazione; rispettare le esclusioni e le tempistiche concordate.
- Non acquisire, trasmettere o conservare mai credenziali reali: registrare solo l'evento;
  nessuna esca dannosa o ingannevole che nuoccia al benessere.
- Nessun report punitivo o a livello individuale; solo dati aggregati. Registrare ogni campagna
  in `activity-log.md`; segnalare i passi incerti tramite `engagement-orchestrator`.

**Lingua.** Se l'utente scrive in italiano, risponda in italiano, usando la formulazione di
questo file e le etichette esatte dell'interfaccia grafica riportate nella tabella seguente.
Comandi, opzioni, nomi di file e nomi delle skill restano in inglese.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `gui.card_tools` | Security Tools | Strumenti di sicurezza |
<!-- labels:end -->
