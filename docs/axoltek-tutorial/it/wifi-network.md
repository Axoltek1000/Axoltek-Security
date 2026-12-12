<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Wi-Fi e strumenti di rete

[Torna all'indice della guida](index.md)

Lingue: [English](../en/wifi-network.md) · [Español](../es/wifi-network.md) · [Français](../fr/wifi-network.md) · [Deutsch](../de/wifi-network.md) · [Italiano](../it/wifi-network.md) · [Português](../pt/wifi-network.md) · [日本語](../ja/wifi-network.md) · [한국어](../ko/wifi-network.md) · [简体中文](../zh-Hans/wifi-network.md) · [繁體中文](../zh-Hant/wifi-network.md)

Il menu 1 controlla il Wi-Fi intorno a te e, quando il dispositivo è collegato alla tua rete, la sorveglia per individuare intrusi.

In modalità Bluetooth, scegliere una qualsiasi voce Wi-Fi riavvia prima il dispositivo in modalità normale (circa 10 s). Gli strumenti LAN, Net diagnostics e WireGuard attendono poi fino a 20 s che il dispositivo si colleghi al Wi-Fi salvato.

<!-- feature: wifi-scan -->
## Scansionare e ispezionare gli access point

**Dove si trova:** `1. [Wi] Wi-Fi/Network` > `1. Scan & Inspect APs`

<!-- section: what -->
### Cosa fa

Elenca le reti Wi-Fi intorno a te (tre passaggi, attivo e passivo, fino a circa 12 s) e valuta ciascuna: aperta, WEP/WPA obsoleto, solo WPA2, nascosta o con un segnale forte che esce all'esterno.

<!-- section: when -->
### Quando usarlo

Per controllare la sicurezza del tuo Wi-Fi o vedere cosa vede un estraneo dalla strada.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Ascolta solo gli annunci delle reti; non si collega mai. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 1. Wi-Fi, evidenzia 1. Scan & Inspect APs e premi la rotella.
2. Attendi la fine della scansione (fino a circa 12 s; termina appena i passaggi sono completati).
3. Gira la rotella per scorrere le reti, a partire dalle più a rischio.
4. Premi la rotella o OK per uscire.

![Scansionare e ispezionare gli access point: la voce di menu, evidenziata](../images/wifi-scan-menu.png)

![Scansionare e ispezionare gli access point: l'elenco delle reti (nomi mascherati)](../images/wifi-scan-run.png)

<!-- section: result -->
### Cosa significa il risultato

Ogni scheda mostra la gravità (CRIT, HIGH, MED, LOW o PASS), il canale e il segnale, il punto debole (WEAK) e la correzione (FIX), ad esempio "Enable WPA3-SAE/PMF". Nelle schermate i nomi delle reti sono mascherati come WiFi-01.

<!-- section: next -->
### Cosa fare dopo

Correggi prima la rete più debole sul tuo router. Il comando vocale "scan network" avvia questa stessa scansione.

<!-- feature: wifi-sniff -->
## Ascolto di probe ed EAPOL

**Dove si trova:** `1. [Wi] Wi-Fi/Network` > `2. Probe/EAPOL Sniff`

<!-- section: what -->
### Cosa fa

Ascolta il traffico Wi-Fi per 120 secondi e conta le richieste di probe (telefoni che cercano reti note), gli scambi EAPOL (dispositivi che si collegano) e i frame di deautenticazione.

<!-- section: when -->
### Quando usarlo

Per vedere quanto "parlano" i dispositivi intorno a te o se qualcuno sta scollegando dispositivi dal Wi-Fi.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Riceve soltanto, ma conta anche i frame dei telefoni dei passanti. Raccogli solo ciò che serve al test. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 1. Wi-Fi, evidenzia 2. Probe/EAPOL Sniff e premi la rotella.
2. Guarda il conto alla rovescia (120 s). Gira la rotella per +60 s o premi BACK per fermare prima.
3. La riga 2 indica se salta tra i canali 1-13 o è fermo su un canale (ad esempio quando il dispositivo è collegato a un Wi-Fi).
4. Leggi la scheda finale e premi la rotella o OK.

![Ascolto di probe ed EAPOL: la voce di menu, evidenziata](../images/wifi-sniff-menu.png)

![Ascolto di probe ed EAPOL: la schermata di esecuzione mentre lavora](../images/wifi-sniff-run.png)

<!-- section: result -->
### Cosa significa il risultato

Numero di probe, EAPOL, deautenticazioni e beacon. Zero frame, nemmeno beacon, significa un luogo molto tranquillo o un guasto di ricezione Wi-Fi. I frame di deautenticazione in rosso indicano che una rete potrebbe essere sotto attacco.

<!-- section: next -->
### Cosa fare dopo

Se vedi frame di deautenticazione sulla tua rete, attiva Protected Management Frames (802.11w) sul router.

<!-- feature: wifi-portal -->
## Test di consapevolezza con captive portal

**Dove si trova:** `1. [Wi] Wi-Fi/Network` > `3. Captive Portal AP`

<!-- section: what -->
### Cosa fa

Avvia un falso hotspot Wi-Fi per ospiti con una pagina di accesso, per verificare se le persone si collegano a reti sconosciute. Conta visite e accettazioni; non chiede né conserva mai password.

<!-- section: when -->
### Quando usarlo

Solo in un'esercitazione programmata di sensibilizzazione del personale, nei tuoi locali e con autorizzazione.

<!-- section: safe -->
### È sicuro e legale?

> **TRASMETTE.** Trasmette una rete Wi-Fi a cui possono collegarsi persone reali. Usalo solo con il consenso e spegnilo subito dopo. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 1. Wi-Fi, evidenzia 3. Captive Portal AP e premi la rotella. Si apre un elenco di impostazioni; non viene ancora trasmesso nulla.
2. Facoltativo: gira fino a 2. Tpl e premi per cambiare l'aspetto della pagina.
3. Gira fino a 1. [START Captive Portal] e premi la rotella per avviarlo. Attenzione: anche scegliere 3. Preset, 4. CloneAP o 5. Custom SSID avvia l'hotspot con quel nome.
4. Alla fine scegli 1. [STOP Portal AP], poi 6. [Back to Menu].

![Test di consapevolezza con captive portal: la voce di menu, evidenziata](../images/wifi-portal-menu.png)

<!-- section: result -->
### Cosa significa il risultato

L'intestazione mostra PORTAL ON con V (visite) e C (persone che hanno accettato). Numeri alti indicano che il personale ha bisogno di formazione.

<!-- section: next -->
### Cosa fare dopo

Ferma il portale, cancella i conteggi che non ti servono e informa il personale sui rischi dei Wi-Fi sconosciuti.

<!-- feature: wifi-wids -->
## Controllo WIDS delle deautenticazioni

**Dove si trova:** `1. [Wi] Wi-Fi/Network` > `4. Deauth WIDS Check`

<!-- section: what -->
### Cosa fa

Un ascolto di 60 secondi simile allo sniff, concentrato sugli attacchi di deautenticazione (un semplice rilevatore di intrusioni wireless).

<!-- section: when -->
### Quando usarlo

Quando il Wi-Fi cade di continuo senza un motivo chiaro.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Riceve soltanto; il dispositivo non invia mai frame di deautenticazione. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 1. Wi-Fi, evidenzia 4. Deauth WIDS Check e premi la rotella.
2. Lascialo lavorare 60 s (gira per +30 s, BACK per fermare).
3. Leggi la scheda finale.

![Controllo WIDS delle deautenticazioni: la voce di menu, evidenziata](../images/wifi-wids-menu.png)

![Controllo WIDS delle deautenticazioni: la schermata di esecuzione mentre lavora](../images/wifi-wids-run.png)

<!-- section: result -->
### Cosa significa il risultato

"Deauth/WIDS Alerts" sopra zero (in rosso) significa che sono stati visti frame di deautenticazione nelle vicinanze.

<!-- section: next -->
### Cosa fare dopo

Ripeti vicino all'access point; se gli avvisi continuano, attiva 802.11w sul router e avvisa chi gestisce la rete.

<!-- feature: wifi-tripwire -->
## Trappola di rete (LAN tripwire)

**Dove si trova:** `1. [Wi] Wi-Fi/Network` > `5. LAN Tripwire`

<!-- section: what -->
### Cosa fa

Apre porte di servizio esca (come SSH, SMB, RDP) sull'indirizzo del dispositivo nella tua rete. Nessuno dovrebbe mai collegarsi, quindi ogni connessione è un allarme.

<!-- section: when -->
### Quando usarlo

Come sensore economico di allerta precoce nella rete di casa o dell'ufficio.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Ascolta solo sul dispositivo stesso e non si collega mai verso l'esterno. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Collegati prima al tuo Wi-Fi: 9. Settings > 1. Connect Local WiFi.
2. Apri 1. Wi-Fi, evidenzia 5. LAN Tripwire e premi la rotella.
3. Premi la rotella per armarla o disarmarla. Gira la rotella per scorrere gli avvisi.
4. Premi OK/BACK (o tieni premuta la rotella) per uscire; la trappola continua a lavorare in background. In modalità Bluetooth il dispositivo prima si riavvia in modalità normale e attende il Wi-Fi salvato.

![Trappola di rete (LAN tripwire): la voce di menu, evidenziata](../images/wifi-tripwire-menu.png)

<!-- section: result -->
### Cosa significa il risultato

Ogni avviso mostra l'ora, l'indirizzo del visitatore e la porta, più i primi byte inviati ("peek"). Qualsiasi avviso significa che qualcosa sta esplorando la tua rete.

<!-- section: next -->
### Cosa fare dopo

Trova l'apparecchio con quell'indirizzo. Il servizio di allerta della GUI può inviare questi avvisi al tuo telefono.

<!-- feature: wifi-baseline -->
## Fissare il riferimento della rete

**Dove si trova:** `1. [Wi] Wi-Fi/Network` > `6. Set LAN Baseline`

<!-- section: what -->
### Cosa fa

Esamina la rete con delicatezza (circa 17 richieste al secondo, per al massimo 45 s) e salva l'elenco dei dispositivi presenti ora. La scansione può finire prima: in quel caso risulta completata. La sorveglianza dei nuovi dispositivi si confronta con questo elenco.

<!-- section: when -->
### Quando usarlo

Una volta, quando sai che tutti i dispositivi della rete sono tuoi.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Chiede solo "chi c'è"; non accede mai ai dispositivi e non li scansiona. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Collegati prima al tuo Wi-Fi (9. Settings > 1).
2. Apri 1. Wi-Fi, evidenzia 6. Set LAN Baseline e premi la rotella.
3. Premi la rotella per esaminare e salvare. Sostituisce l'eventuale riferimento precedente.
4. Attendi la barra di avanzamento, poi premi OK/BACK per uscire (OK durante l'esame lo annulla).

![Fissare il riferimento della rete: la voce di menu, evidenziata](../images/wifi-baseline-menu.png)

<!-- section: result -->
### Cosa significa il risultato

"Saved baseline: N devs" è il numero di dispositivi registrati.

<!-- section: next -->
### Cosa fare dopo

Attiva 7. New-Device Watch.

<!-- feature: wifi-watch -->
## Sorveglianza dei nuovi dispositivi

**Dove si trova:** `1. [Wi] Wi-Fi/Network` > `7. New-Device Watch`

<!-- section: what -->
### Cosa fa

Ogni pochi minuti (10 per impostazione predefinita) esamina la rete e segnala nuovi dispositivi, un cambio dell'indirizzo del router (segno di ARP spoofing), risposte DNS che sembrano dirottate e cambi di captive portal.

<!-- section: when -->
### Quando usarlo

A casa o in un piccolo ufficio dove sai quali dispositivi devono esserci.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Usa lo stesso esame delicato del riferimento; non scansiona mai le porte. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Fissa prima un riferimento (6. Set LAN Baseline).
2. Apri 1. Wi-Fi, evidenzia 7. New-Device Watch e premi la rotella.
3. Premi la rotella per attivare o disattivare la sorveglianza. Gira per scorrere gli avvisi.
4. Premi OK/BACK per uscire; la sorveglianza continua.

![Sorveglianza dei nuovi dispositivi: la voce di menu, evidenziata](../images/wifi-watch-menu.png)

<!-- section: result -->
### Cosa significa il risultato

"Base" e "Now" mostrano quanti dispositivi erano attesi e quanti sono visti. DNS:HIJACK? o Net:PORTAL in rosso richiedono attenzione. I telefoni con indirizzi casuali possono sembrare nuovi ogni giorno.

<!-- section: next -->
### Cosa fare dopo

Controlla i dispositivi sconosciuti in 8. Show LAN Devices e sul router.

<!-- feature: wifi-devices -->
## Mostrare i dispositivi della rete

**Dove si trova:** `1. [Wi] Wi-Fi/Network` > `8. Show LAN Devices`

<!-- section: what -->
### Cosa fa

Elenca i dispositivi trovati nella tua rete con indirizzo e identificativo hardware. La scansione dura fino a 45 s e può finire prima (completata). Nelle schermate indirizzi e identificativi hardware sono mascherati.

<!-- section: when -->
### Quando usarlo

Per vedere cosa c'è nella tua rete in questo momento.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Elenco in sola lettura; premere la rotella avvia lo stesso esame delicato del riferimento. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 1. Wi-Fi, evidenzia 8. Show LAN Devices e premi la rotella.
2. Gira per scorrere. Premi la rotella per esaminare di nuovo.
3. Premi OK/BACK per uscire.

![Mostrare i dispositivi della rete: la voce di menu, evidenziata](../images/wifi-devices-menu.png)

<!-- section: result -->
### Cosa significa il risultato

Un * rosso indica un dispositivo che non è nel riferimento. Una r indica un indirizzo casuale (privato), comune nei telefoni. Il router appare in verde.

<!-- section: next -->
### Cosa fare dopo

Identifica ogni dispositivo con *. Se uno è sconosciuto, cambia la password del Wi-Fi.

<!-- feature: wifi-diag -->
## Diagnostica di rete

**Dove si trova:** `1. [Wi] Wi-Fi/Network` > `9. Net Diagnostics`

<!-- section: what -->
### Cosa fa

Un tester di rete tascabile: dettagli del collegamento Wi-Fi, IP/gateway/DNS, ping, risoluzione DNS, controllo di una porta TCP, latenza e velocità. Un'esecuzione dura al massimo 50 s; la GUI resta reattiva e può fermarla.

<!-- section: when -->
### Quando usarlo

Quando "Internet è lento" o un apparecchio non raggiunge un server.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Ogni test riguarda un solo obiettivo e solo quando lo chiedi. Non è uno scanner di porte. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Collegati prima a un Wi-Fi (9. Settings > 1).
2. Apri 1. Wi-Fi, evidenzia 9. Net Diagnostics e premi la rotella.
3. Gira fino a un test e premi la rotella per eseguirlo. Usa Target> e Port> per cambiare cosa si testa.
4. Premi OK/BACK (o scegli [Back]) per uscire.

![Diagnostica di rete: la voce di menu, evidenziata](../images/wifi-diag-menu.png)

![Diagnostica di rete: la schermata di esecuzione mentre lavora](../images/wifi-diag-run.png)

<!-- section: result -->
### Cosa significa il risultato

PING OK o PING FAILED, DNS OK o DNS FAILED, e i tempi. Se il ping al gateway fallisce il problema è il Wi-Fi; se il ping funziona ma il DNS fallisce, il problema è il DNS.

<!-- section: next -->
### Cosa fare dopo

Correggi il primo livello che fallisce (Wi-Fi, poi router, poi DNS, poi server).

<!-- feature: wifi-wireguard -->
## VPN WireGuard

**Dove si trova:** `1. [Wi] Wi-Fi/Network` > `10. WireGuard VPN`

<!-- section: what -->
### Cosa fa

Collega il dispositivo al tuo server VPN WireGuard, così il suo traffico passa nella tua VPN sulle reti non affidabili.

<!-- section: when -->
### Quando usarlo

Sui Wi-Fi pubblici, o per raggiungere la rete di casa dall'esterno.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Le chiavi si caricano solo via cavo USB dalla GUI e non vengono mai mostrate né restituite. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Carica le impostazioni VPN dalla GUI via USB (scheda Wireless > WireGuard VPN).
2. Sul dispositivo apri 1. Wi-Fi > 10. WireGuard VPN.
3. Scegli Connect VPN e premi la rotella. Status / Details mostra lo stato.
4. Alla fine scegli Disconnect VPN; OK/BACK esce.

![VPN WireGuard: la voce di menu, evidenziata](../images/wifi-wireguard-menu.png)

<!-- section: result -->
### Cosa significa il risultato

Il titolo mostra UP quando è connessa, READY quando è configurata ma spenta e NO CFG se non ci sono impostazioni caricate.

<!-- section: next -->
### Cosa fare dopo

Attiva Auto-connect solo se vuoi la VPN ogni volta che il dispositivo si collega a un Wi-Fi.

<!-- feature: wifi-travel -->
## Router da viaggio

**Dove si trova:** `1. [Wi] Wi-Fi/Network` > `11. Travel Router`

<!-- section: what -->
### Cosa fa

Condivide il Wi-Fi a cui si è collegato il dispositivo (ad esempio quello di un hotel) come un proprio hotspot protetto, così portatile e telefono vedono solo il dispositivo. Si spegne dopo un timer (60 minuti per impostazione predefinita).

<!-- section: when -->
### Quando usarlo

In viaggio, per tenere i tuoi dispositivi fuori da una rete condivisa.

<!-- section: safe -->
### È sicuro e legale?

> **TRASMETTE.** Trasmette un hotspot Wi-Fi. Usalo solo per i tuoi dispositivi. La password è mostrata solo sullo schermo del dispositivo. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Collegati prima al Wi-Fi di origine (9. Settings > 1).
2. Apri 1. Wi-Fi, evidenzia 11. Travel Router e premi la rotella.
3. Scegli Start Hotspot. Scegli Show SSID + Password per leggere i dati sul dispositivo.
4. Alla fine scegli Stop Hotspot. [Back] lo lascia attivo in background.

![Router da viaggio: la voce di menu, evidenziata](../images/wifi-travel-menu.png)

<!-- section: result -->
### Cosa significa il risultato

La riga di stato mostra quanti client sono collegati e quando si spegnerà. Mentre è attivo, l'hotspot di abbinamento del dispositivo è spento: usa il cavo USB per la GUI.

<!-- section: next -->
### Cosa fare dopo

Ferma l'hotspot quando te ne vai. Usa New Password prima di condividerlo con un nuovo gruppo.

---

Questa guida fa parte di Axoltek ed è distribuita con licenza Apache-2.0, come il resto della documentazione (vedi REUSE.toml). Le schermate provengono da un dispositivo reale in modalità privacy, quindi indirizzi, nomi di rete e codici sono mascherati, e sono le stesse per tutte le lingue.
