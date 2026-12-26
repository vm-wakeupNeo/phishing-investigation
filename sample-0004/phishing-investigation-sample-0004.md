# Phishing Investigation — sample-0004

**Campione:** `sample-0004.eml`  
**Fonte:** email reale ricevuta nella mia casella personale; dati personali del destinatario oscurati nella copia pubblicata.  
**Data dell’investigazione:** 26 dicembre 2026  
**Ambiente:** Kali Linux (VM).  
**Obiettivo:** stabilire con prove se l’email è phishing o legittima, estrarre gli indicatori di compromissione (IOC) e proporre un’azione tra block, report e close.  
**Metodologia:** analisi statica di header, autenticazione, contenuto e domini dei link; verifica di reputazione dell’IP di invio tramite VirusTotal e AbuseIPDB. Nessun link è stato cliccato e nessuna risposta è stata inviata.  
**Nota di sicurezza:** gli IOC sono riportati in forma defanged. Il campione pubblicato nella repo è una versione con dati personali e token redatti e URL defanged; l’hash sotto si riferisce al file originale analizzato, quindi la copia pubblicata ha un hash diverso.

## 1. Hash del campione

L’hash identifica in modo univoco il file analizzato.

```text
$ sha256sum sample-0004.eml
d1e3e9afb27832cfc84b0ddf4cf2efaf50b207bc55f6f3d41faebcd34ba3affc  sample-0004.eml
```

## 2. Header e autenticazione

```text
grep -a -i -o -E '(dkim|dmarc|spf|header\.d|header\.from|smtp\.mailfrom)=[^; ]+' sample-0004.eml
grep -a -i -E -A3 '^(from|subject|date|reply-to|return-path|authentication-results):' sample-0004.eml
less sample-0004.eml
```

| Campo | Valore |
|---|---|
| From | Payment_Declined <alert-439-839362@cetqi[.]bmf> |
| To | destinatario oscurato; l’header To riporta un indirizzo anomalo, diverso dalla casella di consegna |
| Subject | Sorry [destinatario oscurato] , We Have To Suspend Your Account Today ! 22-12-2026 |
| Data | 22 dicembre 2026, 17:15:03 +0000 |
| Return-Path | [utente]@one[.]ass0033[.]yogurttoward[.]biz[.]ua |
| Reply-To | non presente negli header analizzati |
| IP di invio | 78[.]153[.]140[.]81 |
| SPF | pass (smtp.mailfrom sul dominio yogurttoward[.]biz[.]ua) |
| DKIM | pass (header.i su un sottodominio di yogurttoward[.]biz[.]ua) |
| DMARC | nessun risultato riportato in Authentication-Results |

Il primo `Received` affidabile mostra la consegna ai server Google dall’IP 78[.]153[.]140[.]81, con hostname dichiarato incoerente rispetto al provider. SPF e DKIM passano, ma autenticano il dominio tecnico dell’infrastruttura di invio, non un fornitore di cloud storage riconoscibile: il From usa un dominio estraneo e privo di significato (`cetqi[.]bmf`), il Return-Path un altro dominio ancora, e per DMARC non è riportato alcun esito. Negli header compaiono anche elementi che imitano servizi di mailing noti (tag e identificativi in stile Mailgun/Substack) e righe `Received` inferiori incoerenti con il percorso di consegna: segnali di un’infrastruttura costruita per sembrare legittima.

## 3. Contenuto e indizi

L’email si presenta come un avviso di cloud storage: spazio quasi esaurito (0,4 GB liberi, 97% pieno), rinnovo dell’abbonamento fallito, foto, file e backup in cancellazione permanente il giorno stesso, con pulsante «UPGRADE STORAGE». Il messaggio dichiara anche di provenire da un «trusted sender».

- Urgenza e paura di perdere foto e file, con scadenza immediata.
- Mittente e Return-Path su domini diversi, estranei e incoerenti con il servizio impersonato.
- Nome visualizzato del mittente con caratteri stilizzati, tecnica per eludere filtri testuali.
- Oggetto che include l’indirizzo del destinatario e una data, per sembrare una comunicazione personale e urgente.
- In fondo al corpo, frammenti di racconti senza senso non visibili nella lettura normale: probabile tecnica per eludere i filtri antispam (testo di riempimento).
- Nessun riferimento verificabile al fornitore reale del servizio di storage.

## 4. Estrazione dei link

```text
python3 estrai_url.py sample-0004.eml | cut -d/ -f3 | sort | uniq -c
      3 storage[.]googleapis[.]com
```

I 3 URL unici puntano a un servizio di hosting cloud legittimo ma abusabile da chiunque per ospitare pagine o file. I link non sono stati visitati: l’hosting legittimo non rende legittima la destinazione, e gli URL specifici vanno trattati come indicatori senza bloccare l’intero dominio del provider.

## 5. Reputazione

Le verifiche di reputazione dell’IP di invio sono state registrate il 26 dicembre 2026.

| Strumento | Indicatore | Risultato |
|---|---|---|
| VirusTotal | 78[.]153[.]140[.]81 | 1/92 vendor lo segnala come malevolo; altri motori indicano spam o sospetto; AS202306 Hostglobal.plus, Regno Unito; ultima analisi circa 11 giorni prima dell’osservazione |
| AbuseIPDB | 78[.]153[.]140[.]81 | confidence 0%, nessuna segnalazione, “not found in database”; HOSTGLOBAL.PLUS LTD, Londra, usage type Data Center/Web Hosting/Transit |

L’hostname associato all’IP richiama un brand noto ma è incoerente con il provider che lo ospita. La reputazione quasi pulita non riabilita il messaggio: l’IP appartiene a infrastruttura data center, può essere condiviso o riassegnato, e l’assenza di segnalazioni non dimostra l’autenticità del contenuto.

## 6. Interpretazione

- Il contenuto impersona un servizio di cloud storage, ma mittente e Return-Path sono domini estranei e incoerenti tra loro.
- SPF e DKIM passano per l’infrastruttura tecnica di invio, non per il brand impersonato; DMARC non è riportato.
- Urgenza, minaccia di cancellazione, testo di riempimento nascosto e header che imitano servizi noti sono coerenti con una campagna di phishing.
- I link su hosting cloud legittimo spostano l’indicatore dagli host agli URL specifici.
- La reputazione dell’IP è un elemento di contesto debole e non contraddice il verdetto.

## 7. Conclusioni e azioni

**Verdetto: phishing.**  
**Azione consigliata: block e report.**

| IOC | Tipo |
|---|---|
| alert-439-839362@cetqi[.]bmf | mittente |
| yogurttoward[.]biz[.]ua | dominio tecnico di invio (Return-Path/DKIM) |
| 78[.]153[.]140[.]81 | IP di invio, infrastruttura data center |
| storage[.]googleapis[.]com (URL specifici) | hosting dei link, da non bloccare per intero |
| d1e3e9afb27832cfc84b0ddf4cf2efaf50b207bc55f6f3d41faebcd34ba3affc | SHA-256 del campione originale |

- **Block:** mittente, dominio tecnico e URL specifici; valutare con cautela il blocco dell’IP data center condiviso.
- **Report:** segnalare l’abuso ai provider dell’infrastruttura di invio e dell’hosting dei link; in ambito aziendale cercare altri destinatari e verificare eventuali click o inserimenti di dati.
- **MITRE ATT&CK:** T1566.002 — Spearphishing Link.

## 8. Limiti

- La destinazione dei link non è stata visitata: l’obiettivo finale (credenziali o carta di pagamento) resta un’ipotesi.
- Non sono disponibili log per sapere se qualcuno ha cliccato o inserito dati.
- Le verifiche di reputazione sono state registrate il 26 dicembre 2026 e includevano dati non necessariamente contemporanei all’invio.
- La copia EML nella repo è redatta e defanged: il suo hash non coincide con quello del campione originale.

## Cosa ho imparato

SPF e DKIM possono passare anche in un’email di phishing quando l’attaccante controlla la propria infrastruttura di invio: autenticano il dominio tecnico, non il servizio impersonato nel contenuto. Contano la coerenza tra mittente, Return-Path e brand dichiarato, insieme a contenuto e destinazione dei link.
