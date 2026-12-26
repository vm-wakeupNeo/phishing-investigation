# Phishing Investigation — sample-0004

Investigazione statica di un’email di phishing che impersona un servizio di cloud storage, con analisi di header, autenticazione, contenuto, link, reputazione e IOC.

## Panoramica

- **Campione:** [`../samples/sample-0004.eml`](../samples/sample-0004.eml)
- **Fonte:** email reale ricevuta nella mia casella personale; dati personali del destinatario oscurati.
- **Data dell’email:** 22 dicembre 2026
- **Data dell’investigazione:** 26 dicembre 2026
- **Ambiente:** Kali Linux (VM).
- **Verdetto:** phishing.
- **Azione consigliata:** block di mittente, dominio tecnico e URL specifici; report dell’abuso.
- **MITRE ATT&CK:** T1566.002 — Spearphishing Link.

Il messaggio minaccia la cancellazione di foto e file per spingere al rinnovo di un presunto abbonamento cloud, ma mittente e Return-Path sono domini estranei e incoerenti. SPF e DKIM passano per l’infrastruttura tecnica di invio, non per il servizio impersonato; per DMARC non è riportato alcun esito. I link puntano a hosting cloud legittimo ma abusabile e non sono stati visitati.

## Contenuti di questa investigazione

- [`Phishing Investigation — sample-0004.pdf`](Phishing%20Investigation%20%E2%80%94%20sample-0004.pdf): report completo.
- [`phishing-investigation-sample-0004.md`](phishing-investigation-sample-0004.md): versione Markdown del report.
- [`../sample-3611/estrai_url.py`](../sample-3611/estrai_url.py): script creato durante la prima investigazione e riusato anche qui; estrae gli URL dalle parti testuali di un file EML e li stampa defanged.
- [`phishing_investigation4`](phishing_investigation4): registrazione da terminale in versione sanitizzata/defanged.
- [`screenshots/`](screenshots/): screenshot ritagliati delle verifiche di reputazione dell’IP di invio.
- [`../samples/sample-0004.eml`](../samples/sample-0004.eml): copia con dati personali e token redatti e URL defanged del campione, pubblicata solo per analisi difensiva.

## IOC

| Indicatore | Tipo |
|---|---|
| `alert-439-839362@cetqi[.]bmf` | mittente |
| `yogurttoward[.]biz[.]ua` | dominio tecnico di invio (Return-Path/DKIM) |
| `78[.]153[.]140[.]81` | IP di invio, infrastruttura data center |
| `storage[.]googleapis[.]com` (URL specifici) | hosting dei link, da non bloccare per intero |
| `d1e3e9afb27832cfc84b0ddf4cf2efaf50b207bc55f6f3d41faebcd34ba3affc` | SHA-256 del campione originale |

## Riproduzione in sicurezza

> Non aprire il campione in un client email reale, non cliccare i link, non rispondere e non eseguire allegati o contenuti attivi. Lavora in una VM isolata o in un ambiente di analisi dedicato.

Per riprodurre i controlli statici documentati nel transcript, su una copia locale del campione originale:

```bash
sha256sum sample-0004.eml
grep -a -i -o -E '(dkim|dmarc|spf|header\.d|header\.from|smtp\.mailfrom)=[^; ]+' sample-0004.eml
grep -a -i -E -A3 '^(from|subject|date|reply-to|return-path|authentication-results):' sample-0004.eml
python3 ../sample-3611/estrai_url.py sample-0004.eml | cut -d/ -f3 | sort | uniq -c
less sample-0004.eml
```

La copia EML inclusa in questa repo è già redatta e defanged, quindi il suo hash non coincide con quello del campione originale.

## Sanitizzazione

Transcript, EML e screenshot pubblicati sono versioni sanitizzate/defanged: dati personali del destinatario oscurati, IOC non cliccabili e firme/identificativi lunghi redatti. L’hash riportato nel report si riferisce al campione originale.

## Limiti

- La destinazione dei link non è stata visitata o verificata.
- Non sono disponibili log per sapere se qualcuno ha cliccato o inserito dati.
- Le verifiche di reputazione sono state registrate il 26 dicembre 2026 e includevano dati non necessariamente contemporanei all’invio; non vanno considerate una fotografia attuale.
- L’IP di invio appartiene a infrastruttura data center: prima di bloccarlo in modo ampio va valutato l’impatto su traffico legittimo.
