# Phishing Investigation — sample-3611

Investigazione statica di un’email di phishing che impersona Amazon, con analisi di header, autenticazione, contenuto, link, reputazione e IOC.

## Panoramica

- **Campione:** [`../samples/sample-3611.eml`](../samples/sample-3611.eml)
- **Fonte:** [rf-peixoto/phishing_pot](https://github.com/rf-peixoto/phishing_pot), repository pubblico che raccoglie campioni reali di phishing per ricercatori e sviluppatori di soluzioni di detection.
- **Data dell’email:** 15 dicembre 2023
- **Data dell’investigazione:** 23 dicembre 2026
- **Ambiente:** Kali Linux (VM su UTM); hash verificato anche su macOS.
- **Verdetto:** phishing.
- **Azione consigliata:** block del mittente/link specifici e report dell’abuso.
- **MITRE ATT&CK:** T1566.002 — Spearphishing Link.

Il destinatario nel campione è già anonimizzato come `phishing@pot`. Il messaggio si presenta come Amazon Help Center, ma proviene da un dominio estraneo; SPF e DKIM risultano validi per l’infrastruttura di invio e non allineati con il From, quindi DMARC fallisce. I link visibili come Amazon puntano a un dominio di tracciamento.

## Contenuti di questa investigazione

- [`Phishing Investigation — sample-3611.pdf`](Phishing%20Investigation%20%E2%80%94%20sample-3611.pdf): report completo.
- [`phishing-investigation-sample-3611.md`](phishing-investigation-sample-3611.md): versione Markdown del report.
- [`estrai_url.py`](estrai_url.py): script che estrae gli URL dalle parti testuali di un file EML e li stampa defanged.
- [`url3611.txt`](url3611.txt): inventario degli URL in forma defanged e con token redatti.
- [`phishing_investigation`](phishing_investigation) e [`phishing_continue`](phishing_continue): registrazioni da terminale in versione sanitizzata/defanged.
- [`screenshots/`](screenshots/): screenshot redatti delle verifiche di reputazione.
- [`../samples/sample-3611.eml`](../samples/sample-3611.eml): copia defanged e con token redatti del campione, pubblicata solo per analisi difensiva.

## IOC

| Indicatore | Tipo |
|---|---|
| `amz@fareast[.]com[.]sg` | mittente |
| `77[.]32[.]148[.]40` | IP di invio, infrastruttura condivisa Brevo |
| `chdgiei[.]r[.]bh[.]d[.]sendibt3[.]com` | dominio dei link |
| `efb20b84b41776dbc0038a5279e07ab6e1a3768f95ff41afcd06a51777aa7c6f` | SHA-256 del campione originale |

## Riproduzione in sicurezza

> Non aprire il campione in un client email reale, non cliccare i link, non rispondere e non eseguire allegati o contenuti attivi. Lavora in una VM isolata o in un ambiente di analisi dedicato.

Per estrarre gli URL da una copia locale del campione originale ottenuto dalla fonte:

```bash
python3 estrai_url.py sample-3611.eml > url3611.txt
cut -d/ -f3 url3611.txt | sort | uniq -c
```

Lo script stampa gli URL già defanged. La copia EML inclusa in questa repo è già defanged/redatta, quindi il suo hash e l’output completo non coincidono con quelli del campione originale.

## Sanitizzazione

Transcript, EML e screenshot pubblicati sono versioni sanitizzate/defanged: dati locali non pertinenti sono stati pseudonimizzati o rimossi, gli URL malevoli non sono cliccabili e i token lunghi di tracciamento, unsubscribe, firma e codice di sicurezza sono stati redatti. L’hash riportato nel report si riferisce al campione originale proveniente da `rf-peixoto/phishing_pot`.

## Limiti

- La destinazione finale dei link non è stata visitata o verificata.
- Non sono disponibili log per sapere se qualcuno ha cliccato.
- Le verifiche di reputazione sono state registrate il 23 dicembre 2026 e includevano dati datati; non vanno considerate una fotografia attuale.
- L’IP e i domini di invio appartengono a infrastruttura condivisa: prima di bloccarli in modo ampio va valutato l’impatto su traffico legittimo.
