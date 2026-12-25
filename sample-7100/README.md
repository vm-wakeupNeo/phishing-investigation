# Phishing Investigation — sample-7100

Investigazione statica di un’email di callback phishing che impersona PayPal, con analisi di header, autenticazione, contenuto, canale di conversione, reputazione e IOC.

## Panoramica

- **Campione:** [`../samples/sample-7100.eml`](../samples/sample-7100.eml)
- **Fonte:** [rf-peixoto/phishing_pot](https://github.com/rf-peixoto/phishing_pot), repository pubblico che raccoglie campioni reali di phishing per ricercatori e sviluppatori di soluzioni di detection.
- **Data dell’email:** 21 aprile 2025
- **Data dell’investigazione:** 25 dicembre 2026
- **Ambiente:** Kali Linux (VM).
- **Verdetto:** phishing / callback phishing.
- **Azione consigliata:** block dell’account mittente e del numero telefonico, report dell’abuso.
- **MITRE ATT&CK:** T1566.004 — Spearphishing Voice.

Il destinatario nel campione è già anonimizzato come `phishing@pot`. Il messaggio si presenta come una comunicazione PayPal su una falsa fattura, ma proviene da un account Gmail generico. SPF, DKIM e DMARC passano perché autenticano Gmail, non PayPal. Non contiene link malevoli: invita a telefonare a un numero indicato nel corpo.

## Contenuti di questa investigazione

- [`Phishing Investigation — sample-7100.pdf`](Phishing%20Investigation%20%E2%80%94%20sample-7100.pdf): report completo.
- [`phishing-investigation-sample-7100.md`](phishing-investigation-sample-7100.md): versione Markdown del report.
- [`phishing_investigation2`](phishing_investigation2): registrazione da terminale in versione sanitizzata/defanged.
- [`screenshots/`](screenshots/): screenshot redatti delle verifiche di reputazione dell’IP di submission.
- [`../samples/sample-7100.eml`](../samples/sample-7100.eml): copia defanged e con identificativi redatti del campione, pubblicata solo per analisi difensiva.

## IOC

| Indicatore | Tipo |
|---|---|
| `aalibabu210@gmail[.]com` | account mittente |
| `855[-]613[-]5417` | numero telefonico indicato nel corpo |
| `Dyd8130Lg` | riferimento fattura/ordine |
| `43[.]156[.]52[.]95` | IP di submission autenticata, infrastruttura Tencent |
| `04764b6061962f0a5eafb53ef587b11a65c95b419dd546b9eb6de876e7ce0f4e` | SHA-256 del campione originale |

## Riproduzione in sicurezza

> Non aprire il campione in un client email reale, non cliccare i link, non rispondere, non chiamare il numero indicato e non eseguire allegati o contenuti attivi. Lavora in una VM isolata o in un ambiente di analisi dedicato.

Per riprodurre i controlli statici documentati nel transcript, su una copia locale del campione originale ottenuto dalla fonte:

```bash
sha256sum sample-7100.eml
grep -a -i -E -A3 '^(received|reply-to):' sample-7100.eml
grep -a -i -E -A3 '^(from|to|subject|date|reply-to|return-path|message-id|authentication-results|received):' sample-7100.eml
grep -a -i -o -E '(dkim|dmarc|header\.d|header\.from)=[^; ]+' sample-7100.eml
less sample-7100.eml
```

La copia EML inclusa in questa repo è già defanged/redatta, quindi il suo hash non coincide con quello del campione originale.

## Sanitizzazione

Transcript, EML e screenshot pubblicati sono versioni sanitizzate/defanged: dati locali non pertinenti sono stati pseudonimizzati o rimossi, gli IOC non sono cliccabili e firme/identificativi lunghi sono stati redatti. L’hash riportato nel report si riferisce al campione originale proveniente da `rf-peixoto/phishing_pot`.

## Limiti

- Il numero telefonico non è stato chiamato o verificato.
- Non sono disponibili log per sapere se qualcuno ha telefonato o comunicato dati.
- Le verifiche di reputazione sono state registrate il 25 dicembre 2026 e includevano dati non necessariamente contemporanei all’invio; non vanno considerate una fotografia attuale.
- L’IP di submission appartiene a infrastruttura cloud: prima di bloccarlo in modo ampio va valutato l’impatto su traffico legittimo.
