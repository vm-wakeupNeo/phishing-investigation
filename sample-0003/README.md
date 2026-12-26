# Phishing Investigation — sample-0003

Investigazione statica di una newsletter del SSC Napoli, con analisi di header, autenticazione, contenuto e domini dei link. Verdetto: email legittima.

## Panoramica

- **Campione:** [`../samples/sample-0003.eml`](../samples/sample-0003.eml)
- **Fonte:** email reale ricevuta nella mia casella personale; dati personali del destinatario oscurati.
- **Data dell’email:** 24 dicembre 2026
- **Data dell’investigazione:** 26 dicembre 2026
- **Ambiente:** Kali Linux (VM).
- **Verdetto:** legittima.
- **Azione consigliata:** close.

Mittente, Return-Path e IP di invio appartengono al dominio ufficiale `sscnapoli.it` o a un suo sottodominio di marketing; SPF, DKIM e DMARC passano e sono allineati con il From. Contenuto e link sono coerenti con una newsletter commerciale del brand dichiarato.

## Contenuti di questa investigazione

- [`Phishing Investigation — sample-0003.pdf`](Phishing%20Investigation%20%E2%80%94%20sample-0003.pdf): report completo.
- [`phishing-investigation-sample-0003.md`](phishing-investigation-sample-0003.md): versione Markdown del report.
- [`../sample-3611/estrai_url.py`](../sample-3611/estrai_url.py): script creato durante la prima investigazione e riusato anche qui; estrae gli URL dalle parti testuali di un file EML e li stampa defanged.
- [`phishing_investigation3`](phishing_investigation3): registrazione da terminale in versione sanitizzata/defanged.
- [`../samples/sample-0003.eml`](../samples/sample-0003.eml): copia con dati personali e token redatti e URL defanged del campione, pubblicata solo per analisi difensiva.

## Riproduzione in sicurezza

> Non aprire il campione in un client email reale e non cliccare i link. Lavora in una VM isolata o in un ambiente di analisi dedicato.

Per riprodurre i controlli statici documentati nel transcript, su una copia locale del campione originale:

```bash
sha256sum sample-0003.eml
grep -a -i -E -A3 '^(from|subject|date|reply-to|return-path|authentication-results):' sample-0003.eml
grep -a -i -o -E '(dkim|dmarc|spf|header\.d|header\.from|smtp\.mailfrom)=[^; ]+' sample-0003.eml
python3 ../sample-3611/estrai_url.py sample-0003.eml | cut -d/ -f3 | sort | uniq -c
```

La copia EML inclusa in questa repo è già redatta e defanged, quindi il suo hash non coincide con quello del campione originale.

## Sanitizzazione

Transcript ed EML pubblicati sono versioni sanitizzate: dati personali del destinatario oscurati, token di tracciamento, unsubscribe e firma redatti, URL defanged. L’hash riportato nel report si riferisce al campione originale.

## Limiti

- Analisi statica di una sola email; i link non sono stati visitati.
- Il Reply-To su dominio terzo è stato registrato ma non approfondito.
