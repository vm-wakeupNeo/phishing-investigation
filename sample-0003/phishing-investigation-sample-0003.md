# Phishing Investigation — sample-0003

**Campione:** `sample-0003.eml`  
**Fonte:** email reale ricevuta nella mia casella personale; dati personali del destinatario oscurati nella copia pubblicata.  
**Data dell’investigazione:** 26 dicembre 2026  
**Ambiente:** Kali Linux (VM).  
**Obiettivo:** stabilire con prove se l’email è phishing o legittima, estrarre eventuali indicatori di compromissione (IOC) e proporre un’azione tra block, report e close.  
**Metodologia:** analisi statica di header, autenticazione, contenuto e domini dei link. Nessun link è stato cliccato e nessuna risposta è stata inviata.  
**Nota di sicurezza:** il campione pubblicato nella repo è una versione con dati personali e token di tracciamento redatti e URL defanged; l’hash sotto si riferisce al file originale analizzato, quindi la copia pubblicata ha un hash diverso.

## 1. Hash del campione

L’hash identifica in modo univoco il file analizzato.

```text
$ sha256sum sample-0003.eml
30c4f8c480a6774d8a658f467714e53a770e1944a138dd85185fa0a172d82727  sample-0003.eml
```

## 2. Header e autenticazione

```text
grep -a -i -E -A3 '^(from|subject|date|reply-to|return-path|authentication-results):' sample-0003.eml
grep -a -i -o -E '(dkim|dmarc|spf|header\.d|header\.from|smtp\.mailfrom)=[^; ]+' sample-0003.eml
```

| Campo | Valore |
|---|---|
| From | SSC Napoli <noreply@sscnapoli.it> |
| To | destinatario oscurato |
| Subject | 🎄 Buon Natale, tifosi Azzurri! |
| Data | 24 dicembre 2026, 23:07:11 +0000 |
| Return-Path | noreply@mkt.sscnapoli.it |
| Reply-To | sscnapoli@silencio.dev |
| IP di invio | 213.32.138.56 (mkt.sscnapoli.it) |
| X-Mailer | Sendinblue |
| SPF | pass (smtp.mailfrom=noreply@mkt.sscnapoli.it) |
| DKIM | pass (header.i=@sscnapoli.it); pass (header.i=@sendib.com) |
| DMARC | pass (header.from=sscnapoli.it) |

Il percorso `Received` mostra la consegna da `mkt.sscnapoli.it` (213.32.138.56) ai server Google. Mittente, Return-Path e dominio autenticato sono coerenti: SPF e DKIM passano per il dominio ufficiale e un suo sottodominio di marketing, e DMARC risulta allineato con il From `sscnapoli.it`. L’unico elemento da registrare è il Reply-To su un dominio diverso (`silencio.dev`), compatibile con la gestione esterna della newsletter e non sufficiente, da solo, a ribaltare il quadro.

## 3. Contenuto

È una newsletter natalizia del SSC Napoli: auguri ai tifosi e sconto del 15% sullo shop ufficiale con codice promozionale, con una scadenza di 24 ore. Il tono commerciale e l’urgenza della promozione sono tipici del marketing e coerenti con il mittente dichiarato; non vengono richiesti credenziali, pagamenti urgenti o dati personali, e non ci sono minacce di sospensione o perdita di dati.

## 4. Estrazione dei link

```text
python3 estrai_url.py sample-0003.eml | cut -d/ -f3 | sort | uniq -c
      1 fonts[.]googleapis[.]com
     19 img[.]mkt[.]sscnapoli[.]it
     13 r[.]mkt[.]sscnapoli[.]it
      8 store[.]sscnapoli[.]it
      2 www[.]w3[.]org
```

I 43 URL unici puntano al dominio ufficiale e ai suoi sottodomini di marketing e shop, più due risorse standard (namespace HTML w3.org e font Google). I link di tracciamento sul sottodominio `r.mkt` sono coerenti con una piattaforma di email marketing; nella copia pubblicata i token personali contenuti nei link sono stati redatti.

## 5. Interpretazione

- Mittente, Return-Path e IP di invio appartengono al dominio ufficiale o a un suo sottodominio.
- SPF, DKIM e DMARC passano e sono allineati con il dominio del From.
- Contenuto e link sono coerenti con una newsletter commerciale del brand dichiarato.
- L’urgenza promozionale, da sola, non è un indizio di phishing quando identità e destinazione sono coerenti.

## 6. Conclusioni e azioni

**Verdetto: legittima.**  
**Azione consigliata: close.**

Nessun IOC da bloccare o segnalare. L’hash del campione originale è `30c4f8c480a6774d8a658f467714e53a770e1944a138dd85185fa0a172d82727`.

## 7. Limiti

- L’analisi è statica e riguarda una sola email; i link non sono stati visitati.
- Il Reply-To su dominio terzo è stato registrato ma non approfondito: in un contesto aziendale andrebbe confermato che appartenga a un fornitore autorizzato.
- La copia EML nella repo è redatta e defanged: il suo hash non coincide con quello del campione originale.

## Cosa ho imparato

Un’email legittima si riconosce dalla coerenza dell’insieme: dominio del mittente, autenticazione allineata, contenuto e destinazione dei link raccontano la stessa storia. L’urgenza commerciale non basta a fare phishing; è il confronto con i casi malevoli a rendere evidente la differenza.
