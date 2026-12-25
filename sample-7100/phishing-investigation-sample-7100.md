# Phishing Investigation — sample-7100

**Campione:** `sample-7100.eml`  
**Fonte:** repository pubblico [rf-peixoto/phishing_pot](https://github.com/rf-peixoto/phishing_pot), raccolta di campioni di phishing per ricercatori e sviluppatori di soluzioni di detection.  
**Data dell’investigazione:** 25 dicembre 2026  
**Ambiente:** Kali Linux (VM).  
**Obiettivo:** stabilire con prove se l’email è phishing, estrarre gli indicatori di compromissione (IOC) e proporre un’azione tra block, report e close.  
**Metodologia:** analisi statica di header, autenticazione, contenuto e canale di conversione; verifica di reputazione dell’IP di submission tramite VirusTotal e AbuseIPDB. Nessun numero è stato chiamato e nessuna risposta è stata inviata.  
**Nota di sicurezza:** gli IOC sono riportati in forma defanged. Il campione pubblicato nella repo è una versione defanged e con identificativi redatti; l’hash sotto si riferisce al file originale ottenuto dalla fonte.

## 1. Hash del campione

L’hash identifica in modo univoco il file analizzato e permette di confrontarlo con il campione originale della repository sorgente.

```text
$ sha256sum *.eml
04764b6061962f0a5eafb53ef587b11a65c95b419dd546b9eb6de876e7ce0f4e  sample-7100.eml
```

## 2. Header e autenticazione

```text
grep -a -i -E -A3 '^(received|reply-to):' sample-7100.eml
grep -a -i -E -A3 '^(from|to|subject|date|reply-to|return-path|message-id|authentication-results|received):' sample-7100.eml
grep -a -i -o -E '(dkim|dmarc|header\.d|header\.from)=[^; ]+' sample-7100.eml
less sample-7100.eml
```

| Campo | Valore |
|---|---|
| From | Dear customer <aalibabu210@gmail[.]com> |
| To | Dear customer <phishing@pot> (destinatario già anonimizzato nel campione) |
| Subject | Status Update: Invoices Dyd8130Lg confirmed and ready for dispatch. |
| Data | 21 aprile 2025, 10:31:16 -0700 |
| Return-Path | aalibabu210@gmail[.]com |
| IP di submission autenticata | 43[.]156[.]52[.]95 |
| IP del relay Google | 209[.]85[.]214[.]176 |
| X-Mailer | QuantumMail X-Mailer [v2.5] |
| SPF | pass (smtp.mailfrom=gmail.com) |
| DKIM | pass (header.d=gmail.com) |
| DMARC | pass (header.from=gmail.com) |
| Reply-To | non presente negli header analizzati |

Il percorso `Received`, letto dal basso verso l’alto, mostra una submission autenticata a `smtp.gmail.com` dall’IP pubblico 43[.]156[.]52[.]95, il passaggio attraverso un relay Google e la consegna ai server Microsoft. SPF, DKIM e DMARC risultano validi e allineati con `gmail.com`: questo dimostra che il messaggio è stato inviato tramite un account Gmail autorizzato, non che rappresenti PayPal. Il brand dichiarato nel corpo non coincide con il dominio del mittente.

## 3. Contenuto e indizi

L’email si presenta come una comunicazione PayPal relativa a un addebito di USD 344.78 per “Amazon prime 4 devices (12 Months)”. Il riferimento indicato è `Dyd8130Lg`; l’oggetto parla di fattura confermata e pronta per la spedizione, mentre il corpo afferma che il pagamento è stato ricevuto e invita a chiamare il numero 855[-]613[-]5417 se l’addebito non è riconosciuto.

- Mittente Gmail generico, senza dominio PayPal.
- Saluto generico “Hi Dear customer”, senza nome del destinatario.
- Pressione economica e urgenza: addebito “today” e invito a contattare subito il presunto supporto.
- Incoerenze tra oggetto, fattura/spedizione, pagamento PayPal e prodotto Amazon Prime.
- Data dell’ordine indicata come 22 aprile 2025, successiva alla data dell’email del 21 aprile 2025.
- Nessun link di pagamento o verifica: l’azione richiesta è telefonare a un numero presente nel messaggio. Questo schema è coerente con callback phishing/vishing, in cui la vittima viene spostata dall’email a una conversazione telefonica controllata dall’attaccante.
- Header `X-Mailer: QuantumMail X-Mailer [v2.5]`, elemento da registrare come indicatore tecnico, ma non sufficiente da solo a provare l’abuso.

## 4. Canale di conversione

Nel contenuto esaminato non viene proposto un link di login, pagamento o verifica: l’azione richiesta alla vittima è telefonare al numero indicato nel corpo. L’unico riferimento URL visibile nel sorgente HTML è il namespace standard `hxxp://www[.]w3[.]org/1999/xhtml`, che non è un link d’azione per il destinatario.

Questa è un’osservazione documentale sul contenuto del campione: il canale di conversione non è una pagina web, ma la conversazione telefonica. L’assenza di un link malevolo non rende il messaggio legittimo e sposta l’attenzione sull’account mittente e sul numero telefonico come IOC principali.

## 5. Reputazione

Le verifiche di reputazione dell’IP di submission sono state registrate il 25 dicembre 2026. I risultati vanno letti con i loro limiti temporali e non costituiscono una prova di sicurezza.

| Strumento | Indicatore | Risultato |
|---|---|---|
| VirusTotal | 43[.]156[.]52[.]95 | 0/92; nessun vendor lo segnalava come malevolo; ultima analisi circa quattro mesi prima dell’osservazione; AS132203 Tencent, Singapore |
| AbuseIPDB | 43[.]156[.]52[.]95 | confidence 0%, nessuna segnalazione, “not found in database”; AS132203 Tencent, Singapore, usage type Data Center/Web Hosting/Transit |

Questi esiti non riabilitano il messaggio. L’IP appartiene a infrastruttura cloud/datacenter, può essere condiviso o riassegnato e una reputazione pulita o non aggiornata non dimostra che l’account mittente o il contenuto siano autentici. Inoltre, l’autenticazione Gmail valida può coesistere con un account creato o compromesso per inviare truffe.

## 6. Interpretazione

- Il corpo impersona PayPal, ma il mittente è un account Gmail generico.
- SPF, DKIM e DMARC passano perché autenticano Gmail, non PayPal.
- Il messaggio usa una falsa fattura e la paura di un addebito per indurre una telefonata.
- Oggetto, corpo, prodotto, date e canale di contatto presentano incoerenze tipiche di una truffa.
- Il canale di conversione è telefonico; gli indicatori principali sono account mittente, numero telefonico, riferimento fattura e IP di submission.
- Le reputazioni pulite sono deboli come prova contraria, perché riguardano infrastruttura cloud e dati non necessariamente contemporanei all’invio.

## 7. Conclusioni e azioni

**Verdetto: phishing / callback phishing.**  
**Azione consigliata: block e report.**

| IOC | Tipo |
|---|---|
| aalibabu210@gmail[.]com | account mittente |
| 855[-]613[-]5417 | numero telefonico indicato nel corpo |
| Dyd8130Lg | riferimento fattura/ordine |
| 43[.]156[.]52[.]95 | IP di submission autenticata, infrastruttura Tencent |
| 04764b6061962f0a5eafb53ef587b11a65c95b419dd546b9eb6de876e7ce0f4e | SHA-256 del campione originale |

- **Block:** bloccare l’account mittente e impedire l’uso del numero telefonico nei canali aziendali; valutare con cautela il blocco dell’IP cloud condiviso.
- **Report:** segnalare l’abuso a Google/Gmail e l’impersonificazione a PayPal tramite i canali ufficiali; in ambito aziendale cercare altri destinatari e verificare eventuali telefonate o dati comunicati.
- **MITRE ATT&CK:** T1566.004 — Spearphishing Voice.

## 8. Limiti

- Non è stato chiamato il numero telefonico e non è stata verificata la sua attribuzione attuale.
- Non sono disponibili log per stabilire se qualcuno abbia telefonato, pagato o comunicato dati.
- L’analisi riguarda una sola email del 21 aprile 2025; reputazione, account e infrastruttura possono essere cambiati dopo il 25 dicembre 2026.
- La copia EML nella repo è defanged e con identificativi redatti: il suo hash non coincide con quello del campione originale.

## Cosa ho imparato

SPF, DKIM e DMARC possono passare tutti e l’email può comunque essere phishing: autenticano il dominio tecnico del mittente, in questo caso Gmail, ma non il brand impersonato nel contenuto. Ho anche imparato che l’assenza di link non chiude l’investigazione: quando il messaggio spinge a telefonare, il numero diventa un IOC centrale e lo schema va trattato come callback phishing.
