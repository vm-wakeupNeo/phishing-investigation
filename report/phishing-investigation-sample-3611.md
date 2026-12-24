# Phishing Investigation — sample-3611

**Campione:** `sample-3611.eml`  
**Fonte:** repository pubblico [rf-peixoto/phishing_pot](https://github.com/rf-peixoto/phishing_pot), raccolta di campioni di phishing per ricercatori e sviluppatori di soluzioni di detection.  
**Data dell’investigazione:** 23 dicembre 2026  
**Ambiente:** Kali Linux (VM su UTM); hash calcolato su macOS e verificato su Kali, con esito identico.  
**Obiettivo:** stabilire con prove se l’email è phishing, estrarre gli indicatori di compromissione (IOC) e proporre un’azione tra block, report e close.  
**Metodologia:** analisi statica di header, contenuto e link. Il file è stato aperto anche con Visual Studio e Apple Mail; nessun link è stato cliccato e nessuna risposta è stata inviata.  
**Nota di sicurezza:** gli IOC sono riportati in forma defanged. Il campione pubblicato nella repo è una versione defanged e con token redatti; l’hash sotto si riferisce al file originale ottenuto dalla fonte.

## 1. Hash del campione

L’hash identifica in modo univoco il file analizzato e permette di confrontarlo con il campione originale della repository sorgente.

```text
$ sha256sum *.eml
efb20b84b41776dbc0038a5279e07ab6e1a3768f95ff41afcd06a51777aa7c6f  sample-3611.eml
```

Lo stesso controllo ha riguardato anche un secondo campione presente nella cartella di lavoro, non oggetto di questo report.

## 2. Header e autenticazione

```text
grep -a -i -E -A3 '^(from|to|subject|date|reply-to|return-path|message-id|received-spf|authentication-results):' sample-3611.eml
grep -a -i -E -A3 '^(received|reply-to):' sample-3611.eml
```

| Campo | Valore |
|---|---|
| From | Amazon Help Center <amz@fareast[.]com[.]sg> |
| To | phishing@pot (destinatario già anonimizzato nel campione) |
| Subject | [ACTION REQUEST] You have been red flagged for violating our terms |
| Data | 15 dicembre 2023, 00:43:28 UTC |
| Return-Path | bounces-93450922-amz=fareast[.]com[.]sg@hn[.]d[.]sender-sib[.]com |
| IP di invio | 77[.]32[.]148[.]40 (hn[.]d[.]sender-sib[.]com) |
| Message-ID | 202312150043.82962697325@smtp-relay[.]mailin[.]fr |
| SPF | pass (smtp.mailfrom=hn[.]d[.]sender-sib[.]com) |
| DKIM | pass (header.d=email[.]myghs[.]com) |
| DMARC | **fail** (header.from=fareast[.]com[.]sg) |
| Reply-To | non presente negli output analizzati |

Il percorso `Received`, letto dal basso verso l’alto, mostra la consegna da `hn[.]d[.]sender-sib[.]com` (77[.]32[.]148[.]40) ai server di protezione Microsoft, seguita da passaggi interni fino alla casella. Il punto decisivo è l’allineamento: SPF e DKIM risultano validi per domini dell’infrastruttura di invio, non per il dominio dichiarato nel From; per questo DMARC fallisce.

## 3. Contenuto e indizi

L’email si presenta come una comunicazione Amazon: saluta genericamente il “Dear Amazon Customer”, afferma che un ordine è stato annullato per attività fraudolenta e che l’account è stato temporaneamente sospeso. Invita poi a usare un “codice di sicurezza” per accedere a un report. Il codice presente nel campione è stato redatto nella copia pubblicabile.

- Saluto generico, senza nome del destinatario.
- Urgenza e paura: ordine annullato e account sospeso.
- Incoerenza tra oggetto, che parla di violazione dei termini, e corpo, che parla di frode.
- Uso di un codice di sicurezza per dare un’apparenza ufficiale alla richiesta.
- Link mascherati: il testo visibile `AMAZON.COM` e `Fraudulent Activity Report` punta allo stesso dominio di tracciamento `chdgiei[.]r[.]bh[.]d[.]sendibt3[.]com`.

## 4. Estrazione dei link

Lo script `estrai_url.py` legge il file EML con il parser email di Python, raccoglie gli URL dalle parti testuali e li stampa già defanged.

```text
python3 estrai_url.py sample-3611.eml > url3611.txt
cut -d/ -f3 url3611.txt | sort | uniq -c
      6 chdgiei[.]r[.]bh[.]d[.]sendibt3[.]com
      1 www[.]w3[.]org
```

I sei URL sul dominio di tracciamento comprendono tre immagini, due link cliccabili e un pixel di tracciamento che può segnalare l’apertura dell’email. L’URL di `w3[.]org` è un riferimento standard dell’HTML. Nella repo, `url3611.txt` è pubblicato defanged e con i token di tracciamento redatti.

```python
import email, re, sys
from email import policy
with open(sys.argv[1], "rb") as f:
    msg = email.message_from_binary_file(f, policy=policy.default)
urls = set()
for part in msg.walk():
    if part.get_content_maintype() == "text": 
        urls.update(re.findall(r"https?://[^\s\"'<>]+", part.get_content()))
for u in sorted(urls):
    print(u.replace("http", "hxxp").replace(".", "[.]"))
```

## 5. Reputazione

Le verifiche di reputazione sono state registrate il 23 dicembre 2026. I risultati vanno letti con i loro limiti temporali: descrivono ciò che gli strumenti mostravano in quel momento e, in alcuni casi, analisi o segnalazioni di anni precedenti.

| Strumento | Indicatore | Risultato |
|---|---|---|
| VirusTotal | dominio di tracciamento | 0/95; ultima analisi circa due anni prima dell’osservazione |
| urlscan.io | dominio di tracciamento | scansione pubblica già esistente, non avviata durante l’investigazione; infrastruttura Brevo a Parigi, nessuna classificazione |
| AbuseIPDB | 77[.]32[.]148[.]40 | confidence 0%, 16 segnalazioni, ultima circa tre anni prima dell’osservazione |

Questi esiti non riabilitano il messaggio: un’infrastruttura legittima può essere abusata, i domini di tracciamento possono essere condivisi e una reputazione pulita o datata non dimostra che il contenuto sia autentico.

## 6. Interpretazione

- L’email impersona Amazon, ma il mittente appartiene a un dominio estraneo.
- SPF e DKIM passano per domini non allineati con il From; DMARC fallisce.
- I link nascondono la destinazione reale dietro testi rassicuranti.
- Contenuto, urgenza e incoerenze sono coerenti con un tentativo di indurre il destinatario a seguire il link.
- Le reputazioni pulite sono deboli come prova contraria, perché riguardano infrastruttura condivisa/legittima e dati non contemporanei all’email.

## 7. Conclusioni e azioni

**Verdetto: phishing.**  
**Azione consigliata: block e report.**

| IOC | Tipo |
|---|---|
| amz@fareast[.]com[.]sg | mittente |
| 77[.]32[.]148[.]40 | IP di invio, infrastruttura condivisa Brevo |
| chdgiei[.]r[.]bh[.]d[.]sendibt3[.]com | dominio dei link |
| efb20b84b41776dbc0038a5279e07ab6e1a3768f95ff41afcd06a51777aa7c6f | SHA-256 del campione originale |

- **Block:** mittente e link specifici; valutare con cautela il blocco dell’IP o di interi domini condivisi.
- **Report:** segnalare l’abuso a Brevo e l’impersonificazione ad Amazon tramite i canali ufficiali.
- **MITRE ATT&CK:** T1566.002 — Spearphishing Link.

## 8. Limiti

- La destinazione finale dei link non è stata verificata, per non interagire con l’infrastruttura del campione.
- Non sono disponibili log per stabilire se qualcuno abbia cliccato o inserito dati.
- L’analisi riguarda una sola email del 15 dicembre 2023; reputazione e infrastruttura possono essere cambiate dopo il 23 dicembre 2026.
- La copia EML nella repo è defanged e con token redatti: il suo hash non coincide con quello del campione originale.

## Cosa ho imparato

Il DMARC fail, in questo caso, non significa semplicemente che “manca una firma”: SPF e DKIM erano validi, ma per identità diverse da quella mostrata nel From. È l’allineamento tra le identità a rendere credibile il mittente dichiarato. Ho anche imparato a non trattare uno “0 rilevamenti” come una prova di sicurezza: se l’infrastruttura è legittima ma abusata, condivisa o valutata anni prima, la reputazione può restare pulita mentre il messaggio continua a essere phishing.
