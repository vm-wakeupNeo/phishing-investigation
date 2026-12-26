# phishing-investigation

## Descrizione

Questa repository raccoglie le mie investigazioni statiche su email sospette, svolte in ambiente di laboratorio.

L'obiettivo è esercitarmi nel lavoro di analisi che un analista SOC svolge davanti a una segnalazione di phishing: capire se un'email è malevola o legittima, raccogliere le evidenze che lo dimostrano e decidere l'azione da intraprendere.

## Come sono organizzate le investigazioni

La cartella `samples` raccoglie i campioni email analizzati, in copia censurata e con i link resi non cliccabili.

Ogni investigazione ha una sua cartella, chiamata con il nome del campione analizzato. Dentro ogni cartella si trovano:

- il report completo dell'investigazione in formato PDF;
- la versione Markdown dello stesso report;
- la registrazione da terminale del lavoro svolto, in versione censurata;
- gli screenshot delle verifiche di reputazione, quando sono state effettuate.

Lo script `estrai_url.py`, creato durante la prima investigazione e riusato anche nelle successive, è pubblicato una sola volta nella cartella di quella investigazione: i README degli altri casi rimandano a quella copia.

## Cosa viene analizzato

Per ogni email vengono controllati, in ordine:

- gli header e l'autenticazione del messaggio (SPF, DKIM e DMARC), per verificare se il mittente dichiarato è coerente con l'infrastruttura che ha realmente inviato l'email;
- il contenuto, alla ricerca di tecniche di ingegneria sociale come urgenza, minacce o richieste di telefonare a un numero;
- i link e i domini coinvolti, senza mai visitarli;
- la reputazione di domini e indirizzi IP, quando serve a confermare il verdetto;
- gli indicatori di compromissione (IOC) da bloccare o segnalare.

Ogni investigazione si chiude con un verdetto e un'azione consigliata, per esempio chiudere la segnalazione se l'email è legittima, oppure bloccare mittente e link e segnalare l'abuso se è phishing.

## Fonte dei campioni

Alcuni campioni provengono da [rf-peixoto/phishing_pot](https://github.com/rf-peixoto/phishing_pot), una repository pubblica che raccoglie email di phishing reali per ricercatori e sviluppatori di soluzioni di detection.

Altri sono email reali ricevute nella mia casella personale: nelle copie pubblicate i dati personali del destinatario sono stati oscurati.

## Note

Le attività documentate in questa repository sono analisi statiche svolte in ambiente isolato: i link presenti nelle email non vengono mai aperti e nessun allegato viene eseguito.

Campioni, transcript e screenshot pubblicati sono versioni censurate: i dati personali sono oscurati, gli URL malevoli sono resi non cliccabili e i token lunghi di tracciamento sono redatti. Gli hash riportati nei report si riferiscono ai campioni originali analizzati; le copie incluse in questa repository, essendo censurate, hanno hash diversi.
