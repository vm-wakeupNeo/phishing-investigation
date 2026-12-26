# Phishing Investigations

Raccolta di investigazioni statiche su email di phishing: analisi di header, autenticazione, contenuto, link, reputazione e IOC, con report e documentazione del lavoro svolto.

## Organizzazione della repo

- `samples/` raccoglie i campioni email analizzati, in copia defanged e con token redatti.
- Ogni investigazione ha una cartella dedicata con il nome del campione, per esempio `sample-3611/`.
- Nella cartella di ogni investigazione si trovano il report PDF, la versione Markdown, i transcript da terminale sanitizzati e gli screenshot di reputazione. Lo script `estrai_url.py`, creato durante la prima investigazione (sample-3611) e riusato anche in seguito, è pubblicato una sola volta in `sample-3611/`.

```text
.
├── README.md
├── samples/
│   ├── sample-0003.eml
│   ├── sample-0004.eml
│   ├── sample-3611.eml
│   └── sample-7100.eml
├── sample-3611/
│   ├── README.md
│   ├── Phishing Investigation — sample-3611.pdf
│   ├── phishing-investigation-sample-3611.md
│   ├── estrai_url.py
│   ├── url3611.txt
│   ├── phishing_investigation
│   ├── phishing_continue
│   └── screenshots/
├── sample-7100/
│   ├── README.md
│   ├── Phishing Investigation — sample-7100.pdf
│   ├── phishing-investigation-sample-7100.md
│   ├── phishing_investigation2
│   └── screenshots/
├── sample-0003/
│   ├── README.md
│   ├── Phishing Investigation — sample-0003.pdf
│   ├── phishing-investigation-sample-0003.md
│   └── phishing_investigation3
└── sample-0004/
    ├── README.md
    ├── Phishing Investigation — sample-0004.pdf
    ├── phishing-investigation-sample-0004.md
    ├── phishing_investigation4
    └── screenshots/
```

## Investigazioni

| Campione | Data investigazione | Descrizione | Verdetto |
|---|---|---|---|
| [sample-3611](sample-3611/) | 23 dicembre 2026 | Email che impersona Amazon Help Center; SPF/DKIM non allineati con il From, DMARC fail e link mascherati verso un dominio di tracciamento. | Phishing |
| [sample-7100](sample-7100/) | 25 dicembre 2026 | Falsa fattura PayPal da account Gmail; autenticazione Gmail valida ma brand impersonato e numero telefonico per callback. | Phishing / callback phishing |
| [sample-0003](sample-0003/) | 26 dicembre 2026 | Newsletter SSC Napoli da dominio ufficiale; SPF, DKIM e DMARC allineati e link coerenti. | Legittima |
| [sample-0004](sample-0004/) | 26 dicembre 2026 | Finto avviso di cloud storage con minaccia di cancellazione dei file; mittente e Return-Path estranei, link su hosting cloud abusabile. | Phishing |

## Fonte dei campioni

I campioni `sample-3611.eml` e `sample-7100.eml` provengono da [rf-peixoto/phishing_pot](https://github.com/rf-peixoto/phishing_pot), repository pubblico che raccoglie campioni reali di phishing per ricercatori e sviluppatori di soluzioni di detection. Il destinatario in quei campioni è già anonimizzato come `phishing@pot`.

I campioni `sample-0003.eml` e `sample-0004.eml` sono invece email reali ricevute nella mia casella personale; nelle copie pubblicate i dati personali del destinatario sono stati oscurati.

## Sicurezza e sanitizzazione

> Non aprire i campioni in un client email reale, non cliccare i link, non rispondere e non eseguire allegati o contenuti attivi. Lavora in una VM isolata o in un ambiente di analisi dedicato.

Campioni, transcript e screenshot pubblicati sono versioni sanitizzate/defanged: dati locali non pertinenti sono stati pseudonimizzati o rimossi, gli URL malevoli non sono cliccabili e i token lunghi di tracciamento, unsubscribe, firma e codice di sicurezza sono stati redatti. Gli hash riportati nei report si riferiscono ai campioni originali analizzati; le copie EML incluse in questa repo, essendo defanged/redatte, hanno hash diversi.
