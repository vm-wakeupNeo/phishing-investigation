# Phishing Investigations

Raccolta di investigazioni statiche su email di phishing: analisi di header, autenticazione, contenuto, link, reputazione e IOC, con report e documentazione del lavoro svolto.

## Organizzazione della repo

- `samples/` raccoglie i campioni email analizzati, in copia defanged e con token redatti.
- Ogni investigazione ha una cartella dedicata con il nome del campione, per esempio `sample-3611/`.
- Nella cartella di ogni investigazione si trovano il report PDF, la versione Markdown, i transcript da terminale sanitizzati, gli screenshot di reputazione ed eventuali script o dati estratti quando sono stati effettivamente utilizzati.

```text
.
├── README.md
├── samples/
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
└── sample-7100/
    ├── README.md
    ├── Phishing Investigation — sample-7100.pdf
    ├── phishing-investigation-sample-7100.md
    ├── phishing_investigation2
    └── screenshots/
```

## Investigazioni

| Campione | Data investigazione | Descrizione | Verdetto |
|---|---|---|---|
| [sample-3611](sample-3611/) | 23 dicembre 2026 | Email che impersona Amazon Help Center; SPF/DKIM non allineati con il From, DMARC fail e link mascherati verso un dominio di tracciamento. | Phishing |
| [sample-7100](sample-7100/) | 25 dicembre 2026 | Falsa fattura PayPal da account Gmail; autenticazione Gmail valida ma brand impersonato e numero telefonico per callback. | Phishing / callback phishing |

## Fonte dei campioni

I campioni `sample-3611.eml` e `sample-7100.eml` provengono da [rf-peixoto/phishing_pot](https://github.com/rf-peixoto/phishing_pot), repository pubblico che raccoglie campioni reali di phishing per ricercatori e sviluppatori di soluzioni di detection. Il destinatario nel campione è già anonimizzato come `phishing@pot`.

## Sicurezza e sanitizzazione

> Non aprire i campioni in un client email reale, non cliccare i link, non rispondere e non eseguire allegati o contenuti attivi. Lavora in una VM isolata o in un ambiente di analisi dedicato.

Campioni, transcript e screenshot pubblicati sono versioni sanitizzate/defanged: dati locali non pertinenti sono stati pseudonimizzati o rimossi, gli URL malevoli non sono cliccabili e i token lunghi di tracciamento, unsubscribe, firma e codice di sicurezza sono stati redatti. Gli hash riportati nei report si riferiscono ai campioni originali provenienti dalla fonte; le copie EML incluse in questa repo, essendo defanged/redatte, hanno hash diversi.
