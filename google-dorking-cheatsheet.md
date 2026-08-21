# GOOGLE DORKING — 8-Page OSINT Cheat Sheet

> **Search smarter • Filter faster • Verify everything**
>
> Fonte originale: cheat sheet di **@bugwrite (BugWrite | Cybersecurity)**, trascritta dalle 8 slide del post e integrata con esempi/template aggiuntivi (le sezioni marcate *➕ Extra* non sono nell'originale).

**What is Google dorking?**
Google dorking è l'uso di operatori di ricerca avanzati per restringere i risultati e scoprire informazioni **pubblicamente indicizzate** in modo più efficiente. Utile per OSINT, security research, giornalismo, troubleshooting e ricognizione difensiva.

> **Core rule:** un risultato di ricerca è un *indizio* (lead), **non una prova automatica**. Verifica sempre fonte, data, contesto e se l'informazione è ancora accurata.

**Quick map (le 8 pagine):**
1. Fundamentals & syntax
2. Core operators
3. File and document discovery
4. URL and page targeting
5. Combining operators
6. OSINT research workflows
7. Defensive security use cases
8. Verification, ethics & ready-to-use templates

*Educational reference • Public-information research only*

---

## 01 — Fundamentals & Search Syntax

Impara i mattoni di base prima di combinare più operatori.

| Technique | Example | What it does |
|---|---|---|
| Exact phrase | `"John Smith"` | Cerca una frase invece di parole separate |
| OR | `security OR cybersecurity` | Cerca uno dei due termini |
| Exclude | `python -snake` | Rimuove risultati che contengono un termine |
| Wildcard | `"how to * a website"` | Sostituisce una parola sconosciuta |
| Grouping | `(security OR privacy) policy` | Raggruppa termini correlati |

> Le **frasi esatte** sono utili per nomi, messaggi di errore, titoli di documenti, nomi di prodotto e testo distintivo.

**Search progression** — parti largo e aggiungi il filtro minimo che elimina il rumore:
```text
cybersecurity report
"cybersecurity report"
site:example.com "cybersecurity report"
site:example.com filetype:pdf "cybersecurity report"
```
> L'obiettivo non è scrivere la query più lunga. Aggiungi il **più piccolo filtro** che rimuove i risultati irrilevanti.

**Search hygiene**
- Usa più varianti di ricerca: le parole cambiano ciò che Google indicizza.
- Controlla più pagine di risultati per le fonti meno prominenti.
- Apri la **fonte originale**, non fidarti solo dello snippet.
- Registra le query utili così l'indagine è riproducibile.

**➕ Extra — regole di sintassi aggiuntive**

| Regola | Esempio | Effetto |
|---|---|---|
| Nessuno spazio dopo `:` | `site:example.com` ✅ (non `site: example.com`) | l'operatore si lega al termine |
| `#..#` intervallo numerico | `camera $50..$100` · `report 2020..2024` | range di valori/anni |
| `AROUND(n)` | `apache AROUND(3) config` | prossimità tra parole |
| `before:` / `after:` | `after:2024-01-01 before:2025-01-01` | filtro temporale |

---

## 02 — Core Google Operators

Gli operatori più utili per restringere i risultati pubblici.

| Operator | Example | Purpose |
|---|---|---|
| `site:` | `site:example.com` | Limita i risultati a un dominio |
| `filetype:` | `filetype:pdf` | Trova un formato file specifico |
| `intitle:` | `intitle:"security policy"` | Termini nel titolo della pagina |
| `allintitle:` | `allintitle:security policy` | Più termini nel titolo |
| `inurl:` | `inurl:docs` | Termini dentro l'URL |
| `allinurl:` | `allinurl:docs policy` | Più termini nell'URL |
| `intext:` | `intext:"contact us"` | Termini nel testo della pagina |
| `allintext:` | `allintext:security policy` | Più termini nel testo |
| `related:` | `related:example.com` | Pagine che Google considera correlate |
| `cache:` | `cache:example.com` | Cache storica (sintassi non sempre disponibile) |

**High-value combinations**
```text
site:example.com filetype:pdf
site:example.com intitle:"annual report"
site:example.com inurl:docs
site:example.com intext:"security policy"
site:example.com filetype:xlsx
```

> La disponibilità degli operatori può cambiare nel tempo. Se un operatore non si comporta più come previsto, adattati al comportamento attuale di Google e ad altre fonti pubbliche legittime.
>
> **Discovery** trova qualcosa che vale la pena indagare. **Verification** stabilisce se l'informazione è affidabile.

---

## 03 — File & Document Discovery

Usa i filtri `filetype` e `site` per localizzare documenti pubblici in modo efficiente.

| Goal | Example query |
|---|---|
| Public PDFs | `site:example.com filetype:pdf` |
| Presentations | `site:example.com filetype:pptx` |
| Spreadsheets | `site:example.com filetype:xlsx` |
| Text documents | `site:example.com filetype:docx` |
| Reports | `site:example.com filetype:pdf "annual report"` |
| Policies | `site:example.com filetype:pdf "privacy policy"` |
| Research | `site:example.com filetype:pdf research` |
| Documentation | `site:example.com filetype:pdf documentation` |

**Useful document pivots**
```text
site:example.com filetype:pdf
site:example.com filetype:pdf "incident response"
site:example.com filetype:pdf "incident response" 2025
```

**What to extract from a public document**

| Field | Examples |
|---|---|
| Metadata | Autore, organizzazione, data di creazione, software |
| Identifiers | Numero report, titolo documento, versione |
| References | Domini linkati, nomi progetto, contatti pubblici |
| Timeline | Data di pubblicazione, cronologia revisioni |
| Context | Cosa il documento afferma effettivamente |

> Non usare l'indicizzazione pubblica come scusa per accedere a materiale riservato. Se un documento espone informazioni pubblicate involontariamente, gestiscilo in modo responsabile ed evita ridistribuzioni inutili.

**➕ Extra — altri formati/pivot ad alto valore**
```text
filetype:log intext:password
ext:sql intext:"INSERT INTO"
ext:env intext:DB_PASSWORD        # file .env di config
ext:bak OR ext:old OR ext:backup  # backup dimenticati
intitle:"index of" (backup OR db OR dump)
```
Formati ad alto valore: `pdf, docx, xlsx, csv, pptx, txt, log, sql, env, conf, ini, bak, json, xml`.

---

## 04 — URL & Page Targeting

Usa gli operatori di URL e titolo per localizzare classi specifiche di pagine pubbliche.

| Pattern | Example | Use |
|---|---|---|
| `inurl:` | `inurl:docs` | URL contenenti un termine |
| `intitle:` | `intitle:"login"` | Pagine con un termine nel titolo |
| `intitle:` | `intitle:"documentation"` | Pagine di documentazione |
| `inurl:` | `inurl:blog` | Sezioni blog |
| `inurl:` | `inurl:careers` | Pagine "lavora con noi" |
| `inurl:` | `inurl:press` | Pagine stampa |
| `inurl:` | `inurl:status` | Pagine di stato/status |

**Targeting patterns**
```text
site:example.com inurl:docs
site:example.com intitle:"documentation"
site:example.com inurl:blog "security"
site:example.com inurl:careers "engineering"
site:example.com intitle:"press release"
```

> Non dare per scontato che una categoria di pagina implichi contenuto sensibile. Gli operatori aiutano solo a **localizzare** pagine indicizzate; **non** concedono accesso a nulla.

**Finding forgotten public content**
Per un'organizzazione che sei autorizzato a esaminare, confronta le pagine attuali con riferimenti pubblici storici o più vecchi. Cerca vecchi nomi di progetto, documentazione ritirata, sottodomini dismessi e terminologia obsoleta. Verifica sempre se un vecchio risultato è ancora rilevante.

---

## 05 — Combining Operators

Il vero potere viene dal **combinare piccoli filtri** invece di scrivere un'unica query enorme.

```text
[domain] + [content type] + [topic] + [specific phrase]
```

| Objective | Example |
|---|---|
| Public security PDFs | `site:example.com filetype:pdf security` |
| A specific report | `site:example.com filetype:pdf "incident report"` |
| Documentation | `site:example.com inurl:docs intitle:documentation` |
| Public spreadsheets | `site:example.com filetype:xlsx` |
| Older material | `site:example.com filetype:pdf 2024` |
| Specific wording | `site:example.com "responsible disclosure"` |

**Three-stage narrowing**
```text
site:example.com security
site:example.com security filetype:pdf
site:example.com security filetype:pdf "vulnerability disclosure"
```

**Pivoting method**
- Trova un risultato pubblico utile.
- Estrai un termine unico: nome progetto, titolo report, sottodominio, autore o frase.
- Cerca quel termine con `site:`, `filetype:`, `intitle:` o `inurl:`.
- Confronta risultati indipendenti prima di trarre conclusioni.

> Un buon dork **riduce il rumore**. Se aggiungere un altro operatore rende il set troppo stretto, rimuovilo e prova un pivot diverso.

---

## 06 — OSINT & Defensive Security Workflows

Il Google dorking può supportare ricerca legittima **senza interagire con i sistemi**.

| Workflow | Example starting point |
|---|---|
| Company research | `site:company.com "security"` |
| Public policy research | `site:company.com filetype:pdf policy` |
| Vulnerability research | `site:vendor.com "security advisory"` |
| Responsible disclosure | `site:company.com "security.txt" OR "bug bounty"` |
| Technology research | `site:company.com filetype:pdf architecture` |
| News / timeline research | `"distinctive phrase" company` |
| Academic research | `site:edu filetype:pdf "topic"` |

**Security.txt discovery**
```text
site:example.com "security.txt"
```
Aiuta a localizzare un contatto di sicurezza pubblicato o una policy di vulnerability disclosure. Segui le regole e lo scope dichiarati dall'organizzazione.

**Defensive exposure review**
Le organizzazioni possono usare i motori di ricerca per identificare i **propri** documenti indicizzati e pagine obsolete. Se scopri materiale sensibile appartenente a un'organizzazione che **non controlli**, non tentare di accedere a sistemi riservati o aggirare i controlli. Usa il canale appropriato di responsible-disclosure.

**Research log** — traccia ogni reperto in modo riproducibile:

| Field | Record |
|---|---|
| Query | La query Google esatta usata |
| Timestamp | Quando il risultato è stato osservato |
| URL | URL della fonte originale |
| Finding | Cosa mostra effettivamente la fonte |
| Confidence | Confirmed / probable / possible / unknown |

**➕ Extra — sweep difensivo sul TUO dominio (in-scope)**
```text
site:tuodominio.com                          # superficie indicizzata
site:*.tuodominio.com -www                   # sottodomini
site:tuodominio.com intitle:"index of"       # directory aperte
site:tuodominio.com (ext:env OR ext:sql OR ext:log) intext:(password OR key)
site:github.com "tuodominio.com" password    # fughe su terze parti
site:pastebin.com "tuodominio.com"
```
Fonti oltre Google: **Bing, DuckDuckGo, Yandex** (ripeti gli stessi dork), **crt.sh** (sottodomini via cert transparency), **Shodan/Censys** (dispositivi), **Wayback Machine** (versioni storiche).

---

## 07 — Verification, Ethics & Quick Reference

Usa il dorking per scoprire informazioni pubbliche **responsabilmente** — e verifica prima di riportare.

**Verification checklist**
- [ ] La fonte è pubblica e legittima?
- [ ] L'informazione è attuale?
- [ ] La pagina originale supporta l'affermazione?
- [ ] Il reperto può essere confermato in modo indipendente?
- [ ] Il risultato potrebbe essere un duplicato, mirror o copia obsoleta?
- [ ] Sto esponendo più informazioni personali/sensibili del necessario?

**Quick operator card**

| Operator | Remember |
|---|---|
| `"phrase"` | Frase esatta |
| `site:` | Restrizione a dominio |
| `filetype:` | Formato file |
| `intitle:` | Titolo pagina |
| `allintitle:` | Più termini nel titolo |
| `inurl:` | Testo dell'URL |
| `allinurl:` | Più termini nell'URL |
| `intext:` | Testo della pagina |
| `-term` | Escludi termine |
| `OR` | Termini alternativi |

**Ready-to-use templates**
```text
site:TARGET filetype:pdf "TOPIC"
site:TARGET intitle:"TITLE"
site:TARGET inurl:PATH "KEYWORD"
site:TARGET filetype:xlsx "KEYWORD"
"EXACT PHRASE" -UNWANTED
```

> **Ethics & legal boundary** — il Google dorking è una **tecnica di ricerca, non un meccanismo di autorizzazione**. Usalo per informazioni che sei autorizzato a esaminare. Non aggirare l'autenticazione, non sfruttare sistemi, non accedere ad account privati, non scaricare dati riservati, non usare le informazioni scoperte per danneggiare qualcuno. Rispetta leggi applicabili, regole delle piattaforme e policy di responsible-disclosure.
>
> **Final rule:** Discover → verify → document → report responsibly.

*This is an original educational cheat sheet. Il comportamento e gli operatori di Google possono cambiare, quindi verifica la funzionalità attuale prima di affidarti a un operatore specifico.*

---

## 08 — ➕ Extra: Template estesi pronti all'uso

*(Sezione ampliata oltre l'originale. Sostituisci `TARGET.com` con il dominio in-scope.)*

```text
# --- Superficie & sottodomini ---
site:TARGET.com
site:*.TARGET.com -www

# --- Documenti ---
site:TARGET.com (filetype:pdf OR filetype:doc OR filetype:docx OR filetype:xls OR filetype:xlsx OR filetype:csv OR filetype:ppt OR filetype:pptx)
filetype:pdf site:TARGET.com intext:("confidential" OR "internal use only" OR "do not distribute")

# --- Directory & backup esposti ---
site:TARGET.com intitle:"index of"
site:TARGET.com (ext:bak OR ext:old OR ext:backup OR ext:zip OR ext:tar OR ext:gz)

# --- Config & segreti ---
site:TARGET.com (ext:env OR ext:conf OR ext:ini OR ext:yml OR ext:yaml OR ext:json)
site:TARGET.com ext:sql intext:("INSERT INTO" OR "CREATE TABLE")
site:TARGET.com ext:log intext:(password OR error OR exception)

# --- Login & pannelli ---
site:TARGET.com (inurl:admin OR inurl:login OR inurl:dashboard OR inurl:portal OR intitle:"sign in")
site:TARGET.com (inurl:wp-admin OR inurl:phpmyadmin OR inurl:cpanel)

# --- Parametri / input ---
site:TARGET.com (inurl:?id= OR inurl:?page= OR inurl:?file= OR inurl:?q=)

# --- Fughe su terze parti ---
site:github.com "TARGET.com" (password OR secret OR api_key OR token)
site:pastebin.com "TARGET.com"
site:trello.com OR site:s3.amazonaws.com "TARGET"

# --- People / email ---
"@TARGET.com" (filetype:xlsx OR filetype:csv OR filetype:pdf)
"Nome Cognome" (site:linkedin.com OR site:TARGET.com)

# --- Filtri temporali di verifica ---
site:TARGET.com after:2024-01-01 before:2025-01-01
```

### Risorse correlate
- **Google Hacking Database (GHDB)** — exploit-db.com/google-hacking-database
- **crt.sh** — sottodomini via certificate transparency
- **Wayback Machine** — web.archive.org
- **Shodan / Censys / FOFA** — dork su dispositivi e servizi esposti
- **Automazione:** `theHarvester`, `dorkscout`, `pagodo` (attenzione a rate-limit/CAPTCHA)
