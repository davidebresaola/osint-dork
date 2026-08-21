<div align="center">

# 🔎 osint-dork

**Ricognizione OSINT con un'interfaccia web stile motore di ricerca.**

Scrivi un'azienda o un dominio → il tool risolve il dominio, mappa la superficie
(sottodomini, DNS, documenti storici), genera dork mirati e — se autorizzato —
sonda e analizza i punti di login.

Gira **in locale**, usa **solo fonti gratuite**. Nessuna API a pagamento, nessuna chiave.

![Python](https://img.shields.io/badge/python-3.11+-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Local only](https://img.shields.io/badge/deploy-local-orange)

</div>

---

## 🖥️ Interfaccia

<div align="center">

**Home** — scrivi un target, scegli le opzioni, cerca.

<img src="docs/home-dark.png" width="80%" alt="Homepage osint-dork">

**Risultati** — sottodomini, DNS/WHOIS, GitHub, dork filtrabili per categoria, endpoint di login.

<img src="docs/results-dark.png" width="80%" alt="Pagina risultati osint-dork">

</div>

---

## ⚠️ Uso legale e responsabile — LEGGERE

Il tool include funzioni di **enumerazione attiva** (probe login, deep scan) che inviano
richieste HTTP ai sistemi del target. Usale **solo** su sistemi:

- di tua proprietà, **oppure**
- per cui hai **autorizzazione scritta** (pentest / red team in scope), **oppure**
- nell'ambito di un bug bounty che lo consenta.

La **raccolta passiva** (sottodomini, DNS, RDAP, Wayback, dork) usa solo informazioni già
pubbliche e non tocca i sistemi target.

> Scoprire un'informazione non autorizza ad accedervi. Rispetta leggi, ToS e responsible
> disclosure. **L'uso è a tua completa responsabilità.**

---

## 🚀 Avvio

```bash
git clone https://github.com/davidebresaola/osint-dork.git
cd osint-dork
./run.sh
```

Al primo avvio crea l'ambiente, installa le dipendenze e apre l'interfaccia su
**http://127.0.0.1:8000**. Fatto — usi tutto dal browser.

### Requisiti

| | |
|---|---|
| **Python 3.11+** | obbligatorio |
| **Chromium di sistema** | solo per ricerca live nel browser e deep scan (`sudo apt install chromium`) |
| Dipendenze Python | installate in automatico da `run.sh` |

---

## ✨ Cosa fa

Tutto si comanda dall'interfaccia. Le opzioni avanzate (browser, probe, deep scan) sono
sotto la barra di ricerca.

| Funzione | Fonte | Tipo |
|---|---|---|
| 🧠 Risoluzione dominio dal nome | Wikipedia / Wikidata / DNS | passiva |
| 🌐 Sottodomini | crt.sh → Cert Spotter (fallback) | passiva |
| 🧭 DNS & WHOIS | dnspython + RDAP | passiva |
| 📄 URL storici | Wayback Machine | passiva |
| 🐙 Repo pubblici | GitHub API | passiva |
| 🏷️ Rilevamento settore | keyword (università, aeroporto, sanità, banche, PA…) | passiva |
| 🔍 Dork mirati | template EN + IT + settore + login, con link Google/Bing/DDG | passiva |
| 🌍 Ricerca live | Google / Bing / DuckDuckGo via browser reale | passiva |
| 🔒 **Probe login** | path noti su ogni host | **attiva** |
| 🧬 **Deep scan** | fetch + analisi delle pagine trovate | **attiva** |

**Punti di forza:**

- **Capisce il target**: scrivi il nome di un'azienda, trova il suo dominio da solo.
- **Dork in italiano**: riservato/uso interno, area riservata, fatture/PEC, bandi/appalti, GDPR, CV.
- **Login intelligence**: fingerprinta i login con **credenziali di dominio** (ADFS / Entra ID /
  OWA / NTLM), estrae i form (action, campi user/pwd, IdP di redirect) e collassa i catch-all.
- **CAPTCHA-aware**: la ricerca live apre un browser reale dove risolvi il CAPTCHA una volta.

---

## 📂 Output

Ogni scan salva in `out/<target>/` (ignorato da git — contiene dati reali):

- `results.json` — reperti strutturati
- `dorks.md` — dork con link cliccabili
- `login_probe.json` + `login_pages/` — endpoint di login e HTML salvato
- `deep_scan.json` + `deep_prompt.md` — pagine analizzate + prompt per un'analisi AI esterna
- `audit.log` — traccia di ogni query

---

## 🤖 E l'AI?

Il tool **non** contiene AI e **non** chiama alcun modello: il motore è deterministico.
Genera però un file `deep_prompt.md` con i dati raccolti + istruzioni, pensato per essere
dato a un assistente AI (es. Claude Code) che scrive un report ragionato. L'AI è un passo
**esterno e opzionale**, non serve alcuna API key per usare il tool.

---

## 📜 Licenza

MIT — vedi [`LICENSE`](LICENSE). Fornito "così com'è", senza garanzie. L'autore non è
responsabile per usi impropri o non autorizzati.
