"""Automatic sector detection + sector-specific dorks.

Instead of a manual '--airport' flag, infer the target's sector from its name,
domain, and (when available) its Wikidata description, then add relevant dorks.
Generic: covers airports, universities, healthcare, banking, public admin,
e-commerce, energy — extend SECTORS freely.
"""
from __future__ import annotations

from .dorks import Dork


# keyword -> sector. Matched against name + domain + wikidata description.
SECTOR_KEYWORDS: dict[str, list[str]] = {
    "airport": ["aeroporto", "airport", "aeroport", "scalo", "flughafen"],
    "university": ["università", "universita", "university", "ateneo", "campus",
                   "politecnico", "scuola superiore", "facoltà", "rettorato"],
    "healthcare": ["ospedale", "hospital", "asl", "sanit", "clinica", "salute",
                   "azienda ospedaliera", "policlinico"],
    "banking": ["banca", "bank", "credito", "cassa di risparmio", "bcc", "finanz"],
    "public": ["comune", "regione", "provincia", "ministero", "gov", "agenzia",
               "municipal", "prefettura", "città metropolitana"],
    "ecommerce": ["shop", "store", "ecommerce", "e-commerce", "negozio", "retail"],
    "energy": ["energia", "energy", "gas", "luce", "utility", "acqua", "rete"],
    "transport": ["trasporti", "transport", "ferrovie", "mobilità", "tpl", "autobus"],
}

# sector -> extra dork templates (query, category, why). {d}=domain, {c}=company.
SECTOR_DORKS: dict[str, list[tuple[str, str, str]]] = {
    "airport": [
        ('site:{d} (inurl:voli OR inurl:flight OR inurl:arrivi OR inurl:partenze OR inurl:orari)',
         "sector-airport", "Voli / arrivi / partenze"),
        ('site:{d} (inurl:parcheggi OR inurl:parking OR inurl:prenota OR inurl:booking OR inurl:biglietti)',
         "sector-airport", "Parcheggi / prenotazioni / biglietti"),
        ('site:{d} ("handling" OR "scalo" OR "airside" OR "landside" OR "PRM" OR "slot")',
         "sector-airport", "Documenti operativi di scalo"),
    ],
    "university": [
        ('site:{d} (inurl:studenti OR inurl:esse3 OR inurl:segreteria OR inurl:moodle OR inurl:esami)',
         "sector-university", "Portali studenti / segreteria / e-learning"),
        ('site:{d} (inurl:rubrica OR inurl:people OR inurl:docenti OR inurl:staff OR "posta elettronica")',
         "sector-university", "Rubrica / docenti / personale"),
        ('site:{d} (filetype:pdf ("verbale" OR "bando" OR "graduatoria" OR "regolamento" OR "delibera"))',
         "sector-university", "Verbali / bandi / graduatorie / regolamenti"),
        ('site:{d} (inurl:webmail OR inurl:owa OR "posta studenti" OR "posta di ateneo")',
         "sector-university", "Webmail di ateneo (login credenziali dominio)"),
    ],
    "healthcare": [
        ('site:{d} (inurl:cup OR inurl:prenotazioni OR inurl:referti OR inurl:fascicolo)',
         "sector-healthcare", "CUP / prenotazioni / referti / fascicolo sanitario"),
        ('site:{d} filetype:pdf ("consenso informato" OR "cartella clinica" OR "privacy" OR "delibera")',
         "sector-healthcare", "Documenti sanitari / privacy / delibere"),
    ],
    "banking": [
        ('site:{d} (inurl:login OR inurl:accessi OR "home banking" OR "area clienti" OR inurl:ebanking)',
         "sector-banking", "Home banking / area clienti"),
        ('site:{d} filetype:pdf ("condizioni" OR "trasparenza" OR "foglio informativo" OR "IBAN")',
         "sector-banking", "Documenti bancari / trasparenza"),
    ],
    "public": [
        ('site:{d} (inurl:albo OR inurl:trasparenza OR inurl:delibere OR inurl:bandi OR "amministrazione trasparente")',
         "sector-public", "Albo pretorio / amministrazione trasparente / bandi"),
        ('site:{d} filetype:pdf ("determina" OR "delibera" OR "ordinanza" OR "gara" OR "appalto")',
         "sector-public", "Atti amministrativi / gare"),
        ('site:{d} (inurl:protocollo OR inurl:pec OR inurl:istanze OR "sportello telematico")',
         "sector-public", "Protocollo / PEC / sportello telematico"),
    ],
    "ecommerce": [
        ('site:{d} (inurl:account OR inurl:checkout OR inurl:carrello OR inurl:ordini OR inurl:cliente)',
         "sector-ecommerce", "Account / checkout / ordini"),
        ('site:{d} (inurl:admin OR inurl:magento OR inurl:wp-admin OR inurl:prestashop)',
         "sector-ecommerce", "Backend e-commerce"),
    ],
    "energy": [
        ('site:{d} (inurl:areaclienti OR "area clienti" OR inurl:bolletta OR inurl:fatture OR inurl:sportello)',
         "sector-energy", "Area clienti / bollette / sportello"),
    ],
    "transport": [
        ('site:{d} (inurl:orari OR inurl:biglietti OR inurl:abbonamenti OR inurl:acquista)',
         "sector-transport", "Orari / biglietti / abbonamenti"),
    ],
}


def detect_sectors(name: str = "", domain: str = "", description: str = "") -> list[str]:
    """Return the sectors that match the target (may be several)."""
    hay = " ".join([name or "", domain or "", description or ""]).lower()
    found = []
    for sector, kws in SECTOR_KEYWORDS.items():
        if any(kw in hay for kw in kws):
            found.append(sector)
    return found


def sector_dorks(sectors: list[str], domain: str, company: str | None = None) -> list[Dork]:
    dorks: list[Dork] = []
    for sector in sectors:
        for q, cat, why in SECTOR_DORKS.get(sector, []):
            query = q.format(d=domain, c=company or "")
            dorks.append(Dork(query, cat, why).with_links())
    return dorks
