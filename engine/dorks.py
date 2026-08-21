"""Dork generator — builds Google-dork queries + clickable links from the cheat sheet.

Two modes:
  * company/domain dorks (site:, filetype:, inurl:, exposure, third-party leaks)
  * person dorks (name + email, public profiles, documents)

Each dork carries a category and a rationale so the AI layer can reason about it.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .search import search_url


@dataclass
class Dork:
    query: str
    category: str
    why: str
    links: dict[str, str] = field(default_factory=dict)

    def with_links(self) -> "Dork":
        self.links = {
            eng: search_url(self.query, eng) for eng in ("google", "bing", "duckduckgo")
        }
        return self


def domain_dorks(domain: str) -> list[Dork]:
    d = domain
    raw = [
        (f"site:{d}", "surface", "Pagine indicizzate del dominio"),
        (f"site:*.{d} -www", "subdomains", "Sottodomini oltre www"),
        (f"site:{d} (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:pptx OR filetype:csv)",
         "documents", "Documenti pubblici"),
        (f'site:{d} filetype:pdf ("confidential" OR "internal use only" OR "do not distribute")',
         "documents", "Documenti marcati riservati ma indicizzati"),
        (f'site:{d} intitle:"index of"', "exposure", "Directory listing aperte"),
        (f"site:{d} (ext:env OR ext:conf OR ext:ini OR ext:yml OR ext:yaml OR ext:json)",
         "exposure", "File di configurazione"),
        (f'site:{d} ext:sql intext:("INSERT INTO" OR "CREATE TABLE")', "exposure", "Dump SQL"),
        (f"site:{d} ext:log intext:(password OR error OR exception)", "exposure", "File di log"),
        (f'site:{d} (inurl:admin OR inurl:login OR inurl:dashboard OR inurl:portal OR intitle:"sign in")',
         "panels", "Pannelli di login/amministrazione"),
        (f"site:{d} (inurl:wp-admin OR inurl:phpmyadmin OR inurl:cpanel)", "panels", "Pannelli noti"),
        (f"site:{d} (inurl:?id= OR inurl:?page= OR inurl:?file= OR inurl:?q=)", "params",
         "URL con parametri (potenziali input)"),
        (f'site:github.com "{d}" (password OR secret OR api_key OR token)', "leaks",
         "Segreti che citano il dominio su GitHub"),
        (f'site:pastebin.com "{d}"', "leaks", "Menzioni su Pastebin"),
        (f'site:{d} "security.txt"', "disclosure", "Contatto di sicurezza / disclosure policy"),
        (f'"@{d}" (filetype:xlsx OR filetype:csv OR filetype:pdf)', "emails",
         "Indirizzi email del dominio in documenti"),
    ]
    return [Dork(q, c, w).with_links() for q, c, w in raw]


def italian_dorks(domain: str) -> list[Dork]:
    """Dork localizzati per target italiani: termini IT + documenti/formati tipici."""
    d = domain
    raw = [
        # --- Documenti riservati in italiano ---
        (f'site:{d} filetype:pdf ("riservato" OR "uso interno" OR "confidenziale" OR "riservato e confidenziale" OR "vietata la diffusione")',
         "documents-it", "Documenti marcati riservati (termini italiani)"),
        (f'site:{d} filetype:pdf ("bozza" OR "non diffondere" OR "solo per uso interno")',
         "documents-it", "Bozze / documenti a diffusione limitata"),
        # --- Pannelli e aree riservate in italiano ---
        (f'site:{d} (inurl:accedi OR inurl:areariservata OR inurl:intranet OR inurl:riservata OR intitle:"area riservata" OR intitle:"accesso riservato")',
         "panels-it", "Aree/pannelli riservati (login in italiano)"),
        (f'site:{d} (inurl:gestione OR inurl:pannello OR inurl:amministrazione OR intitle:"pannello di controllo")',
         "panels-it", "Pannelli di gestione/amministrazione in italiano"),
        # --- PEC, fatture, contabilità ---
        (f'site:{d} (filetype:pdf OR filetype:xml) ("fattura" OR "fattura elettronica" OR "PEC" OR "protocollo")',
         "corporate-it", "Fatture / PEC / protocolli"),
        (f'site:{d} filetype:xml (intext:FatturaElettronica OR inurl:fattura)',
         "corporate-it", "Fatture elettroniche (XML SdI)"),
        # --- Gare, appalti, bandi (ente con rilevanza pubblica) ---
        (f'site:{d} filetype:pdf ("bando di gara" OR "capitolato" OR "appalto" OR "affidamento" OR "determina")',
         "procurement-it", "Gare / appalti / bandi"),
        # --- Privacy / GDPR ---
        (f'site:{d} filetype:pdf ("informativa privacy" OR "trattamento dei dati" OR "GDPR" OR "dati personali" OR "consenso")',
         "privacy-it", "Documenti privacy / GDPR"),
        # --- HR / curriculum / personale ---
        (f'site:{d} (filetype:pdf OR filetype:docx) ("curriculum" OR "CV" OR "assunzione" OR "organigramma" OR "personale")',
         "hr-it", "CV / organigrammi / documenti HR"),
        # --- Verbali, delibere, comunicati ---
        (f'site:{d} filetype:pdf ("verbale" OR "delibera" OR "comunicato stampa" OR "assemblea" OR "consiglio di amministrazione")',
         "corporate-it", "Verbali / delibere / comunicati"),
    ]
    return [Dork(q, c, w).with_links() for q, c, w in raw]


def login_dorks(domain: str) -> list[Dork]:
    """Dork mirati a endpoint di login: admin, VPN, webmail, SSO AD/Entra ID."""
    d = domain
    raw = [
        # --- Webmail ---
        (f'site:{d} (inurl:/owa OR inurl:webmail OR inurl:/mail OR intitle:"Outlook Web App" OR intitle:"Outlook Web Access")',
         "login-webmail", "Webmail Exchange/OWA"),
        (f'site:{d} (inurl:roundcube OR inurl:squirrelmail OR inurl:zimbra OR intitle:"Zimbra" OR inurl:horde)',
         "login-webmail", "Webmail open-source (Roundcube/Zimbra/Horde)"),
        # --- VPN / remote access ---
        (f'site:{d} (inurl:/remote/login OR intitle:"FortiGate" OR intitle:"Fortinet" OR inurl:/sslvpn)',
         "login-vpn", "VPN Fortinet/FortiGate SSL"),
        (f'site:{d} (inurl:/global-protect OR inurl:global-protect OR intitle:"GlobalProtect" OR intitle:"PAN-OS")',
         "login-vpn", "VPN Palo Alto GlobalProtect"),
        (f'site:{d} (inurl:/dana-na OR intitle:"Pulse Secure" OR intitle:"Ivanti" OR inurl:/dana-cached)',
         "login-vpn", "VPN Pulse Secure / Ivanti"),
        (f'site:{d} (inurl:/+CSCOE+/ OR intitle:"SSL VPN Service" OR inurl:/+webvpn+)',
         "login-vpn", "VPN Cisco AnyConnect / ASA"),
        (f'site:{d} (intitle:"Citrix" OR inurl:/vpn/index.html OR inurl:/citrix OR inurl:/Citrix/)',
         "login-vpn", "Citrix Gateway/NetScaler"),
        (f'site:{d} (inurl:/sslvpn OR intitle:"SonicWall" OR intitle:"WatchGuard" OR intitle:"Barracuda")',
         "login-vpn", "Altri gateway VPN (SonicWall/WatchGuard/Barracuda)"),
        # --- SSO / Identity Providers (AD / Entra ID / ADFS) ---
        (f'site:{d} (inurl:/adfs/ls OR inurl:/adfs OR intitle:"Sign In" adfs OR inurl:FederationMetadata)',
         "login-sso", "ADFS (Active Directory Federation Services)"),
        (f'site:{d} (inurl:login.microsoftonline.com OR "login with your organizational account" OR "account aziendale o dell\'istituto di istruzione")',
         "login-sso", "Entra ID / Azure AD login federato"),
        (f'site:{d} (inurl:/.well-known/openid-configuration OR inurl:/oauth2 OR inurl:/saml OR inurl:/simplesaml)',
         "login-sso", "Endpoint OpenID/OAuth2/SAML"),
        (f'site:{d} (inurl:/auth OR inurl:/sso OR inurl:/idp OR intitle:"Single Sign" OR intitle:"accedi con")',
         "login-sso", "Portali SSO generici"),
        (f'site:{d} (inurl:/RDWeb OR intitle:"RD Web Access" OR inurl:/rdweb/pages)',
         "login-rdp", "Remote Desktop Web Access (RDWeb)"),
        # --- Admin / gestionali ---
        (f'site:{d} (inurl:/admin OR inurl:/administrator OR inurl:/manager OR inurl:/console OR intitle:"admin login")',
         "login-admin", "Pannelli admin generici"),
        (f'site:{d} (inurl:/phpmyadmin OR inurl:/adminer OR inurl:/pma OR inurl:/dbadmin)',
         "login-admin", "Admin database (phpMyAdmin/Adminer)"),
        (f'site:{d} (inurl:/wp-login.php OR inurl:/wp-admin OR inurl:/user/login OR inurl:/administrator/index.php)',
         "login-admin", "Admin CMS (WordPress/Drupal/Joomla)"),
        (f'site:{d} (intitle:"vCenter" OR intitle:"vSphere" OR inurl:/ui/login OR intitle:"ESXi")',
         "login-admin", "VMware vCenter/ESXi"),
        (f'site:{d} (intitle:"cPanel" OR inurl::2083 OR intitle:"Plesk" OR inurl::8443 OR intitle:"Webmin" OR inurl::10000)',
         "login-admin", "Pannelli hosting (cPanel/Plesk/Webmin)"),
        (f'site:{d} (intitle:"Grafana" OR intitle:"Kibana" OR intitle:"Jenkins" OR intitle:"GitLab" OR intitle:"phpMyAdmin")',
         "login-admin", "Tool DevOps/monitoring con login"),
        (f'site:{d} (inurl:/api/login OR inurl:/rest/login OR inurl:/j_security_check OR inurl:/login.action)',
         "login-app", "Endpoint di login applicativi"),
    ]
    return [Dork(q, c, w).with_links() for q, c, w in raw]


def airport_dorks(domain: str, company: str | None = None) -> list[Dork]:
    """Dork specifici per il contesto aeroportuale (voli, parcheggi, biglietti, ops)."""
    d = domain
    raw = [
        (f'site:{d} (inurl:voli OR inurl:flight OR inurl:arrivi OR inurl:partenze OR inurl:orari)',
         "airport", "Sezioni voli / arrivi / partenze"),
        (f'site:{d} (inurl:parcheggi OR inurl:parking OR inurl:prenota OR inurl:booking OR inurl:biglietti)',
         "airport", "Parcheggi / prenotazioni / biglietti"),
        (f'site:{d} (inurl:api OR inurl:rest OR inurl:graphql OR inurl:swagger OR inurl:v1 OR inurl:v2 OR ext:json)',
         "airport-api", "Endpoint API / documentazione (Swagger, REST)"),
        (f'site:{d} ("operativo" OR "handling" OR "ground" OR "scalo" OR "airside" OR "landside" OR "PRM")',
         "airport-ops", "Documenti operativi di scalo"),
        (f'site:{d} (filetype:pdf OR filetype:xlsx) ("orario" OR "timetable" OR "slot" OR "schedule")',
         "airport", "Orari / slot / timetable"),
    ]
    if company:
        raw.append(
            (f'"{company}" ("aeroporto" OR "airport") (site:linkedin.com OR filetype:pdf)',
             "airport", "Menzioni contestuali aeroporto"))
    return [Dork(q, c, w).with_links() for q, c, w in raw]


def company_dorks(company: str) -> list[Dork]:
    c = f'"{company}"'
    raw = [
        (f"{c} (site:linkedin.com/company OR site:linkedin.com/in)", "profiles",
         "Profilo aziendale e dipendenti su LinkedIn"),
        (f"{c} filetype:pdf", "documents", "Documenti pubblici che citano l'azienda"),
        (f'{c} ("data breach" OR "leaked" OR "ransomware")', "incidents",
         "Incidenti/violazioni riportati pubblicamente"),
        (f"{c} (site:github.com OR site:gitlab.com)", "code", "Repo/organizzazioni di codice"),
        (f'{c} ("annual report" OR "bilancio" OR "partita iva")', "corporate",
         "Documenti societari/finanziari"),
    ]
    return [Dork(q, c2, w).with_links() for q, c2, w in raw]


def company_dorks_it(company: str) -> list[Dork]:
    """Dork su azienda con fonti/registri italiani."""
    c = f'"{company}"'
    raw = [
        (f'{c} (site:registroimprese.it OR site:ufficiocamerale.it OR "partita IVA" OR "codice fiscale" OR "REA")',
         "corporate-it", "Dati camerali / P.IVA / REA"),
        (f'{c} ("violazione dei dati" OR "data breach" OR "attacco informatico" OR "ransomware" OR "esfiltrazione")',
         "incidents-it", "Incidenti riportati (stampa italiana)"),
        (f'{c} (site:gazzettaufficiale.it OR "bando di gara" OR "appalto" OR "affidamento")',
         "procurement-it", "Bandi / appalti pubblici"),
        (f'{c} filetype:pdf ("comunicato stampa" OR "bilancio" OR "relazione")',
         "corporate-it", "Comunicati / bilanci / relazioni"),
    ]
    return [Dork(q, c2, w).with_links() for q, c2, w in raw]


def person_dorks(name: str, email: str | None = None) -> list[Dork]:
    n = f'"{name}"'
    raw = [
        (f"{n} (site:linkedin.com/in OR site:twitter.com OR site:github.com)", "profiles",
         "Profili social pubblici"),
        (f"{n} filetype:pdf", "documents", "Documenti pubblici che citano la persona"),
        (f"{n} (email OR contact OR CV OR resume OR curriculum)", "contact",
         "Contatti/CV pubblici"),
    ]
    dorks = [Dork(q, c, w).with_links() for q, c, w in raw]
    if email:
        e = f'"{email}"'
        dorks += [
            Dork(e, "email", "Menzioni pubbliche dell'email").with_links(),
            Dork(f"{e} (filetype:pdf OR filetype:xlsx OR filetype:csv)", "email",
                 "Email in documenti/liste").with_links(),
        ]
    return dorks
