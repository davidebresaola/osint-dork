"""Curated list of well-known login / admin / VPN / SSO endpoint paths to probe.

Grouped by kind. Each entry: (path, kind, label). The probe fetches these on
every discovered host and fingerprints the response. Focus: places where a user
authenticates — especially with DOMAIN (AD / Entra ID) credentials, the prime
password-spray surface for an authorised red-team engagement.
"""
from __future__ import annotations

# path, kind, human label
LOGIN_PATHS: list[tuple[str, str, str]] = [
    # --- Webmail (Exchange / OWA / others) ---
    ("/owa/", "webmail", "Exchange OWA"),
    ("/owa/auth/logon.aspx", "webmail", "Exchange OWA logon"),
    ("/ecp/", "webmail", "Exchange ECP (admin)"),
    ("/mail/", "webmail", "Generic /mail"),
    ("/webmail/", "webmail", "Generic webmail"),
    ("/roundcube/", "webmail", "Roundcube"),
    ("/zimbra/", "webmail", "Zimbra"),
    ("/Microsoft-Server-ActiveSync", "webmail", "Exchange ActiveSync"),

    # --- SSO / AD / Entra ID / ADFS ---
    ("/adfs/ls/", "sso-ad", "ADFS login endpoint"),
    ("/adfs/ls/idpinitiatedsignon.aspx", "sso-ad", "ADFS IdP-initiated sign-on"),
    ("/FederationMetadata/2007-06/FederationMetadata.xml", "sso-ad", "ADFS federation metadata"),
    ("/.well-known/openid-configuration", "sso-ad", "OpenID Connect discovery"),
    ("/oauth2/authorize", "sso-ad", "OAuth2 authorize"),
    ("/saml/login", "sso-ad", "SAML login"),
    ("/simplesaml/", "sso-ad", "SimpleSAMLphp"),
    ("/auth/realms/master", "sso-ad", "Keycloak realm"),

    # --- VPN / remote access ---
    ("/remote/login", "vpn", "Fortinet SSL VPN"),
    ("/global-protect/login.esp", "vpn", "Palo Alto GlobalProtect"),
    ("/dana-na/auth/url_default/welcome.cgi", "vpn", "Pulse Secure / Ivanti"),
    ("/+CSCOE+/logon.html", "vpn", "Cisco ASA/AnyConnect"),
    ("/vpn/index.html", "vpn", "Citrix Gateway"),
    ("/RDWeb/Pages/", "vpn", "RD Web Access"),
    ("/citrix/", "vpn", "Citrix"),

    # --- Admin / management panels ---
    ("/admin/", "admin", "Generic /admin"),
    ("/administrator/", "admin", "Joomla admin"),
    ("/wp-login.php", "admin", "WordPress login"),
    ("/wp-admin/", "admin", "WordPress admin"),
    ("/user/login", "admin", "Drupal login"),
    ("/phpmyadmin/", "admin", "phpMyAdmin"),
    ("/adminer.php", "admin", "Adminer"),
    ("/manager/html", "admin", "Tomcat Manager"),
    ("/ui/login", "admin", "VMware vCenter UI"),
    ("/login", "admin", "Generic /login"),
    ("/console/", "admin", "Generic console"),

    # --- App/API login ---
    ("/api/login", "app", "API login"),
    ("/j_security_check", "app", "Java j_security_check"),
    ("/login.action", "app", "Struts/Confluence login"),
]

# Signatures that strongly indicate DOMAIN-credential (AD / Entra ID) logins.
DOMAIN_LOGIN_SIGNATURES: dict[str, list[str]] = {
    "ADFS": ["adfs/ls", "SamlRequest", "MSISAuth", "ADFS", "userNameInput"],
    "Entra ID / Azure AD": [
        "login.microsoftonline.com", "aadcdn", "urlMsaSignUp",
        "login with your organizational account", "account aziendale",
        "convergedLogin", "msauth",
    ],
    "OWA / Exchange (AD)": ["owa/auth", "OutlookSession", "Outlook Web App",
                            "X-OWA-Version", "flogon.js"],
    "Kerberos/NTLM (WWW-Authenticate)": ["Negotiate", "NTLM"],
    "Keycloak": ["kc-form-login", "keycloak", "auth/realms"],
    "SAML (generic)": ["SAMLRequest", "SAMLResponse", "samlp:"],
}
