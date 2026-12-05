import re
import socket
import ssl

import dns.exception
import dns.resolver
import httpx
from bs4 import BeautifulSoup


def get_ip_info(domain: str) -> dict:
    try:
        ip = socket.gethostbyname(domain)
    except socket.gaierror:
        return {
            "ip": "Tidak ditemukan",
            "isp": "-",
            "org": "-",
            "as": "-",
            "country": "-",
            "city": "-",
            "reverse": "-",
        }

    try:
        fields = "status,country,regionName,city,isp,org,as,reverse"
        res = httpx.get(
            f"http://ip-api.com/json/{ip}?fields={fields}", timeout=10
        ).json()
        return {
            "ip": ip,
            "isp": res.get("isp") or "-",
            "org": res.get("org") or "-",
            "as": res.get("as") or "-",
            "country": res.get("country") or "-",
            "city": f"{res.get('city', '-')}, {res.get('regionName', '-')}",
            "reverse": res.get("reverse") or "-",
        }
    except httpx.HTTPError:
        return {
            "ip": ip,
            "isp": "-",
            "org": "-",
            "as": "-",
            "country": "-",
            "city": "-",
            "reverse": "-",
        }


def fetch_rdap(domain: str) -> dict:
    url = f"https://rdap.org/domain/{domain}"
    res = httpx.get(url, follow_redirects=True, timeout=15)
    res.raise_for_status()
    data = res.json()

    events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
    nameservers = [
        ns.get("ldhName") for ns in data.get("nameservers", []) if ns.get("ldhName")
    ]
    status = data.get("status", [])

    registrar = "-"
    abuse_email = "-"
    abuse_phone = "-"
    registrant_info = []

    for ent in data.get("entities", []):
        roles = ent.get("roles", [])
        vcard = ent.get("vcardArray", [None, []])[1]
        if "registrar" in roles:
            for item in vcard:
                if item[0] == "fn":
                    registrar = item[3]
            for sub in ent.get("entities", []):
                if "abuse" in sub.get("roles", []):
                    for item in sub.get("vcardArray", [None, []])[1]:
                        if item[0] == "email":
                            abuse_email = item[3]
                        elif item[0] == "tel":
                            abuse_phone = item[3]
        if "registrant" in roles:
            for item in vcard:
                if item[0] in ("fn", "org", "email", "adr") and item[3]:
                    registrant_info.append(f"{item[0]}: {item[3]}")

    return {
        "domain": data.get("ldhName", domain),
        "registrar": registrar,
        "abuse_email": abuse_email,
        "abuse_phone": abuse_phone,
        "created": events.get("registration", "-"),
        "updated": events.get("last changed", "-"),
        "expires": events.get("expiration", "-"),
        "nameservers": nameservers,
        "status": status,
        "registrant": registrant_info or ["Redacted / Privacy Protected"],
    }


def get_dns_records(domain: str) -> dict[str, list[str]]:
    records: dict[str, list[str]] = {}
    for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CNAME"):
        try:
            answers = dns.resolver.resolve(domain, rtype, lifetime=5)
            records[rtype] = [r.to_text() for r in answers]
        except (
            dns.resolver.NoAnswer,
            dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
        ):
            records[rtype] = []
    return records


def get_ssl_info(domain: str) -> dict:
    ctx = ssl.create_default_context()
    try:
        with (
            socket.create_connection((domain, 443), timeout=8) as sock,
            ctx.wrap_socket(sock, server_hostname=domain) as ssock,
        ):
            cert = ssock.getpeercert()
        issuer = dict(x[0] for x in cert.get("issuer", []))
        subject = dict(x[0] for x in cert.get("subject", []))
        sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
        return {
            "common_name": subject.get("commonName", "-"),
            "issuer": issuer.get("organizationName", issuer.get("commonName", "-")),
            "valid_from": cert.get("notBefore", "-"),
            "valid_until": cert.get("notAfter", "-"),
            "sans": sans,
        }
    except OSError, ssl.SSLError:
        return {
            "common_name": "-",
            "issuer": "Gagal ambil SSL",
            "valid_from": "-",
            "valid_until": "-",
            "sans": [],
        }


def get_crtsh_subdomains(domain: str) -> list[str]:
    try:
        res = httpx.get(f"https://crt.sh/?q=%.{domain}&output=json", timeout=15)
        if res.status_code != 200:
            return []
        subs = set()
        for entry in res.json():
            for name in entry.get("name_value", "").splitlines():
                clean = name.strip().lstrip("*.")
                if clean:
                    subs.add(clean)
        return sorted(subs)
    except httpx.HTTPError, ValueError:
        return []


def scan_web_content(domain: str) -> dict:
    url = f"https://{domain}"
    try:
        res = httpx.get(
            url,
            follow_redirects=True,
            timeout=15,
            headers={"User-Agent": "Mozilla/5.0"},
        )
    except httpx.HTTPError:
        return {"error": "Gagal akses halaman web"}

    soup = BeautifulSoup(res.text, "html.parser")
    text = soup.get_text(" ", strip=True)

    # Ekstrak nomor HP Indonesia, email, dan link WA/sosmed
    phones = sorted(set(re.findall(r"(?:\+62|62|0)8[1-9][0-9\-\s]{7,13}", text)))
    emails = sorted(
        set(re.findall(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", text))
    )

    links = [a.get("href", "") for a in soup.find_all("a", href=True)]
    wa_links = sorted(
        {link for link in links if "wa.me" in link or "whatsapp.com" in link}
    )
    social_links = sorted(
        {
            link
            for link in links
            if any(
                s in link
                for s in (
                    "instagram.com",
                    "facebook.com",
                    "tiktok.com",
                    "t.me",
                    "youtube.com",
                )
            )
        }
    )

    return {
        "final_url": str(res.url),
        "status_code": res.status_code,
        "server": res.headers.get("server", "-"),
        "powered_by": res.headers.get("x-powered-by", "-"),
        "title": soup.title.string.strip() if soup.title and soup.title.string else "-",
        "phones_found": phones,
        "emails_found": emails,
        "wa_links": wa_links,
        "social_links": social_links,
    }


def full_domain_osint(domain: str) -> dict:
    try:
        rdap = fetch_rdap(domain)
    except httpx.HTTPError as e:
        rdap = {"error": str(e)}

    return {
        "domain": domain,
        "ip_info": get_ip_info(domain),
        "rdap": rdap,
        "dns": get_dns_records(domain),
        "ssl": get_ssl_info(domain),
        "subdomains_crtsh": get_crtsh_subdomains(domain),
        "web_scan": scan_web_content(domain),
    }
