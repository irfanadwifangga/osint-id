import urllib.parse

import phonenumbers
from phonenumbers import carrier, geocoder


def parse_number(raw_number: str) -> dict:
    parsed = phonenumbers.parse(raw_number, "ID")
    if not phonenumbers.is_valid_number(parsed):
        raise ValueError("Nomor tidak valid. Contoh format: 085199486615")

    return {
        "provider": carrier.name_for_number(parsed, "id") or "Tidak diketahui",
        "region": geocoder.description_for_number(parsed, "id") or "Indonesia",
        "e164": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164),
        "national_dash": phonenumbers.format_number(
            parsed, phonenumbers.PhoneNumberFormat.NATIONAL
        ),
        "clean_local": f"0{parsed.national_number}",
        "clean_intl": f"62{parsed.national_number}",
    }


def build_links(info: dict, nama: str = "") -> list[tuple[str, str]]:
    n_local = info["clean_local"]
    n_intl = info["clean_intl"]
    n_e164 = info["e164"]
    n_dash = info["national_dash"]

    dork_all = f'"{n_local}" OR "{n_e164}" OR "{n_intl}" OR "{n_dash}"'
    dork_scam = f'({dork_all}) ("penipu" OR "penipuan" OR "scam" OR "kredibel" OR "traveloka" OR "lion")'
    dork_sosmed = f"({dork_all}) (site:facebook.com OR site:instagram.com OR site:tiktok.com OR site:x.com)"

    def g_url(query: str) -> str:
        return f"https://www.google.com/search?q={urllib.parse.quote(query)}"

    links = [
        ("Google Dork - Semua Variasi", g_url(dork_all)),
        ("Google Dork - Keyword Penipuan", g_url(dork_scam)),
        ("Google Dork - Sosmed", g_url(dork_sosmed)),
        ("Kredibel.com", f"https://www.kredibel.com/search/phone/{n_local}"),
        ("WhatsApp Direct", f"https://wa.me/{n_intl}"),
    ]

    if nama.strip():
        dork_nama = f'"{nama.strip()}" (site:facebook.com OR site:tiktok.com OR site:instagram.com OR "penipu")'
        links.append((f"Google Dork - Nama ({nama.strip()})", g_url(dork_nama)))

    return links
