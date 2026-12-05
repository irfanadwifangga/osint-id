import json
import webbrowser
from pathlib import Path

from phonenumbers import NumberParseException
from rich.console import Console
from rich.prompt import Confirm, Prompt
from rich.table import Table

from osint_id.modules.domain import full_domain_osint
from osint_id.modules.phone import build_links, parse_number

console = Console()


def run_phone_osint():
    nomor = Prompt.ask("Nomor HP target (contoh: 085199486615)")
    nama = Prompt.ask("Nama/alias pelaku (Enter jika kosong)", default="")

    try:
        info = parse_number(nomor)
    except (ValueError, NumberParseException) as e:
        console.print(f"[bold red][!] Error:[/bold red] {e}")
        return

    table = Table(title="Info Dasar Nomor", show_header=False)
    table.add_column("Field", style="bold")
    table.add_column("Value")
    table.add_row("Format Lokal", info["clean_local"])
    table.add_row("Format E.164", info["e164"])
    table.add_row("Format Dash", info["national_dash"])
    table.add_row("Provider", info["provider"])
    table.add_row("Wilayah", info["region"])
    console.print(table)

    links = build_links(info, nama)
    console.print("\n[bold yellow]Link OSINT:[/bold yellow]")
    for idx, (label, url) in enumerate(links, 1):
        console.print(f"{idx}. [bold]{label}[/bold]\n   [dim]{url}[/dim]")

    if Confirm.ask("\nBuka semua link di browser sekarang?", default=False):
        for _, url in links:
            webbrowser.open_new_tab(url)
        console.print("[bold green][+] Semua tab dibuka.[/bold green]")


def print_kv_table(title: str, data: dict):
    table = Table(title=title, show_header=False)
    table.add_column("Field", style="bold cyan")
    table.add_column("Value")
    for k, v in data.items():
        if isinstance(v, list):
            val = "\n".join(str(x) for x in v) if v else "-"
        else:
            val = str(v)
        table.add_row(k, val)
    console.print(table)


def run_domain_osint():
    domain = Prompt.ask("Masukkan domain target (contoh: lions.finance)").strip()
    domain = domain.replace("https://", "").replace("http://", "").split("/")[0]

    with console.status(
        f"[bold green]Mengumpulkan semua data OSINT untuk {domain}...[/bold green]"
    ):
        report = full_domain_osint(domain)

    print_kv_table(f"1. Server & IP ({domain})", report["ip_info"])
    print_kv_table("2. Registrasi (RDAP)", report["rdap"])
    print_kv_table("3. DNS Records", report["dns"])
    print_kv_table("4. Sertifikat SSL", report["ssl"])
    print_kv_table("5. Web Scan & Kontak Ditemukan", report["web_scan"])

    subs = report["subdomains_crtsh"]
    console.print(
        f"\n[bold yellow]6. Subdomain (crt.sh):[/bold yellow] {', '.join(subs) if subs else '-'}"
    )

    if Confirm.ask("\nSimpan hasil lengkap ke file JSON?", default=True):
        out_path = Path(f"report_{domain.replace('.', '_')}.json")
        out_path.write_text(
            json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        console.print(f"[bold green][+] Tersimpan di {out_path}[/bold green]")


def main():
    console.print("[bold cyan]OSINT-ID // Full Footprinting Tool[/bold cyan]\n")
    console.print("1. OSINT Nomor HP")
    console.print("2. OSINT Domain (Full Scan)")

    pilihan = Prompt.ask("\nPilih menu", choices=["1", "2"], default="2")
    if pilihan == "1":
        run_phone_osint()
    else:
        run_domain_osint()


if __name__ == "__main__":
    main()
