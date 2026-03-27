from dotenv import load_dotenv
from rich.console import Console
from rich.table import Table
from rich.progress import track
from rich.panel import Panel
import os

from scanner.host_discovery import discover_hosts
from scanner.port_scanner    import scan_ports
from scanner.os_fingerprint  import detect_os
from scanner.vuln_checker    import check_cve
from report.generator        import generate_report
from db.database             import init_db, save_scan
from utils.alerter           import send_alert
from utils.logger            import setup_logger

load_dotenv()
console = Console()
log     = setup_logger()


def main():
    network = os.getenv("NETWORK_RANGE", "192.168.1.0/24")
    console.print(Panel.fit(
        f"[bold cyan]🛡️  Home Network Vulnerability Scanner[/bold cyan]\n"
        f"[dim]Scanning network: {network}[/dim]",
        border_style="cyan"
    ))
    log.info(f"Starting scan on network: {network}")

    # ── Step 1: Host Discovery ──
    console.print("\n[bold blue]① Host Discovery (ARP)[/bold blue]")
    hosts = discover_hosts(network)
    log.info(f"Discovered {len(hosts)} host(s)")
    console.print(f"  [green]✓[/green] Found [bold]{len(hosts)}[/bold] active host(s)\n")

    results = []

    # ── Steps 2-4: Port Scan → OS Fingerprint → CVE Lookup ──
    for host in track(hosts, description="[cyan]Scanning hosts...[/cyan]"):
        log.info(f"Scanning host: {host['ip']}")

        # Port scan
        port_data = scan_ports(host["ip"])
        log.debug(f"  {host['ip']}: {len(port_data['ports'])} open port(s)")

        # OS fingerprint
        os_info = detect_os(host["ip"])
        log.debug(f"  {host['ip']}: OS = {os_info}")

        # CVE lookup for each port
        for port in port_data["ports"]:
            port["cves"] = check_cve(port["service"], port["version"])
            for cve in port["cves"]:
                log.debug(f"  {host['ip']}:{port['port']} → {cve['id']} "
                          f"(CVSS {cve['score']})")

        results.append({
            **host,
            "os":    os_info,
            "ports": port_data["ports"]
        })

    # ── Step 5: Persist to SQLite ──
    console.print("\n[bold blue]② Saving Results[/bold blue]")
    init_db()
    save_scan(network, results)
    log.info("Scan results saved to database")
    console.print("  [green]✓[/green] Results saved to SQLite database")

    # ── Step 6: Email Alert (CVSS >= 7.0) ──
    console.print("\n[bold blue]③ Security Alert Check[/bold blue]")
    alert_sent = send_alert(results)
    if alert_sent:
        console.print("  [red]⚠[/red]  Email alert sent for high/critical vulnerabilities")
        log.warning("Email alert dispatched for critical vulnerabilities")
    else:
        console.print("  [green]✓[/green] No critical alerts to dispatch")
        log.info("No critical vulnerabilities requiring email alert")

    # ── Step 7: Generate Reports ──
    console.print("\n[bold blue]④ Report Generation[/bold blue]")
    html_path, pdf_path = generate_report(results)
    log.info(f"Reports generated: {html_path}, {pdf_path}")
    console.print(f"  [green]✓[/green] HTML: [link=file://{html_path}]{html_path}[/link]")
    console.print(f"  [green]✓[/green] PDF:  [link=file://{pdf_path}]{pdf_path}[/link]")

    # ── Summary Table ──
    console.print()
    summary = Table(title="📊 Scan Summary", border_style="cyan", show_lines=True)
    summary.add_column("Host IP", style="bold cyan")
    summary.add_column("Hostname", style="dim")
    summary.add_column("OS", style="dim")
    summary.add_column("Ports", justify="center")
    summary.add_column("CVEs", justify="center")
    summary.add_column("Max CVSS", justify="center")

    for host in results:
        ports = host.get("ports", [])
        all_cves = [c for p in ports for c in p.get("cves", [])]
        max_score = "—"
        max_style = "dim"
        if all_cves:
            scores = []
            for c in all_cves:
                try:
                    scores.append(float(c.get("score", 0)))
                except (ValueError, TypeError):
                    pass
            if scores:
                mx = max(scores)
                max_score = str(mx)
                if mx >= 9.0:
                    max_style = "bold red"
                elif mx >= 7.0:
                    max_style = "bold yellow"
                elif mx >= 4.0:
                    max_style = "bold orange3"
                else:
                    max_style = "green"

        summary.add_row(
            host.get("ip", "N/A"),
            host.get("hostname", "Unknown"),
            host.get("os", "Unknown")[:30],
            str(len(ports)),
            str(len(all_cves)),
            f"[{max_style}]{max_score}[/{max_style}]"
        )

    console.print(summary)
    console.print(f"\n[bold green]✅ Scan complete![/bold green] "
                  f"Dashboard: [cyan]python dashboard/app.py[/cyan]\n")
    log.info("Scan pipeline complete")


if __name__ == "__main__":
    main()