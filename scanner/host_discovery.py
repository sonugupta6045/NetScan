from scapy.all import ARP, Ether, srp
import socket
import subprocess
import ipaddress
import concurrent.futures
import re
import platform
from datetime import datetime


def get_local_network() -> str:
    """Auto-detect the local network range from the default gateway interface."""
    try:
        if platform.system() == "Windows":
            # Use ipconfig to find gateway and IP
            result = subprocess.run(
                ["ipconfig"], capture_output=True, text=True, timeout=5
            )
            output = result.stdout

            # Find adapter blocks that have a Default Gateway set
            blocks = re.split(r'\n(?=\S)', output)
            for block in blocks:
                gateway_match = re.search(r'Default Gateway.*?:\s*([\d.]+)', block)
                ip_match = re.search(r'IPv4 Address.*?:\s*([\d.]+)', block)
                mask_match = re.search(r'Subnet Mask.*?:\s*([\d.]+)', block)
                if gateway_match and ip_match and gateway_match.group(1).strip():
                    ip = ip_match.group(1).strip()
                    mask = mask_match.group(1).strip() if mask_match else "255.255.255.0"
                    try:
                        net = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
                        return str(net)
                    except ValueError:
                        continue
        else:
            # Linux/Mac: use ip route
            result = subprocess.run(
                ["ip", "route", "show", "default"], capture_output=True, text=True, timeout=5
            )
            match = re.search(r'default via ([\d.]+) dev (\S+)', result.stdout)
            if match:
                gateway = match.group(1)
                try:
                    net = ipaddress.IPv4Network(f"{gateway}/24", strict=False)
                    return str(net)
                except ValueError:
                    pass
    except Exception:
        pass
    return "192.168.1.0/24"  # ultimate fallback


def _ping_host(ip: str) -> dict | None:
    """Ping a single host. Returns host dict or None."""
    try:
        if platform.system() == "Windows":
            # Windows: -n 1 (count), -w 800 (timeout ms)
            result = subprocess.run(
                ["ping", "-n", "1", "-w", "800", str(ip)],
                capture_output=True, text=True, timeout=5,
                creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, 'CREATE_NO_WINDOW') else 0
            )
            # Check for successful reply — look for "Reply from" or "TTL="
            # Works regardless of Windows locale
            if result.returncode == 0 and ("TTL=" in result.stdout or "ttl=" in result.stdout or
                                            "Reply from" in result.stdout or "reply from" in result.stdout.lower()):
                try:
                    hostname = socket.gethostbyaddr(str(ip))[0]
                except socket.herror:
                    hostname = "Unknown"
                return {"ip": str(ip), "mac": "N/A (ping)", "hostname": hostname}
        else:
            # Linux/Mac
            result = subprocess.run(
                ["ping", "-c", "1", "-W", "1", str(ip)],
                capture_output=True, text=True, timeout=3
            )
            if result.returncode == 0:
                try:
                    hostname = socket.gethostbyaddr(str(ip))[0]
                except socket.herror:
                    hostname = "Unknown"
                return {"ip": str(ip), "mac": "N/A (ping)", "hostname": hostname}
    except (subprocess.TimeoutExpired, Exception):
        pass
    return None


def _tcp_probe(ip: str, ports=(80, 443, 22, 8080, 445, 139, 53, 21, 3389, 8443, 554, 9100)) -> dict | None:
    """Try TCP connect on common ports to discover live hosts."""
    for port in ports:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.5)
            result = s.connect_ex((str(ip), port))
            s.close()
            if result == 0:
                try:
                    hostname = socket.gethostbyaddr(str(ip))[0]
                except socket.herror:
                    hostname = "Unknown"
                return {"ip": str(ip), "mac": "N/A (tcp)", "hostname": hostname}
        except Exception:
            pass
    return None


def discover_hosts_arp(network: str) -> list[dict]:
    """Original ARP-based discovery (requires admin/root)."""
    try:
        arp = ARP(pdst=network)
        ether = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = ether / arp
        result = srp(packet, timeout=3, verbose=False)[0]

        hosts = []
        for sent, received in result:
            ip = received.psrc
            mac = received.hwsrc
            try:
                hostname = socket.gethostbyaddr(ip)[0]
            except socket.herror:
                hostname = "Unknown"
            hosts.append({"ip": ip, "mac": mac, "hostname": hostname})
        return hosts
    except Exception:
        return []


def discover_hosts_ping(network: str) -> list[dict]:
    """Ping sweep fallback (works without admin privileges)."""
    try:
        net = ipaddress.IPv4Network(network, strict=False)
    except ValueError:
        return []

    hosts = []
    ip_list = list(net.hosts())
    if len(ip_list) > 254:
        ip_list = ip_list[:254]

    print(f"[*] Ping sweep: scanning {len(ip_list)} IPs in {network}...")

    # Phase 1: Parallel ping sweep
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
        futures = {executor.submit(_ping_host, str(ip)): str(ip) for ip in ip_list}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                hosts.append(result)
                print(f"  [+] Host alive: {result['ip']} ({result['hostname']})")

    # Phase 2: If ping found nothing, try TCP probe as last resort
    if not hosts:
        print(f"[*] Ping found 0 hosts. Trying TCP probe on common ports...")
        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
            futures = {executor.submit(_tcp_probe, str(ip)): str(ip) for ip in ip_list}
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    hosts.append(result)
                    print(f"  [+] Host alive (TCP): {result['ip']} ({result['hostname']})")

    return hosts


def discover_hosts(network: str = None) -> list[dict]:
    """Auto-detect best method: try ARP first, fallback to ping sweep.
    If network is None or default, auto-detects local network range."""
    if not network or network == "auto":
        network = get_local_network()
        print(f"[*] Auto-detected network: {network}")

    # Try ARP first (fastest, most accurate — but needs admin)
    hosts = discover_hosts_arp(network)
    if hosts:
        return hosts

    # Fallback: ping sweep (works without admin on Windows)
    print(f"[!] ARP scan returned 0 hosts (requires admin). Falling back to ping sweep...")
    hosts = discover_hosts_ping(network)
    return hosts