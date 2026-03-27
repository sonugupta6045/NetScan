import nmap

def scan_ports(ip: str, ports="1-1024") -> dict:
    nm = nmap.PortScanner()
    nm.scan(hosts=ip, ports=ports,
            arguments="-sV -sC --open -T4")
    # -sV  version detection
    # -sC  default NSE scripts
    # --open  only show open ports
    # -T4  aggressive timing

    results = []
    if ip in nm.all_hosts():
        for proto in nm[ip].all_protocols():
            for port in nm[ip][proto].keys():
                s = nm[ip][proto][port]
                results.append({
                    "port":    port,
                    "protocol": proto,
                    "state":   s["state"],
                    "service": s["name"],
                    "version": s.get("version",""),
                    "product": s.get("product",""),
                })
    return {"ip": ip, "ports": results}