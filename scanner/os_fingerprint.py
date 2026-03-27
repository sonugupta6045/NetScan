import nmap

def detect_os(ip: str) -> str:
    nm = nmap.PortScanner()
    nm.scan(hosts=ip,
            arguments="-O --osscan-guess")
    try:
        matches = nm[ip]["osmatch"]
        if matches:
            best = matches[0]
            return (f"{best['name']} "
                    f"(accuracy: {best['accuracy']}%)")
    except (KeyError, IndexError):
        pass
    return "Unknown"