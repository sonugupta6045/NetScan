import requests, os
from dotenv import load_dotenv
load_dotenv()

NVD_KEY = os.getenv("NVD_API_KEY")
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

def check_cve(service: str, version: str) -> list:
    if not service:
        return []
    keyword = f"{service} {version}".strip()
    headers = {"apiKey": NVD_KEY} if NVD_KEY else {}
    params  = {"keywordSearch": keyword,
               "resultsPerPage": 5}
    try:
        r = requests.get(NVD_URL, headers=headers,
                         params=params, timeout=10)
        r.raise_for_status()
        cves = []
        for item in r.json().get("vulnerabilities",[]):
            cve = item["cve"]
            m   = cve.get("metrics", {})
            score, severity = "N/A", "UNKNOWN"
            if "cvssMetricV31" in m:
                d = m["cvssMetricV31"][0]["cvssData"]
                score    = d.get("baseScore","N/A")
                severity = d.get("baseSeverity","UNKNOWN")
            desc = cve["descriptions"][0]["value"][:300]
            cves.append({"id": cve["id"], "score": score,
                         "severity": severity,
                         "description": desc})
        return cves
    except Exception as e:
        return [{"id":"API_ERROR","score":"N/A",
                 "severity":"N/A","description":str(e)}]