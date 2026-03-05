import pandas as pd
import requests
import hashlib
import time
import os

# ===================== API KEYS =====================
VT_API_KEY = "PASTE_VIRUSTOTAL_API_KEY"
ABUSE_API_KEY = "PASTE_ABUSEIPDB_API_KEY"
OTX_API_KEY = "PASTE_OTX_API_KEY"

# ===================== FILE PATHS =====================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INPUT_FILE = os.path.join(BASE_DIR, "input_ips.xlsx")
OUTPUT_FILE = os.path.join(BASE_DIR, "output_threat_report.xlsx")

# ===================== SESSION =====================
session = requests.Session()
session.headers.update({"User-Agent": "ThreatIntelScanner/1.0"})

# ===================== UTIL FUNCTIONS =====================

def generate_hashes(ip):
    return {
        "md5": hashlib.md5(ip.encode()).hexdigest(),
        "sha256": hashlib.sha256(ip.encode()).hexdigest()
    }

def safe_get(url, headers=None, params=None):
    try:
        r = session.get(url, headers=headers, params=params, timeout=30)
        if r.status_code == 200:
            return r.json()
    except requests.RequestException:
        pass
    return None

def classify_severity(score):
    if score >= 100:
        return "CRITICAL"
    elif score >= 50:
        return "HIGH"
    elif score >= 20:
        return "MEDIUM"
    return "LOW"

# ===================== THREAT INTEL LOOKUPS =====================

def virustotal_lookup(ip):
    data = safe_get(
        f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
        headers={"x-apikey": VT_API_KEY}
    )
    if not data:
        return None

    stats = data["data"]["attributes"].get("last_analysis_stats", {})
    return {
        "vt_malicious": stats.get("malicious", 0),
        "vt_reputation": data["data"]["attributes"].get("reputation", 0)
    }

def abuseipdb_lookup(ip):
    data = safe_get(
        "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": ABUSE_API_KEY, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": 90}
    )
    if not data:
        return None

    d = data["data"]
    return {
        "abuse_score": d.get("abuseConfidenceScore", 0),
        "abuse_reports": d.get("totalReports", 0),
        "country": d.get("countryCode")
    }

def otx_lookup(ip):
    data = safe_get(
        f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general",
        headers={"X-OTX-API-KEY": OTX_API_KEY}
    )
    if not data:
        return None

    return {"otx_pulses": data.get("pulse_info", {}).get("count", 0)}

def darkweb_lookup(ip):
    data = safe_get(
        "https://ahmia.fi/search/",
        params={"q": ip, "format": "json"}
    )
    if not data:
        return None

    hits = len(data.get("results", []))
    return {
        "darkweb_hits": hits,
        "darkweb_flag": hits > 0
    }

# ===================== DETAIL REPORT BUILDER =====================

def build_detailed_report(vt, abuse, otx, dark):
    details = []
    sources = []

    if vt and vt["vt_malicious"] > 0:
        details.append(f"VirusTotal: {vt['vt_malicious']} engines flagged the IP as malicious.")
        sources.append("VirusTotal")
    else:
        details.append("VirusTotal: No malicious detections.")

    if abuse and abuse["abuse_score"] > 0:
        details.append(
            f"AbuseIPDB: Abuse confidence {abuse['abuse_score']}% "
            f"with {abuse['abuse_reports']} reports."
        )
        sources.append("AbuseIPDB")
    else:
        details.append("AbuseIPDB: No abuse reports.")

    if otx and otx["otx_pulses"] > 0:
        details.append(f"AlienVault OTX: Associated with {otx['otx_pulses']} threat pulses.")
        sources.append("AlienVault OTX")
    else:
        details.append("AlienVault OTX: No pulse association.")

    if dark and dark["darkweb_flag"]:
        details.append(f"Dark Web: Mentioned {dark['darkweb_hits']} times in Tor-indexed sources.")
        sources.append("Dark Web")
    else:
        details.append("Dark Web: No underground exposure detected.")

    return {
        "Detailed Analysis": " | ".join(details),
        "Source": ", ".join(sources) if sources else "None"
    }

# ===================== LOAD INPUT =====================

df = pd.read_excel(INPUT_FILE)
df.columns = df.columns.str.strip().str.lower()

for col in ["ip", "ip address", "source ip"]:
    if col in df.columns:
        ip_column = col
        break
else:
    raise ValueError(f"IP column not found. Columns: {list(df.columns)}")

# ===================== PROCESS IPS =====================

results = []

for raw_ip in df[ip_column]:
    if pd.isna(raw_ip):
        continue

    ip = str(raw_ip).strip()
    print(f"[+] Scanning {ip}")

    hashes = generate_hashes(ip)
    vt = virustotal_lookup(ip)
    abuse = abuseipdb_lookup(ip)
    otx = otx_lookup(ip)
    dark = darkweb_lookup(ip)

    combined_score = (
        (vt["vt_malicious"] if vt else 0) * 3 +
        (abuse["abuse_score"] if abuse else 0) +
        (otx["otx_pulses"] if otx else 0) * 5 +
        (dark["darkweb_hits"] if dark else 0) * 10
    )

    severity = classify_severity(combined_score)
    details = build_detailed_report(vt, abuse, otx, dark)

    row = {
        "IP Address": ip,
        "Country": abuse["country"] if abuse and abuse.get("country") else "Unknown",
        "MD5 Hash": hashes["md5"],
        "SHA-256 Hash": hashes["sha256"],
        "Combined Risk Score": combined_score,
        "Severity": severity,
        "Source": details["Source"],
        "Detailed Analysis": details["Detailed Analysis"]
    }

    results.append(row)
    time.sleep(15)  # VirusTotal free-tier safety

# ===================== EXPORT =====================

pd.DataFrame(results).to_excel(OUTPUT_FILE, index=False)

print("\n[✓] Scan completed successfully")
print("[✓] Detailed report saved to:", OUTPUT_FILE)
