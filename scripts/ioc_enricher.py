import requests

# Automated SOC Triage: IP Reputation Checker using VirusTotal API v3
API_KEY = "YOUR_FREE_VIRUSTOTAL_API_KEY"
HEADERS = {"x-apikey": API_KEY}

def check_ip_reputation(ip_address):
    url = f"https://virustotal.com{ip_address}"
    try:
        response = requests.get(url, headers=HEADERS, timeout=10)
        if response.status_code == 200:
            data = response.json()["data"]["attributes"]
            stats = data["last_analysis_stats"]
            country = data.get("country", "Unknown")
            print(f"[+] IP: {ip_address} ({country}) | Malicious: {stats['malicious']} | Suspicious: {stats['suspicious']}")
        else:
            print(f"[-] Error checking {ip_address}: HTTP {response.status_code}")
    except requests.exceptions.RequestException as err:
        print(f"[!] Network error for {ip_address}: {err}")

if __name__ == "__main__":
    # Sample IOCs extracted from XDR / Firewall telemetry
    suspicious_ips = ["198.51.100.42", "8.8.8.8"]
    print("Starting automated IOC enrichment...")
    for ip in suspicious_ips:
        check_ip_reputation(ip)
