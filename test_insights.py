
from modules.security_insights import generate_insights

# Results from your earlier localhost Nmap scan
scan_result = {
    "target": "127.0.0.1",
    "open_count": 3,
    "ports": [
        {"port": "135", "state": "open", "service": "msrpc"},
        {"port": "445", "state": "open", "service": "microsoft-ds"},
        {"port": "5000", "state": "open", "service": "http"}
    ]
}

# Results from your actual PCAP analysis
packet_result = {
    "total_packets": 288,
    "total_bytes": 99781,
    "protocol_counts": {
        "TCP": 111,
        "ARP": 73,
        "TLSv1.3": 32,
        "TLSv1.2": 27,
        "SSDP": 17,
        "DNS": 8,
        "MDNS": 6,
        "UDP": 5,
        "ICMPv6": 5,
        "SSL": 4
    },
    "top_sources": {
        "192.168.68.106": 89,
        "104.18.32.47": 42,
        "140.82.113.26": 26,
        "135.235.149.144": 15,
        "192.168.68.1": 8
    }
}

insights = generate_insights(scan_result, packet_result)

print("\n===== SECURITY INSIGHTS REPORT =====")

for index, insight in enumerate(insights, start=1):
    print(f"\n{index}. {insight['title']}")
    print(f"Level: {insight['level']}")
    print(f"Details: {insight['details']}")
    print(f"Recommendation: {insight['recommendation']}")
