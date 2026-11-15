
from modules.packet_analyzer import analyze_pcap

result = analyze_pcap("uploads/sample.pcapng")

if "error" in result:
    print("ERROR:", result["error"])
else:
    print("\nPACKET ANALYSIS REPORT")
    print("----------------------")

    print("Total packets:", result["total_packets"])
    print("Total bytes:", result["total_bytes"])

    print("\nProtocol Distribution:")
    for protocol, count in result["protocol_counts"].items():
        print(protocol, ":", count)

    print("\nTop Source IPs:")
    for ip, count in result["top_sources"].items():
        print(ip, ":", count)

    print("\nTop Destination IPs:")
    for ip, count in result["top_destinations"].items():
        print(ip, ":", count)
