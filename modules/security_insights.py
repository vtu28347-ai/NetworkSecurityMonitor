
def generate_insights(scan_result=None, packet_result=None):
    insights = []

    # 1. Analyze Nmap scan results
    if scan_result and not scan_result.get("error"):
        ports = scan_result.get("ports", [])

        open_ports = [
            port for port in ports
            if port.get("state") == "open"
        ]

        if open_ports:
            port_numbers = [
                str(port.get("port")) for port in open_ports
            ]

            insights.append({
                "title": "Open ports detected",
                "level": "Info",
                "details": (
                    f"{len(open_ports)} open port(s) detected: "
                    + ", ".join(port_numbers)
                ),
                "recommendation": (
                    "Verify that each service is required and "
                    "restrict unnecessary network access."
                )
            })

        # Check for services that deserve additional review
        review_ports = {
            "21": "FTP",
            "23": "Telnet",
            "445": "SMB",
            "3389": "Remote Desktop"
        }

        for port in open_ports:
            port_number = str(port.get("port"))

            if port_number in review_ports:
                service_name = review_ports[port_number]

                insights.append({
                    "title": f"{service_name} service needs review",
                    "level": "Review",
                    "details": (
                        f"Port {port_number} is open. "
                        "This service may require additional protection."
                    ),
                    "recommendation": (
                        "Check whether the service is necessary, "
                        "keep it updated, and restrict access "
                        "to trusted devices."
                    )
                })

    # 2. Analyze packet capture results
    if packet_result and not packet_result.get("error"):
        total_packets = packet_result.get("total_packets", 0)
        protocols = packet_result.get("protocol_counts", {})
        sources = packet_result.get("top_sources", {})

        if total_packets > 0:

            # Check traffic concentration from one source
            if sources:
                top_ip, top_count = max(
                    sources.items(),
                    key=lambda item: item[1]
                )

                percentage = (top_count / total_packets) * 100

                if percentage >= 50:
                    insights.append({
                        "title": "Traffic concentration observed",
                        "level": "Review",
                        "details": (
                            f"{top_ip} accounts for approximately "
                            f"{percentage:.1f}% of the captured packets."
                        ),
                        "recommendation": (
                            "Check whether this traffic volume is "
                            "expected for the device or application."
                        )
                    })

            # Check for SSL protocol observations
            ssl_count = protocols.get("SSL", 0)

            if ssl_count > 0:
                insights.append({
                    "title": "SSL-classified traffic observed",
                    "level": "Info",
                    "details": (
                        f"{ssl_count} packets were classified as SSL "
                        "by TShark."
                    ),
                    "recommendation": (
                        "Review the packet details if you need to "
                        "identify the underlying encrypted traffic."
                    )
                })

            # Check ARP traffic proportion
            arp_count = protocols.get("ARP", 0)
            arp_percentage = (arp_count / total_packets) * 100

            if arp_percentage >= 30:
                insights.append({
                    "title": "Noticeable ARP traffic",
                    "level": "Review",
                    "details": (
                        f"ARP represents approximately "
                        f"{arp_percentage:.1f}% of captured packets."
                    ),
                    "recommendation": (
                        "Review the local network traffic if this "
                        "level of ARP activity is unexpected."
                    )
                })

    # 3. Handle cases where no observations were generated
    if not insights:
        insights.append({
            "title": "No notable observations",
            "level": "Info",
            "details": (
                "The available scan and packet data did not trigger "
                "the configured security rules."
            ),
            "recommendation": (
                "Continue monitoring and review new scan or packet "
                "capture results periodically."
            )
        })

    return insights
