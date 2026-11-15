
def generate_assistant_response(user_message, scan_result=None, packet_result=None, insights=None):
    message = user_message.lower().strip()
    insights = insights or []

    # 1. Handle greetings
    if any(word in message for word in ["hello", "hi", "hey"]):
        return (
            "Hello! I am your Security Assistant. "
            "I can explain network scan results, packet analysis, "
            "security observations and defensive recommendations. "
            "What would you like to know?"
        )

    # 2. Read Nmap scan results
    if scan_result and not scan_result.get("error"):
        ports = scan_result.get("ports", [])
        open_ports = [
            port for port in ports
            if port.get("state") == "open"
        ]
    else:
        open_ports = []

    # Port security knowledge base
    port_knowledge = {
        "21": {
            "name": "FTP",
            "purpose": "Transfers files between computers.",
            "risk": "Traditional FTP does not encrypt credentials or data.",
            "solution": "Prefer SFTP or FTPS, disable anonymous access, and restrict access."
        },
        "23": {
            "name": "Telnet",
            "purpose": "Provides remote command-line access.",
            "risk": "Telnet sends credentials and communication without encryption.",
            "solution": "Disable Telnet and use SSH for secure remote administration."
        },
        "445": {
            "name": "SMB",
            "purpose": "Enables file and printer sharing over a network.",
            "risk": "An unnecessarily exposed SMB service can increase unauthorized access and exploitation risks.",
            "solution": "Restrict SMB to trusted devices, use firewall rules, disable SMBv1, and apply security updates."
        },
        "3389": {
            "name": "RDP",
            "purpose": "Provides remote desktop access to Windows systems.",
            "risk": "An exposed RDP service can be targeted for password attacks and unauthorized remote access.",
            "solution": "Restrict access using a VPN or trusted IP allowlist, enable MFA, and keep systems updated."
        }
    }

# 3A. Explain specific port security risks
    if any(word in message for word in ["port", "smb", "ftp", "telnet", "rdp"]):
        for port_number, info in port_knowledge.items():
            if (
                port_number in message
                or info["name"].lower() in message
            ):
                detected = any(
                    str(port.get("port")) == port_number
                    for port in open_ports
                )

                status = (
                    "This port was detected as open in your scan."
                    if detected
                    else "This port was not identified as open in the available scan."
                )

                return (
                    f"PORT {port_number} - {info['name']}\n\n"
                    f"Purpose: {info['purpose']}\n\n"
                    f"Security concern: {info['risk']}\n\n"
                    f"Recommended action: {info['solution']}\n\n"
                    f"Your scan: {status}\n\n"
                    "Note: An open port alone does not confirm a vulnerability."
                )
            
    # 3. Answer questions about open ports
    if any(word in message for word in ["port", "nmap", "scan"]):
        if not scan_result:
            return "No network scan data is available. Run a network scan first."

        if scan_result.get("error"):
            return f"Network scan failed: {scan_result['error']}"

        if not open_ports:
            return "No open ports were detected."

        reply = "Here are the open ports detected by Nmap:\n"

        for port in open_ports:
            reply += (
                f"\nPort {port.get('port')} "
                f"({port.get('protocol')}) - "
                f"{port.get('service')}"
            )

        reply += (
            "\n\nRecommendation: Verify that these services are required "
            "and restrict unnecessary network access."
        )
        return reply


    # 4. Answer questions about packet analysis
    if any(word in message for word in ["packet", "pcap", "traffic", "protocol"]):
        if not packet_result:
            return "No packet analysis data is available. Upload a PCAP file first."

        if packet_result.get("error"):
            return f"Packet analysis failed: {packet_result['error']}"

        protocols = packet_result.get("protocol_counts", {})

        reply = (
            "Packet Analysis Summary:\n"
            f"Total packets: {packet_result.get('total_packets', 0)}\n"
            f"Total bytes: {packet_result.get('total_bytes', 0)}\n\n"
            "Protocol distribution:\n"
        )

        for protocol, count in protocols.items():
            reply += f"- {protocol}: {count} packets\n"

        return reply

    # 5. Explain security observations
    if any(word in message for word in ["security", "risk", "observation", "finding", "alert"]):
        if not insights:
            return "No security observations are currently available."

        reply = "Security Observations:\n"

        for item in insights:
            reply += (
                f"\n{item.get('title', 'Observation')}\n"
                f"Level: {item.get('level', 'Info')}\n"
                f"Details: {item.get('details', 'Not available')}\n"
                f"Recommendation: {item.get('recommendation', 'Review the finding')}\n"
            )

        return reply

    # 6. Defensive recommendations
    if any(word in message for word in ["fix", "patch", "secure", "protect", "recommend"]):
        return (
            "Recommended defensive practices:\n"
            "1. Close unnecessary open ports.\n"
            "2. Keep operating systems and services updated.\n"
            "3. Restrict access to sensitive services.\n"
            "4. Use secure protocols instead of insecure alternatives.\n"
            "5. Monitor network traffic regularly.\n"
            "6. Investigate unusual traffic before concluding that an attack occurred."
        )

    # 7. Default response
    return (
        "I can help explain your network scan, packet analysis, "
        "security observations and defensive recommendations. "
        "Try asking: 'Explain my open ports', "
        "'Show packet analysis', or 'Explain security risks'."
    )
