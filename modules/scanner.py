
import subprocess
import ipaddress
import xml.etree.ElementTree as ET


def scan_network(target):
    # Accept only valid private or loopback IP addresses
    try:
        ip = ipaddress.ip_address(target.strip())
    except ValueError:
        return {"error": "Enter a valid IP address."}

    if not (ip.is_private or ip.is_loopback):
        return {"error": "For this demo, scan only private or localhost IP addresses."}

    command = [
        "nmap",
        "-sV",
        "-T3",
        "--top-ports", "100",
        "-oX", "-",
        str(ip)
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=90,
            check=False
        )

        if result.returncode != 0:
            return {
                "error": result.stderr.strip() or "Nmap scan failed."
            }

        root = ET.fromstring(result.stdout)
        host = root.find("host")

        if host is None:
            return {"error": "No host information returned by Nmap."}

        ports = []

        for port in host.findall(".//port"):
            state_element = port.find("state")
            service_element = port.find("service")

            state = state_element.get("state") if state_element is not None else "unknown"
            service = service_element.get("name", "unknown") if service_element is not None else "unknown"

            ports.append({
                "port": port.get("portid"),
                "protocol": port.get("protocol"),
                "state": state,
                "service": service
            })

        return {
            "target": str(ip),
            "ports": ports,
            "open_count": sum(1 for p in ports if p["state"] == "open")
        }

    except subprocess.TimeoutExpired:
        return {"error": "Scan timed out. Try again."}
    except FileNotFoundError:
        return {"error": "Nmap was not found. Check that Nmap is installed and in PATH."}
    except ET.ParseError:
        return {"error": "Could not parse Nmap output."}
    except Exception as exc:
        return {"error": f"Unexpected scan error: {exc}"}
