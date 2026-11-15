
import subprocess
import csv
import io
from collections import Counter


TSHARK = r"C:\Program Files\Wireshark\tshark.exe"


def analyze_pcap(file_path):
    command = [
        TSHARK,
        "-r", file_path,
        "-T", "fields",
        "-E", "separator=\t",
        "-E", "quote=d",
        "-e", "frame.number",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "_ws.col.Protocol",
        "-e", "frame.len"
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=60,
            check=False
        )

        if result.returncode != 0:
            return {"error": result.stderr.strip() or "Packet analysis failed."}

        protocol_counts = Counter()
        source_counts = Counter()
        destination_counts = Counter()
        packets = []
        total_bytes = 0

        reader = csv.reader(io.StringIO(result.stdout), delimiter="\t")

        for row in reader:
            if len(row) < 5:
                continue

            number, source, destination, protocol, length = row

            try:
                packet_length = int(length)
            except ValueError:
                packet_length = 0

            protocol = protocol or "Unknown"

            protocol_counts[protocol] += 1
            total_bytes += packet_length

            if source:
                source_counts[source] += 1

            if destination:
                destination_counts[destination] += 1

            if len(packets) < 100:
                packets.append({
                    "number": number,
                    "source": source or "N/A",
                    "destination": destination or "N/A",
                    "protocol": protocol,
                    "length": packet_length
                })

        return {
            "total_packets": sum(protocol_counts.values()),
            "total_bytes": total_bytes,
            "protocol_counts": dict(protocol_counts.most_common()),
            "top_sources": dict(source_counts.most_common(5)),
            "top_destinations": dict(destination_counts.most_common(5)),
            "packets": packets
        }

    except subprocess.TimeoutExpired:
        return {"error": "Packet analysis timed out."}

    except FileNotFoundError:
        return {"error": "TShark executable was not found."}

    except Exception as exc:
        return {"error": str(exc)}
