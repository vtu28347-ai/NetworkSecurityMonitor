
import os
import uuid
from datetime import datetime
from flask import (
    Flask, render_template, request, session,
    Response, redirect, url_for, flash, jsonify
)

from modules.auth import (
    init_auth_db,
    verify_user,
    login_required
)
from modules.scanner import scan_network
from modules.packet_analyzer import analyze_pcap
from modules.ai_assistant import generate_assistant_response
from modules.security_insights import generate_insights

app = Flask(__name__)

# Local academic demo configuration
app.secret_key = os.environ.get("FLASK_SECRET_KEY")

if not app.secret_key:
    raise RuntimeError(
        "FLASK_SECRET_KEY environment variable is not configured."
    )
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False,
    PERMANENT_SESSION_LIFETIME=1800
)

init_auth_db()

UPLOAD_FOLDER = os.path.join(app.root_path, "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024


def render_dashboard(target=""):
    scan_result = session.get("scan_result")
    packet_result = session.get("packet_result")

    has_valid_data = (
        (scan_result and not scan_result.get("error"))
        or
        (packet_result and not packet_result.get("error"))
    )

    insights = None

    if has_valid_data:
        insights = generate_insights(
            scan_result,
            packet_result
        )

    return render_template(
        "index.html",
        title="Network Security Monitor",
        current_time=datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
        scan_result=scan_result,
        packet_result=packet_result,
        insights=insights,
        target=target
    )

@app.route("/login", methods=["GET", "POST"])
def login():

    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = verify_user(username, password)

        if user:
            session.clear()

            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            session.permanent = True

            return redirect(url_for("dashboard"))

        flash("Invalid username or password.")

    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/", methods=["GET", "POST"])
@login_required
def dashboard():
    target = ""

    if request.method == "POST":
        target = request.form.get("target", "").strip()

        if target:
            session["scan_result"] = scan_network(target)
        else:
            session["scan_result"] = {
                "error": "Please enter an IP address."
            }

    return render_dashboard(target)
@app.route("/analyze", methods=["POST"])
@login_required
def analyze():
    uploaded_file = request.files.get("pcap_file")

    if not uploaded_file or not uploaded_file.filename:
        session["packet_result"] = {
            "error": "Please select a capture file."
        }
        return render_dashboard()

    filename = uploaded_file.filename.lower()

    if not (
        filename.endswith(".pcap")
        or filename.endswith(".pcapng")
    ):
        session["packet_result"] = {
            "error": "Only .pcap and .pcapng files are accepted."
        }
        return render_dashboard()

    temporary_name = str(uuid.uuid4()) + ".pcapng"
    temporary_path = os.path.join(
        UPLOAD_FOLDER,
        temporary_name
    )

    try:
        uploaded_file.save(temporary_path)

        packet_result = analyze_pcap(temporary_path)

        # Keep only summary data in the session cookie.
        # The detailed packet list is not needed for insights.
        session["packet_result"] = {
            key: value
            for key, value in packet_result.items()
            if key != "packets"
        }

    except Exception as exc:
        session["packet_result"] = {
            "error": f"Upload or analysis failed: {exc}"
        }

    finally:
        if os.path.exists(temporary_path):
            os.remove(temporary_path)

    return render_dashboard()


@app.errorhandler(413)
def file_too_large(error):
    return "File exceeds the 20 MB upload limit.", 413

@app.route("/download-report")
@login_required
def download_report():
    scan_result = session.get("scan_result")
    packet_result = session.get("packet_result")

    insights = generate_insights(
        scan_result,
        packet_result
    )

    lines = []

    lines.append("NETWORK SECURITY MONITORING SYSTEM")
    lines.append("SECURITY ANALYSIS REPORT")
    lines.append("=" * 50)
    lines.append(
        f"Generated On: {datetime.now().strftime('%d-%m-%Y %H:%M:%S')}"
    )
    lines.append("Academic Demonstration")
    lines.append("")

    # Network scan results
    lines.append("1. NETWORK SCAN RESULTS")
    lines.append("-" * 40)

    if scan_result and not scan_result.get("error"):
        lines.append(f"Target: {scan_result.get('target', 'N/A')}")
        lines.append(f"Open Ports: {scan_result.get('open_count', 0)}")

        for port in scan_result.get("ports", []):
            lines.append(
                f"Port: {port.get('port')} | "
                f"Protocol: {port.get('protocol')} | "
                f"State: {port.get('state')} | "
                f"Service: {port.get('service')}"
            )
    else:
        lines.append("No successful network scan available.")

    lines.append("")

    # Packet analysis results
    lines.append("2. PACKET TRAFFIC ANALYSIS")
    lines.append("-" * 40)

    if packet_result and not packet_result.get("error"):
        lines.append(
            f"Total Packets: {packet_result.get('total_packets', 0)}"
        )
        lines.append(
            f"Total Bytes: {packet_result.get('total_bytes', 0)}"
        )

        lines.append("")
        lines.append("Protocol Distribution:")

        for protocol, count in packet_result.get(
            "protocol_counts", {}
        ).items():
            lines.append(f"{protocol}: {count}")

        lines.append("")
        lines.append("Top Source IP Addresses:")

        for ip, count in packet_result.get(
            "top_sources", {}
        ).items():
            lines.append(f"{ip}: {count} packets")

        lines.append("")
        lines.append("Top Destination IP Addresses:")

        for ip, count in packet_result.get(
            "top_destinations", {}
        ).items():
            lines.append(f"{ip}: {count} packets")
    else:
        lines.append("No successful packet analysis available.")

    lines.append("")

    # Security insights
    lines.append("3. SECURITY INSIGHTS AND RECOMMENDATIONS")
    lines.append("-" * 40)

    for index, insight in enumerate(insights, start=1):
        lines.append(f"{index}. {insight['title']}")
        lines.append(f"Level: {insight['level']}")
        lines.append(f"Details: {insight['details']}")
        lines.append(
            f"Recommendation: {insight['recommendation']}"
        )
        lines.append("")

    lines.append("4. DISCLAIMER")
    lines.append("-" * 40)
    lines.append(
        "This report contains rule-based observations from "
        "the available scan and packet data."
    )
    lines.append(
        "These observations do not independently confirm "
        "malicious activity or vulnerabilities."
    )

    report_content = "\n".join(lines)

    return Response(
        report_content,
        mimetype="text/plain",
        headers={
            "Content-Disposition":
                'attachment; filename="network_security_report.txt"'
        }
    )
@app.route("/clear")
@login_required
def clear_results():
    session.pop("scan_result", None)
    session.pop("packet_result", None)

    return redirect(url_for("dashboard"))


@app.route("/chat", methods=["POST"])
@login_required
def chat():
    data = request.get_json(silent=True) or {}
    user_message = data.get("message", "")

    if not isinstance(user_message, str) or not user_message.strip():
        return jsonify({"reply": "Please enter a message."}), 400

    scan_result = session.get("scan_result")
    packet_result = session.get("packet_result")

    insights = generate_insights(scan_result, packet_result)

    reply = generate_assistant_response(
        user_message=user_message,
        scan_result=scan_result,
        packet_result=packet_result,
        insights=insights
    )

    return jsonify({"reply": reply})

@app.route("/health")
def health():
    return {
        "status": "online",
        "application": "Network Security Monitor"
    }

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
