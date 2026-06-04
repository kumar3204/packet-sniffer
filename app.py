"""app.py - Advanced Packet Sniffer Server"""
import os
from flask import Flask, render_template, jsonify, send_file, request
from flask_socketio import SocketIO
from packet_sniffer import PacketSniffer

app = Flask(__name__)
app.config["SECRET_KEY"] = os.urandom(24).hex()
socketio = SocketIO(app, async_mode="gevent", cors_allowed_origins="*")
sniffer  = PacketSniffer(socketio)

@app.route("/")
def index():
    return render_template("index.html", interfaces=sniffer.get_interfaces())

@app.route("/api/start", methods=["POST"])
def api_start():
    d = request.get_json(silent=True) or {}
    return jsonify(sniffer.start(interface=d.get("interface") or None, proto_filter=d.get("proto","ALL")))

@app.route("/api/stop",  methods=["POST"])
def api_stop():  return jsonify(sniffer.stop())

@app.route("/api/clear", methods=["POST"])
def api_clear(): return jsonify(sniffer.clear())

@app.route("/api/status")
def api_status():
    return jsonify({"capturing":sniffer.capturing,"stats":sniffer.stats,"packet_count":len(sniffer.packet_dicts)})

@app.route("/api/interfaces")
def api_interfaces(): return jsonify(sniffer.get_interfaces())

@app.route("/api/threats")
def api_threats(): return jsonify(sniffer.threat_detector.get_alerts())

@app.route("/api/threat_stats")
def api_threat_stats(): return jsonify(sniffer.threat_detector.get_stats())

@app.route("/api/export/csv")
def export_csv():
    p = sniffer.export_csv()
    if not p: return jsonify({"error":"No packets"}), 400
    return send_file(p, as_attachment=True, download_name="captured_packets.csv", mimetype="text/csv")

@app.route("/api/export/pcap")
def export_pcap():
    p = sniffer.export_pcap()
    if not p: return jsonify({"error":"No packets"}), 400
    return send_file(p, as_attachment=True, download_name="captured_packets.pcap", mimetype="application/vnd.tcpdump.pcap")

@socketio.on("connect")
def on_connect():
    socketio.emit("status_update",{"capturing":sniffer.capturing,"stats":sniffer.stats})

if __name__ == "__main__":
    print("\n" + "="*60)
    print("  Advanced Packet Sniffer Dashboard")
    print("  http://127.0.0.1:5000")
    print("  Run as Administrator for real packet capture!")
    print("="*60 + "\n")
    socketio.run(app, host="0.0.0.0", port=5000, debug=False)

@app.route("/api/geo_points")
def api_geo_points():
    return jsonify(list(sniffer.map_points))

@app.route("/api/ai_alerts")
def api_ai_alerts():
    return jsonify(sniffer.ai_analyzer.get_alerts())

@app.route("/api/ai_stats")
def api_ai_stats():
    return jsonify(sniffer.ai_analyzer.get_stats())
