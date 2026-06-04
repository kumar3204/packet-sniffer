import time
from collections import defaultdict, deque
from datetime import datetime

SUSPICIOUS_PORTS = {
    4444: "Metasploit", 1337: "Hacker port", 31337: "Back Orifice",
    6667: "IRC botnet", 9001: "Tor relay", 23: "Telnet", 21: "FTP",
}
THREAT_LEVELS = {
    "LOW":      {"color": "#ffb340", "icon": "!"},
    "MEDIUM":   {"color": "#ff8c42", "icon": "!!"},
    "HIGH":     {"color": "#ff4455", "icon": "!!!"},
    "CRITICAL": {"color": "#ff0022", "icon": "CRIT"},
}

class ThreatDetector:
    def __init__(self):
        self.port_scan_tracker = defaultdict(lambda: {"ports": set(), "time": time.time()})
        self.ddos_tracker = defaultdict(lambda: deque(maxlen=100))
        self.brute_tracker = defaultdict(lambda: deque(maxlen=50))
        self.alerts = deque(maxlen=200)
        self.alert_count = 0

    def analyze(self, pkt_dict):
        threats = []
        src = pkt_dict.get("src", "")
        dst = pkt_dict.get("dst", "")
        proto = pkt_dict.get("proto", "")
        size = pkt_dict.get("size", 0)
        now = time.time()
        try:
            dport_int = int(pkt_dict.get("dport", 0))
        except:
            dport_int = 0

        if dport_int in SUSPICIOUS_PORTS:
            threats.append({
                "type": "SUSPICIOUS_PORT", "level": "HIGH",
                "message": "Suspicious port " + str(dport_int) + " (" + SUSPICIOUS_PORTS[dport_int] + ")",
                "src": src, "dst": dst
            })

        if proto in ("TCP", "UDP") and src not in ("N/A", ""):
            t = self.port_scan_tracker[src]
            if now - t["time"] > 10:
                t["ports"] = set()
                t["time"] = now
            t["ports"].add(dport_int)
            if len(t["ports"]) > 15:
                threats.append({
                    "type": "PORT_SCAN", "level": "CRITICAL",
                    "message": "Port scan from " + src + " - " + str(len(t["ports"])) + " ports",
                    "src": src, "dst": dst
                })
                t["ports"] = set()

        if src not in ("N/A", ""):
            q = self.ddos_tracker[src]
            q.append(now)
            recent = [x for x in q if now - x < 1.0]
            if len(recent) > 50:
                threats.append({
                    "type": "DDOS_FLOOD", "level": "CRITICAL",
                    "message": "DDoS from " + src + " - " + str(len(recent)) + " pkt/s",
                    "src": src, "dst": dst
                })

        if size > 1400 and proto == "ICMP":
            threats.append({
                "type": "ICMP_FLOOD", "level": "MEDIUM",
                "message": "Large ICMP packet " + str(size) + " bytes",
                "src": src, "dst": dst
            })

        if dport_int in (22, 21, 3389) and proto == "TCP":
            key = src + "->" + dst + ":" + str(dport_int)
            q = self.brute_tracker[key]
            q.append(now)
            recent = [x for x in q if now - x < 30]
            if len(recent) > 10:
                svc = {22: "SSH", 21: "FTP", 3389: "RDP"}.get(dport_int, "")
                threats.append({
                    "type": "BRUTE_FORCE", "level": "HIGH",
                    "message": "Brute force " + svc + " from " + src,
                    "src": src, "dst": dst
                })

        for t in threats:
            t["timestamp"] = datetime.now().strftime("%H:%M:%S")
            t["id"] = self.alert_count
            t["color"] = THREAT_LEVELS[t["level"]]["color"]
            t["icon"] = THREAT_LEVELS[t["level"]]["icon"]
            self.alerts.appendleft(t)
            self.alert_count += 1

        return threats if threats else None

    def get_alerts(self, limit=50):
        return list(self.alerts)[:limit]

    def get_stats(self):
        from collections import Counter
        levels = Counter(a["level"] for a in self.alerts)
        types = Counter(a["type"] for a in self.alerts)
        return {"total": self.alert_count, "levels": dict(levels), "types": dict(types)}
