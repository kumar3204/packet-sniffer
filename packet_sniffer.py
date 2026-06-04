"""packet_sniffer.py - Full Advanced Version with GeoIP + AI"""
import threading, csv, time
from datetime import datetime
from collections import deque
from scapy.all import sniff, wrpcap, IP, IPv6, TCP, UDP, ICMP, DNS, Raw, get_if_list
from threat_detector import ThreatDetector
from geo_ai import get_geo, AIThreatAnalyzer

def get_protocol(packet):
    if packet.haslayer(DNS): return "DNS"
    if packet.haslayer(TCP):
        d, s = packet[TCP].dport, packet[TCP].sport
        if d in (80,8080) or s in (80,8080): return "HTTP"
        if d == 443 or s == 443: return "HTTPS"
        return "TCP"
    if packet.haslayer(UDP): return "UDP"
    if packet.haslayer(ICMP): return "ICMP"
    return "OTHER"

def get_src_dst(packet):
    if packet.haslayer(IP):   return packet[IP].src, packet[IP].dst
    if packet.haslayer(IPv6): return packet[IPv6].src, packet[IPv6].dst
    return "N/A", "N/A"

def get_ports(packet):
    if packet.haslayer(TCP): return packet[TCP].sport, packet[TCP].dport
    if packet.haslayer(UDP): return packet[UDP].sport, packet[UDP].dport
    return "-", "-"

def get_payload(packet):
    try:
        if packet.haslayer(Raw):
            raw = bytes(packet[Raw].load)
            return {"hex": raw[:64].hex(), "ascii": "".join(chr(b) if 32<=b<127 else "." for b in raw[:64]), "length": len(raw)}
    except: pass
    return {"hex":"","ascii":"","length":0}

def parse_packet(packet):
    src, dst     = get_src_dst(packet)
    sport, dport = get_ports(packet)
    proto        = get_protocol(packet)
    size         = len(packet)
    timestamp    = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    payload      = get_payload(packet)
    info = ""
    if proto == "DNS" and packet.haslayer(DNS):
        try: info = f"Query: {packet[DNS].qd.qname.decode(errors='ignore')}" if packet[DNS].qd else "DNS"
        except: info = "DNS packet"
    elif proto == "HTTP":
        try:
            raw  = bytes(packet[Raw].load) if packet.haslayer(Raw) else b""
            info = raw.split(b"\r\n")[0].decode(errors="ignore")[:80]
        except: info = "HTTP"
    elif proto == "TCP":
        info = f"Flags: {packet[TCP].flags}" if packet.haslayer(TCP) else ""
    elif proto == "ICMP":
        t = packet[ICMP].type if packet.haslayer(ICMP) else 0
        info = {0:"Echo Reply",8:"Echo Request",3:"Dest Unreachable"}.get(t,f"Type {t}")
    return {"src":src,"dst":dst,"proto":proto,"sport":str(sport),"dport":str(dport),
            "size":size,"timestamp":timestamp,"info":info,"payload":payload}

class PacketSniffer:
    def __init__(self, socketio):
        self.socketio        = socketio
        self.capturing       = False
        self.thread          = None
        self.packets         = []
        self.packet_dicts    = []
        self.geo_cache       = {}
        self.map_points      = deque(maxlen=200)
        self.stats           = {"total":0,"TCP":0,"UDP":0,"ICMP":0,"DNS":0,"HTTP":0,"HTTPS":0,"OTHER":0}
        self.filter_proto    = "ALL"
        self._stop_event     = threading.Event()
        self.lock            = threading.Lock()
        self.threat_detector = ThreatDetector()
        self.ai_analyzer     = AIThreatAnalyzer()
        self.rate_window     = deque(maxlen=60)
        self._rate_thread    = threading.Thread(target=self._rate_loop, daemon=True)
        self._rate_thread.start()
        # GeoIP queue — separate thread so it doesn't block capture
        self._geo_queue      = deque(maxlen=100)
        self._geo_thread     = threading.Thread(target=self._geo_loop, daemon=True)
        self._geo_thread.start()

    def _rate_loop(self):
        prev = 0
        while True:
            time.sleep(1)
            curr  = self.stats["total"]
            rate  = curr - prev
            prev  = curr
            self.rate_window.append(rate)
            self.socketio.emit("rate_update", list(self.rate_window))

    def _geo_loop(self):
        """Process GeoIP lookups in background — rate limited."""
        while True:
            if self._geo_queue:
                ip = self._geo_queue.popleft()
                if ip not in self.geo_cache:
                    geo = get_geo(ip)
                    if geo:
                        self.geo_cache[ip] = geo
                        self.map_points.append(geo)
                        self.socketio.emit("geo_update", geo)
            time.sleep(0.2)  # ~5 lookups/sec to stay within free API limits

    def start(self, interface=None, proto_filter="ALL"):
        if self.capturing: return {"status":"error","message":"Already capturing"}
        self.filter_proto = proto_filter
        self.capturing    = True
        self._stop_event.clear()
        self.thread = threading.Thread(target=self._capture_loop, args=(interface,), daemon=True)
        self.thread.start()
        return {"status":"ok","message":f"Capture started on {interface or 'default'}"}

    def stop(self):
        if not self.capturing: return {"status":"error","message":"Not capturing"}
        self._stop_event.set()
        self.capturing = False
        return {"status":"ok","message":"Capture stopped"}

    def clear(self):
        with self.lock:
            self.packets.clear(); self.packet_dicts.clear()
            self.map_points.clear(); self.geo_cache.clear()
            for k in self.stats: self.stats[k] = 0
        return {"status":"ok"}

    def get_interfaces(self):
        try: return get_if_list()
        except: return []

    def export_csv(self, path="captured_packets.csv"):
        with self.lock: rows = list(self.packet_dicts)
        if not rows: return None
        fields = ["timestamp","src","dst","proto","sport","dport","size","info"]
        with open(path,"w",newline="",encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fields)
            w.writeheader()
            for r in rows: w.writerow({k:r.get(k,"") for k in fields})
        return path

    def export_pcap(self, path="captured_packets.pcap"):
        with self.lock: pkts = list(self.packets)
        if not pkts: return None
        wrpcap(path, pkts); return path

    def _capture_loop(self, interface):
        def process(packet):
            if self._stop_event.is_set(): return
            if not packet.haslayer(IP) and not packet.haslayer(IPv6): return
            pkt_dict = parse_packet(packet)
            proto    = pkt_dict["proto"]
            if self.filter_proto != "ALL" and proto != self.filter_proto: return
            with self.lock:
                self.packets.append(packet)
                self.packet_dicts.append(pkt_dict)
                self.stats["total"] += 1
                self.stats[proto if proto in self.stats else "OTHER"] += 1
            # Rule-based threat detection
            threats = self.threat_detector.analyze(pkt_dict)
            if threats:
                for t in threats: self.socketio.emit("threat_alert", t)
                pkt_dict["threat"] = threats[0]["level"]
            # AI scoring
            ai_result = self.ai_analyzer.score(pkt_dict)
            pkt_dict["ai_score"] = ai_result["score"]
            if ai_result["score"] >= 31:
                self.socketio.emit("ai_alert", ai_result)
            # Queue GeoIP lookup for external IPs
            src = pkt_dict["src"]
            if src and not src.startswith(("10.","192.168.","172.","127.")):
                self._geo_queue.append(src)
            dst = pkt_dict["dst"]
            if dst and not dst.startswith(("10.","192.168.","172.","127.")):
                self._geo_queue.append(dst)
            self.socketio.emit("new_packet", pkt_dict)
            self.socketio.emit("stats_update", dict(self.stats))
        try:
            sniff(iface=interface or None, prn=process, store=False,
                  stop_filter=lambda _: self._stop_event.is_set(), count=0)
        except PermissionError:
            self.socketio.emit("capture_error",{"message":"Permission denied. Run as Administrator!"})
            self.capturing = False
        except Exception as e:
            self.socketio.emit("capture_error",{"message":str(e)})
            self.capturing = False
