"""
geo_ai.py
GeoIP lookup + AI/ML-based threat scoring engine.
Uses ip-api.com (free, no key needed) for geolocation.
Uses statistical anomaly detection (no heavy ML libraries needed).
"""

import time
import math
import threading
import urllib.request
import json
from collections import defaultdict, deque
from datetime import datetime

# ── GeoIP ──────────────────────────────────────────────────────────
GEO_CACHE = {}
GEO_LOCK  = threading.Lock()

def get_geo(ip):
    """Lookup IP geolocation. Returns dict or None."""
    if not ip or ip in ("N/A", "127.0.0.1") or ip.startswith("10.") or ip.startswith("192.168.") or ip.startswith("172."):
        return None
    with GEO_LOCK:
        if ip in GEO_CACHE:
            return GEO_CACHE[ip]
    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,lat,lon,isp,org"
        req = urllib.request.Request(url, headers={"User-Agent": "PacketSniffer/3.0"})
        with urllib.request.urlopen(req, timeout=3) as r:
            data = json.loads(r.read().decode())
        if data.get("status") == "success":
            result = {
                "ip":          ip,
                "country":     data.get("country", "Unknown"),
                "countryCode": data.get("countryCode", ""),
                "city":        data.get("city", ""),
                "lat":         data.get("lat", 0),
                "lon":         data.get("lon", 0),
                "isp":         data.get("isp", ""),
                "org":         data.get("org", ""),
            }
            with GEO_LOCK:
                GEO_CACHE[ip] = result
            return result
    except Exception:
        pass
    return None


# ── AI / ML Threat Scorer ──────────────────────────────────────────
class AIThreatAnalyzer:
    """
    Statistical anomaly detection — no heavy dependencies.
    Builds a baseline of normal traffic and scores deviations.
    """

    def __init__(self):
        # Per-IP packet size history
        self.size_history   = defaultdict(lambda: deque(maxlen=50))
        # Per-IP inter-arrival times
        self.time_history   = defaultdict(lambda: deque(maxlen=50))
        self.last_seen      = defaultdict(float)
        # Port entropy per IP (measure of randomness)
        self.port_history   = defaultdict(lambda: deque(maxlen=100))
        # Global baseline
        self.global_sizes   = deque(maxlen=500)
        self.ai_alerts      = deque(maxlen=100)
        self.alert_count    = 0
        # Known safe ISPs/orgs (lower score)
        self.safe_orgs      = {"google", "amazon", "cloudflare", "microsoft", "apple", "akamai"}

    def _entropy(self, values):
        """Shannon entropy of a list of values."""
        if not values: return 0
        from collections import Counter
        counts = Counter(values)
        total  = len(values)
        return -sum((c/total) * math.log2(c/total) for c in counts.values() if c > 0)

    def _zscore(self, value, history):
        """How many std deviations is value from history mean?"""
        if len(history) < 5: return 0
        mean = sum(history) / len(history)
        std  = math.sqrt(sum((x - mean)**2 for x in history) / len(history))
        if std < 0.001: return 0
        return abs(value - mean) / std

    def score(self, pkt_dict, geo_info=None):
        """
        Returns an AI threat score 0-100 and explanation.
        0-30: Normal  |  31-60: Suspicious  |  61-100: Threat
        """
        src   = pkt_dict.get("src", "")
        proto = pkt_dict.get("proto", "")
        size  = pkt_dict.get("size", 0)
        now   = time.time()
        score = 0
        reasons = []

        # ── 1. Packet size anomaly ──────────────────────────
        self.global_sizes.append(size)
        sz_z = self._zscore(size, self.size_history[src])
        self.size_history[src].append(size)
        if sz_z > 3:
            score += 20
            reasons.append(f"Anomalous packet size ({size}B, z={sz_z:.1f})")

        # ── 2. Inter-arrival time anomaly ──────────────────
        if src in self.last_seen:
            iat = now - self.last_seen[src]
            iat_z = self._zscore(iat, self.time_history[src])
            self.time_history[src].append(iat)
            if iat < 0.001 and len(self.time_history[src]) > 5:
                score += 25
                reasons.append(f"Extremely high packet rate (IAT={iat*1000:.2f}ms)")
            elif iat_z > 4:
                score += 10
                reasons.append(f"Unusual timing pattern (z={iat_z:.1f})")
        self.last_seen[src] = now

        # ── 3. Port entropy (scanning behaviour) ───────────
        try:
            dport = int(pkt_dict.get("dport", 0))
            self.port_history[src].append(dport)
            if len(self.port_history[src]) >= 20:
                ent = self._entropy(list(self.port_history[src]))
                if ent > 3.5:
                    score += 30
                    reasons.append(f"High port entropy ({ent:.2f}) — scanning pattern")
        except: pass

        # ── 4. Geo risk score ───────────────────────────────
        if geo_info:
            org = geo_info.get("org", "").lower()
            isp = geo_info.get("isp", "").lower()
            # Lower score for known safe orgs
            if any(s in org or s in isp for s in self.safe_orgs):
                score = max(0, score - 10)
                reasons.append(f"Trusted org: {geo_info.get('org','')}")
            # Unknown ISP = slight risk
            elif not org and not isp:
                score += 10
                reasons.append("Unknown ISP/org")

        # ── 5. Protocol risk ────────────────────────────────
        if proto == "ICMP" and size > 1000:
            score += 20
            reasons.append("Large ICMP (possible flood)")
        if proto in ("HTTP",) and size > 1200:
            score += 5
            reasons.append("Large HTTP payload")

        # Clamp
        score = min(100, max(0, score))

        # Classify
        if score >= 61:
            level = "HIGH"; color = "#ff4455"
        elif score >= 31:
            level = "MEDIUM"; color = "#ff8c42"
        else:
            level = "LOW"; color = "#00e5a0"

        result = {
            "score":   score,
            "level":   level,
            "color":   color,
            "reasons": reasons,
            "src":     src,
            "proto":   proto,
            "timestamp": datetime.now().strftime("%H:%M:%S"),
        }

        # Only store notable ones
        if score >= 31:
            self.ai_alerts.appendleft(result)
            self.alert_count += 1

        return result

    def get_alerts(self, limit=50):
        return list(self.ai_alerts)[:limit]

    def get_stats(self):
        if not self.ai_alerts: return {"avg":0,"max":0,"total":self.alert_count}
        scores = [a["score"] for a in self.ai_alerts]
        return {
            "avg":   round(sum(scores)/len(scores), 1),
            "max":   max(scores),
            "total": self.alert_count,
        }
