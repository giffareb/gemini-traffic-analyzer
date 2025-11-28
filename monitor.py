import psutil
import socket
import requests
import time
import threading
from config import load_config, is_whitelisted_process, is_whitelisted_domain

class TrafficMonitor:
    def __init__(self):
        self.config = load_config()
        self.ip_cache = {}  # Cache for GeoIP and Hostname: {ip: {'country': 'XX', 'domain': 'example.com'}}
        self.history = []
        self.lock = threading.Lock()

    def get_connections(self):
        connections = []
        try:
            # Get all network connections
            net_connections = psutil.net_connections(kind='inet')
            
            for conn in net_connections:
                # We only care about ESTABLISHED connections or similar for TCP, and all UDP
                if conn.status == psutil.CONN_ESTABLISHED or conn.type == socket.SOCK_DGRAM:
                    # Skip loopback
                    if conn.raddr and conn.raddr.ip != '127.0.0.1' and not conn.raddr.ip.startswith('192.168.') and not conn.raddr.ip.startswith('10.'):
                        conn_info = self._process_connection(conn)
                        if conn_info:
                            connections.append(conn_info)
        except Exception as e:
            print(f"Error scanning connections: {e}")
        
        return connections

    def _process_connection(self, conn):
        try:
            pid = conn.pid
            process = psutil.Process(pid)
            process_name = process.name()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            process_name = "Unknown"
            pid = conn.pid

        dst_ip = conn.raddr.ip
        dst_port = conn.raddr.port
        protocol = "TCP" if conn.type == socket.SOCK_STREAM else "UDP"

        # Check cache
        if dst_ip in self.ip_cache:
            cached = self.ip_cache[dst_ip]
            domain = cached.get('domain')
            country = cached.get('country')
        else:
            domain = self._resolve_domain(dst_ip)
            country = self._get_geoip(dst_ip)
            self.ip_cache[dst_ip] = {'domain': domain, 'country': country}

        risk_score, risk_reasons = self._calculate_local_risk(
            process_name, dst_ip, dst_port, country, domain, protocol
        )

        return {
            "process_name": process_name,
            "pid": pid,
            "dst_ip": dst_ip,
            "dst_domain": domain,
            "dst_port": dst_port,
            "protocol": protocol,
            "country": country,
            "risk_score_local": risk_score,
            "risk_reasons": risk_reasons,
            "status": conn.status
        }

    def _resolve_domain(self, ip):
        try:
            return socket.gethostbyaddr(ip)[0]
        except socket.herror:
            return None
        except Exception:
            return None

    def _get_geoip(self, ip):
        # Simple GeoIP using ip-api.com (free, rate limited 45/min)
        # In a real production app, use a local DB or a paid API key.
        try:
            response = requests.get(f"http://ip-api.com/json/{ip}?fields=countryCode", timeout=2)
            if response.status_code == 200:
                data = response.json()
                return data.get('countryCode', 'Unknown')
        except:
            pass
        return "Unknown"

    def _calculate_local_risk(self, process_name, ip, port, country, domain, protocol):
        score = 0
        reasons = []

        # Config based checks
        if country in self.config.get('high_risk_countries', []):
            score += 3
            reasons.append(f"High risk country: {country}")

        if not is_whitelisted_process(process_name, self.config):
            score += 1
            reasons.append("Process not whitelisted")
        else:
            # If whitelisted, reduce score significantly
            score = max(0, score - 2)

        if domain and is_whitelisted_domain(domain, self.config):
            score = max(0, score - 5)
            # If whitelisted domain, we might just return 0
            return 0, ["Whitelisted domain"]

        # Port checks
        common_ports = [80, 443, 53, 587, 993, 22, 25, 123]
        if port not in common_ports:
            score += 2
            reasons.append(f"Uncommon port: {port}")

        if not domain:
            score += 1
            reasons.append("No domain resolved")

        return score, reasons

if __name__ == "__main__":
    monitor = TrafficMonitor()
    conns = monitor.get_connections()
    for c in conns:
        print(c)
