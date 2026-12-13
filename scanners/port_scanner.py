"""TUSK port scanner: fast threaded TCP connect scan with banner grabbing and risk rating."""
from __future__ import annotations

import ipaddress
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed

from core.findings import ScanResult

SERVICES = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 67: "dhcp", 69: "tftp", 80: "http",
    88: "kerberos", 110: "pop3", 111: "rpcbind", 119: "nntp", 123: "ntp", 135: "msrpc", 137: "netbios-ns",
    138: "netbios-dgm", 139: "netbios-ssn", 143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "smb",
    465: "smtps", 500: "isakmp", 514: "syslog", 515: "printer", 548: "afp", 587: "submission", 631: "ipp",
    636: "ldaps", 873: "rsync", 993: "imaps", 995: "pop3s", 1080: "socks", 1194: "openvpn", 1433: "mssql",
    1521: "oracle", 1723: "pptp", 1883: "mqtt", 2049: "nfs", 2375: "docker", 2376: "docker-tls", 3000: "dev-http",
    3306: "mysql", 3389: "rdp", 4444: "metasploit", 4443: "https-alt", 5000: "upnp/flask", 5432: "postgresql",
    5555: "adb", 5601: "kibana", 5800: "vnc-http", 5900: "vnc", 5985: "winrm", 5986: "winrm-https", 6379: "redis",
    6666: "irc/backdoor", 6667: "irc", 7070: "rtsp", 8000: "http-alt", 8008: "http-alt", 8080: "http-proxy",
    8081: "http-alt", 8443: "https-alt", 8888: "http-alt", 9000: "http-alt", 9090: "http-alt", 9100: "jetdirect",
    9200: "elasticsearch", 9999: "backdoor?", 10000: "webmin", 11211: "memcached", 12345: "netbus",
    27017: "mongodb", 31337: "back-orifice", 50050: "cobaltstrike",
}

# port -> (severity, reason)
RISKY = {
    21: ("medium", "FTP sends passwords in clear text"),
    23: ("high", "Telnet is unencrypted remote login"),
    69: ("medium", "TFTP has no authentication"),
    135: ("medium", "Windows RPC exposed"),
    139: ("medium", "NetBIOS file sharing exposed"),
    445: ("high", "SMB exposed (EternalBlue/WannaCry attack surface)"),
    161: ("medium", "SNMP may leak device info"),
    1433: ("medium", "Database (MSSQL) reachable over network"),
    2375: ("critical", "Docker API without TLS = full host takeover"),
    3306: ("medium", "Database (MySQL) reachable over network"),
    3389: ("high", "Remote Desktop exposed (brute-force / BlueKeep target)"),
    4444: ("critical", "Default Metasploit/backdoor listener port"),
    5432: ("medium", "Database (PostgreSQL) reachable over network"),
    5555: ("critical", "Android Debug Bridge exposed"),
    5900: ("high", "VNC remote desktop exposed"),
    5985: ("medium", "WinRM remote management exposed"),
    6379: ("high", "Redis often runs without a password"),
    6666: ("high", "Common backdoor/IRC-botnet port"),
    9200: ("high", "Elasticsearch often has no authentication"),
    9999: ("high", "Common backdoor port"),
    11211: ("high", "Memcached (DDoS amplification / no auth)"),
    12345: ("critical", "NetBus trojan port"),
    27017: ("high", "MongoDB often has no authentication"),
    31337: ("critical", "Back Orifice / 'elite' backdoor port"),
    50050: ("critical", "Cobalt Strike team-server port"),
    1337: ("high", "Common hacker/backdoor port"),
}

TOP_PORTS = sorted(set(SERVICES) | set(RISKY) | {
    81, 82, 83, 84, 85, 88, 300, 591, 593, 832, 981, 1010, 1311, 2082, 2083, 2086, 2087, 2095, 2096, 2480, 3001,
    3128, 3333, 4000, 4001, 4567, 4711, 4712, 5104, 5108, 5280, 5281, 5800, 5985, 6543, 7000, 7396, 7474, 8001,
    8009, 8042, 8069, 8082, 8083, 8088, 8090, 8091, 8118, 8123, 8172, 8222, 8243, 8280, 8281, 8333, 8500, 8834,
    8880, 8983, 9001, 9043, 9060, 9080, 9091, 9443, 9800, 9981, 10443, 12443, 16080, 18091, 18092, 20720, 28017,
})


def parse_ports(spec: str) -> list[int]:
    spec = (spec or "top").strip().lower()
    if spec == "top":
        return TOP_PORTS
    if spec in ("all", "full", "1-65535"):
        return list(range(1, 65536))
    ports: set[int] = set()
    for part in spec.replace(" ", "").split(","):
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            ports.update(range(max(1, int(a)), min(65535, int(b)) + 1))
        else:
            ports.add(int(part))
    return sorted(ports)


def is_private_target(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(host))
        return ip.is_private or ip.is_loopback
    except Exception:
        return False


class PortScanner:
    def __init__(self, timeout: float = 0.6, workers: int = 400, progress=None):
        self.timeout = timeout
        self.workers = workers
        self.progress = progress or (lambda done, total: None)

    def _probe(self, ip: str, port: int) -> dict | None:
        try:
            with socket.create_connection((ip, port), timeout=self.timeout) as s:
                banner = ""
                try:
                    s.settimeout(1.2)
                    if port in (80, 8080, 8000, 8008, 8081, 8888, 3000, 5000, 9000, 9090):
                        s.sendall(b"HEAD / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n")
                    banner = s.recv(256).decode("latin-1", "replace").strip()
                except Exception:
                    pass
                if not banner and port in (443, 8443, 4443, 9443, 10443):
                    banner = self._tls_info(ip, port)
                return {"port": port, "service": SERVICES.get(port, "unknown"),
                        "banner": " ".join(banner.split())[:160]}
        except Exception:
            return None

    def _tls_info(self, ip: str, port: int) -> str:
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((ip, port), timeout=2) as raw, ctx.wrap_socket(raw) as tls:
                return f"TLS {tls.version()} cipher={tls.cipher()[0]}"
        except Exception:
            return ""

    def scan(self, host: str, ports_spec: str = "top") -> ScanResult:
        res = ScanResult("ports", host)
        try:
            ip = socket.gethostbyname(host)
        except socket.gaierror as exc:
            res.errors.append(f"Cannot resolve {host}: {exc}")
            return res.finish()
        ports = parse_ports(ports_spec)
        res.info.update({"host": host, "ip": ip, "ports_scanned": len(ports), "timeout_s": self.timeout})
        try:
            res.info["reverse_dns"] = socket.gethostbyaddr(ip)[0]
        except Exception:
            pass

        open_ports = []
        done = 0
        with ThreadPoolExecutor(max_workers=min(self.workers, len(ports))) as pool:
            futs = [pool.submit(self._probe, ip, p) for p in ports]
            for fut in as_completed(futs):
                done += 1
                if done % 50 == 0 or done == len(ports):
                    self.progress(done, len(ports))
                r = fut.result()
                if r:
                    open_ports.append(r)
        open_ports.sort(key=lambda r: r["port"])
        loopback = ipaddress.ip_address(ip).is_loopback
        res.info["open_ports"] = open_ports
        res.info["open_count"] = len(open_ports)

        for r in open_ports:
            port, svc, banner = r["port"], r["service"], r["banner"]
            loc = f"{ip}:{port}"
            if port in RISKY:
                sev, why = RISKY[port]
                if loopback and sev != "critical":
                    sev = "info"
                    why += (" | Seen from inside this computer only. Windows always listens on 135/445; "
                            "scan your LAN IP from another device or use the System scan to check real exposure.")
                res.add(sev, "Open port", f"Port {port} ({svc}) is open", why + (f" | banner: {banner}" if banner else ""), loc)
            else:
                res.add("info", "Open port", f"Port {port} ({svc}) is open", banner, loc)
            low = banner.lower()
            if any(k in low for k in ("meterpreter", "backdoor", "shell>", "c:\\windows\\system32>", "uid=0(")):
                res.add("critical", "Backdoor", "Port answers with a shell/backdoor banner", banner, loc)
            if "ssh-1." in low:
                res.add("high", "Outdated", "SSH protocol version 1", banner, loc)
            for old in ("openssh_5", "openssh_6", "apache/2.2", "iis/6", "iis/7.0", "vsftpd 2.3.4", "proftpd 1.3.3"):
                if old in low:
                    res.add("high", "Outdated", f"Outdated / vulnerable software ({old})", banner, loc)
        if len(open_ports) > 25:
            res.add("medium", "Exposure", "Large number of open ports", f"{len(open_ports)} open ports", ip)
        return res.finish()
