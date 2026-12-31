#!/usr/bin/env python3
"""
Server-log threat analyzer (dependency-free).

Detects from real log text:
- Brute-force login attacks (many failed logins from one IP)
- Port scanning (one IP touching many distinct ports)
- Successful login after repeated failures (possible compromise)
- Top attacking IPs and overall risk score
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PORT_RE = re.compile(r"\b(?:port|dport|dst_port|destination port)[=:\s]+(\d{1,5})\b", re.I)
FAILED_RE = re.compile(
    r"(failed|failure|invalid user|authentication failure|login failed|access denied|فشل|مرفوض)",
    re.I)
SUCCESS_RE = re.compile(
    r"(accepted|successful|login success|session opened|authentication succeeded|نجح|تم الدخول)",
    re.I)

SENSITIVE_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
                   110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
                   1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
                   6379: "Redis", 8080: "HTTP-Alt", 27017: "MongoDB"}


def analyze_log(text: str, brute_threshold: int = 5, scan_threshold: int = 8) -> dict:
    lines = [ln for ln in (text or "").splitlines() if ln.strip()]
    failed_by_ip: Counter = Counter()
    success_by_ip: Counter = Counter()
    ports_by_ip: dict[str, set] = defaultdict(set)
    evidence: dict[str, list] = defaultdict(list)
    all_ips: Counter = Counter()
    total_failed = total_success = 0

    for line in lines:
        ips = IP_RE.findall(line)
        if not ips:
            continue
        ip = ips[0]
        all_ips[ip] += 1
        for port in PORT_RE.findall(line):
            p = int(port)
            if 1 <= p <= 65535:
                ports_by_ip[ip].add(p)
        if FAILED_RE.search(line):
            failed_by_ip[ip] += 1
            total_failed += 1
            if len(evidence[ip]) < 3:
                evidence[ip].append(line.strip()[:200])
        elif SUCCESS_RE.search(line):
            success_by_ip[ip] += 1
            total_success += 1

    alerts = []

    for ip, count in failed_by_ip.most_common():
        if count >= brute_threshold:
            severity = "critical" if count >= 20 else "high" if count >= 10 else "medium"
            alerts.append({
                "type": "brute_force",
                "title_ar": "هجوم تخمين كلمات سر (Brute Force)",
                "title_en": "Brute-force login attack",
                "ip": ip, "count": count, "severity": severity,
                "evidence": evidence.get(ip, []),
                "recommendation_ar": "احظر هذا العنوان في الجدار الناري، وفعّل التحقق بخطوتين وقفل الحساب بعد محاولات فاشلة.",
                "recommendation_en": "Block this IP at the firewall, enable MFA and account lockout.",
            })

    for ip, ports in ports_by_ip.items():
        if len(ports) >= scan_threshold:
            named = [f"{p} ({SENSITIVE_PORTS[p]})" if p in SENSITIVE_PORTS else str(p)
                     for p in sorted(ports)]
            alerts.append({
                "type": "port_scan",
                "title_ar": "فحص منافذ (Port Scanning)",
                "title_en": "Port scanning",
                "ip": ip, "count": len(ports), "severity": "high",
                "ports": sorted(ports),
                "evidence": [f"المنافذ المفحوصة: {', '.join(named)}"],
                "recommendation_ar": "هذا العنوان يستطلع خدماتك قبل الهجوم. احظره وراجع المنافذ المفتوحة غير اللازمة وأغلقها.",
                "recommendation_en": "This IP is reconning your services. Block it and close unneeded open ports.",
            })

    for ip, successes in success_by_ip.items():
        failures = failed_by_ip.get(ip, 0)
        if successes and failures >= brute_threshold:
            alerts.append({
                "type": "success_after_failures",
                "title_ar": "دخول ناجح بعد محاولات فاشلة كثيرة — اختراق محتمل",
                "title_en": "Successful login after many failures — possible compromise",
                "ip": ip, "count": failures, "severity": "critical",
                "evidence": evidence.get(ip, []),
                "recommendation_ar": "راجع هذا الحساب فورًا: غيّر كلمة السر، أغلق الجلسات، وراجع نشاطه.",
                "recommendation_en": "Review this account now: reset password, kill sessions, audit activity.",
            })

    severity_rank = {"critical": 0, "high": 1, "medium": 2}
    alerts.sort(key=lambda a: (severity_rank.get(a["severity"], 3), -a["count"]))

    # Overall risk: driven by the worst alert, plus breadth of attack.
    base = {"critical": 85, "high": 65, "medium": 45}
    risk = max((base[a["severity"]] for a in alerts), default=0)
    if len(alerts) > 1:
        risk = min(100, risk + 5 * (len(alerts) - 1))
    if total_failed and not alerts:
        risk = max(risk, 15)

    return {
        "total_lines": len(lines),
        "unique_ips": len(all_ips),
        "total_failed_logins": total_failed,
        "total_successful_logins": total_success,
        "risk_score": risk,
        "alerts": alerts,
        "top_ips": [{"ip": ip, "events": n, "failed": failed_by_ip.get(ip, 0),
                     "ports_touched": len(ports_by_ip.get(ip, ()))}
                    for ip, n in all_ips.most_common(10)],
    }


def sample_log() -> str:
    """Deterministic realistic sample log containing real attack patterns."""
    lines = []
    # Normal traffic
    for i in range(12):
        lines.append(f"2026-12-31 08:{10 + i:02d}:0{i % 10} sshd[101{i}]: Accepted password "
                     f"for admin from 192.168.1.20 port 51234 ssh2")
    for i in range(6):
        lines.append(f"2026-12-31 08:3{i}:15 web: 192.168.1.35 GET /dashboard 200 port=443")
    # Brute force: 32 failed SSH logins from one IP
    for i in range(32):
        lines.append(f"2026-12-31 09:{i:02d}:{(i * 7) % 60:02d} sshd[20{i:02d}]: Failed password "
                     f"for invalid user admin from 185.220.101.42 port 22 ssh2")
    # Port scan: one IP touching 12 distinct ports
    for i, port in enumerate([21, 22, 23, 25, 53, 80, 110, 143, 443, 3306, 3389, 8080]):
        lines.append(f"2026-12-31 10:0{i % 10}:{(i * 11) % 60:02d} firewall: DROP "
                     f"src=45.155.204.10 dst=10.0.0.5 port={port} proto=TCP")
    # Success after failures: possible compromise
    for i in range(9):
        lines.append(f"2026-12-31 11:{i:02d}:20 sshd[30{i:02d}]: Failed password "
                     f"for root from 103.75.201.5 port 22 ssh2")
    lines.append("2026-12-31 11:12:44 sshd[3099]: Accepted password for root "
                 "from 103.75.201.5 port 22 ssh2")
    return "\n".join(lines)
