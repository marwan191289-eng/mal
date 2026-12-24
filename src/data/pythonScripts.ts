import { LabId } from '../types/cyberlab';

export interface PythonToolDoc {
  filename: string;
  titleEn: string;
  titleAr: string;
  code: string;
}

export const PYTHON_COMPANION_TOOLS: Record<LabId, PythonToolDoc> = {
  image: {
    filename: 'image_inspector.py',
    titleEn: 'Python Image Inspector (Magic Bytes, SHA-256 & PNG Chunks)',
    titleAr: 'أداة بايثون لفحص الصور (Magic Bytes و SHA-256 ومقاطع PNG)',
    code: `#!/usr/bin/env python3
"""
CYBER LAB X - Safe Educational Image Inspector
Inspects magic bytes, SHA-256 hash, extension spoofing, and PNG chunks locally.
Uses Python standard library only (zero external dependencies).
"""

import hashlib
import os
import struct
import sys

SIGNATURES = {
    b"\\x89PNG\\r\\n\\x1a\\n": "PNG",
    b"\\xff\\xd8\\xff": "JPEG",
    b"GIF8": "GIF",
    b"%PDF": "PDF",
    b"MZ": "PE/EXE (Executable!)",
}

def detect_magic_signature(header: bytes) -> str:
    for magic, label in SIGNATURES.items():
        if header.startswith(magic):
            return label
    return "UNKNOWN"

def inspect_png_chunks(data: bytes) -> list[tuple[str, int]]:
    chunks = []
    offset = 8
    while offset + 12 <= len(data):
        length = struct.unpack(">I", data[offset:offset + 4])[0]
        chunk_type = data[offset + 4:offset + 8].decode("ascii", errors="replace")
        chunks.append((chunk_type, length))
        if chunk_type == "tEXt" and length < 512:
            raw_text = data[offset + 8:offset + 8 + length].replace(b"\\x00", b": ")
            print(f"  [Metadata tEXt] {raw_text.decode('latin1', errors='replace')}")
        offset += 12 + length
        if chunk_type == "IEND":
            break
    return chunks

def inspect_image(path: str) -> None:
    if not os.path.isfile(path):
        print(f"Error: File not found: {path}")
        return

    with open(path, "rb") as f:
        data = f.read()

    sha256 = hashlib.sha256(data).hexdigest()
    sig = detect_magic_signature(data[:16])
    ext = os.path.splitext(path)[1].lower()

    print(f"File: {os.path.basename(path)} ({len(data)} bytes)")
    print(f"SHA-256: {sha256}")
    print(f"Detected Signature: {sig}")

    if (ext == ".png" and sig != "PNG") or (ext in (".jpg", ".jpeg") and sig != "JPEG"):
        print("ALERT: Extension mismatch detected! Possible file spoofing.")

    if sig == "PNG":
        chunks = inspect_png_chunks(data)
        print("PNG Chunks:", ", ".join(f"{t}({n}B)" for t, n in chunks))

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 image_inspector.py <path_to_image>")
    else:
        inspect_image(sys.argv[1])
`,
  },
  url: {
    filename: 'url_inspector.py',
    titleEn: 'Python Defensive URL Heuristic Analyzer',
    titleAr: 'أداة بايثون لتحليل الروابط واكتشاف مؤشرات التصيد',
    code: `#!/usr/bin/env python3
"""
CYBER LAB X - Safe Educational URL Inspector
Parses URLs locally without making network requests.
"""

import ipaddress
import re
import sys
from urllib.parse import urlparse

BRAND_KEYWORDS = ("paypal", "microsoft", "google", "apple", "bank", "verify", "login")

def analyze_url(raw_url: str) -> None:
    parsed = urlparse(raw_url if "://" in raw_url else f"http://{raw_url}")
    host = (parsed.hostname or "").lower()
    score = 0
    findings = []

    if parsed.scheme != "https":
        score += 18
        findings.append(f"Non-HTTPS scheme ({parsed.scheme})")

    if "@" in raw_url or parsed.username:
        score += 32
        findings.append("Userinfo '@' redirection trick detected")

    try:
        ipaddress.ip_address(host)
        score += 30
        findings.append(f"Raw IP address host ({host})")
    except ValueError:
        pass

    if "xn--" in host:
        score += 28
        findings.append("Punycode IDN domain (possible homoglyph)")

    parts = [p for p in host.split(".") if p]
    if len(parts) > 2:
        sub = ".".join(parts[:-2])
        for kw in BRAND_KEYWORDS:
            if kw in sub:
                score += 26
                findings.append(f"Keyword '{kw}' inside subdomain '{sub}'")
                break

    if len(raw_url) > 75:
        score += 10
        findings.append(f"Excessive URL length ({len(raw_url)} chars)")

    if len(re.findall(r"%[0-9a-fA-F]{2}", raw_url)) >= 4:
        score += 16
        findings.append("Heavy percent-encoding obfuscation")

    print(f"URL: {raw_url}")
    print(f"Host: {host} | Heuristic Score: {min(score, 100)}/100")
    for item in findings:
        print(f"  - {item}")
    print("Note: Heuristic score only; not definitive proof.")

if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "http://paypa1-verify.example.com/login"
    analyze_url(target)
`,
  },
  android: {
    filename: 'manifest_auditor.py',
    titleEn: 'Python AndroidManifest.xml Permission Auditor',
    titleAr: 'أداة بايثون لفحص صلاحيات ملف AndroidManifest.xml',
    code: `#!/usr/bin/env python3
"""
CYBER LAB X - Safe Educational AndroidManifest.xml Auditor
Analyzes declared permissions and insecure flags from local XML files.
"""

import sys
import xml.etree.ElementTree as ET

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
DANGEROUS_PERMS = {
    "CAMERA": "Camera capture access",
    "RECORD_AUDIO": "Microphone recording access",
    "READ_CONTACTS": "Contacts directory access",
    "ACCESS_FINE_LOCATION": "Precise GPS location access",
    "READ_EXTERNAL_STORAGE": "Shared storage read access",
    "SEND_SMS": "SMS dispatch access",
}

def audit_manifest(xml_path: str) -> None:
    tree = ET.parse(xml_path)
    root = tree.getroot()
    pkg = root.attrib.get("package", "unknown")
    print(f"Package: {pkg}")

    for perm in root.findall("uses-permission"):
        name = perm.attrib.get(f"{ANDROID_NS}name", "")
        short = name.split(".")[-1]
        level = "HIGH" if short in DANGEROUS_PERMS else "INFO"
        note = DANGEROUS_PERMS.get(short, "Standard permission")
        print(f"  [{level}] {name} -> {note}")

    app = root.find("application")
    if app is not None:
        if app.attrib.get(f"{ANDROID_NS}debuggable") == "true":
            print("  [FLAG] android:debuggable='true' should be false in production!")
        if app.attrib.get(f"{ANDROID_NS}usesCleartextTraffic") == "true":
            print("  [FLAG] android:usesCleartextTraffic='true' permits plaintext HTTP!")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 manifest_auditor.py AndroidManifest.xml")
    else:
        audit_manifest(sys.argv[1])
`,
  },
  malware: {
    filename: 'soc_log_analyzer.py',
    titleEn: 'Python Defensive SOC Log Analyzer',
    titleAr: 'أداة بايثون لتحليل سجلات الأمان واكتشاف الأنماط المشبوهة',
    code: `#!/usr/bin/env python3
"""
CYBER LAB X - Safe Educational SOC Log Analyzer
Evaluates fictional JSON event logs against simple defensive detection rules.
"""

import json
import sys

def detect_events(events: list[dict]) -> None:
    alerts = 0
    for evt in events:
        cat = evt.get("category")
        detail = evt.get("detail", "")
        host = evt.get("host", "unknown")

        if cat == "file_activity" and ".locked_sim" in detail:
            alerts += 1
            print(f"[CRITICAL] Rapid dummy rename detected on {host}: {detail}")
        elif cat == "failed_logins" and evt.get("failures", 0) >= 10:
            alerts += 1
            print(f"[MEDIUM] Repeated failed login burst on {host}: {detail}")
        elif cat == "network_connection" and "port=4444" in detail:
            alerts += 1
            print(f"[HIGH] Unexpected outbound port 4444 on {host}: {detail}")

    print(f"Analysis complete: {len(events)} events inspected, {alerts} alerts raised.")

if __name__ == "__main__":
    sample = [
        {"host": "WS-FINANCE-04.sim.local", "category": "file_activity", "detail": "rename *.locked_sim"},
        {"host": "AUTH-GW-01.sim.local", "category": "failed_logins", "failures": 14, "detail": "src=203.0.113.88"},
    ]
    if len(sys.argv) > 1:
        with open(sys.argv[1], "r", encoding="utf-8") as f:
            sample = json.load(f)
    detect_events(sample)
`,
  },
};
