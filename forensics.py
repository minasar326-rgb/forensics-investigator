#!/usr/bin/env python3
"""
Forensic Investigator - digital forensics triage tool (zero dependencies).
أداة تحقيق جنائي رقمي: تحليل السجلات + بيانات الملفات + خط زمني + تقرير.

READ-ONLY by design: the tool never writes inside the evidence folder.
Use only on evidence you are authorized to examine.
"""
import argparse, csv, datetime as dt, hashlib, html, json, os, re, struct, sys, tempfile, zipfile
from collections import defaultdict, Counter

__version__ = "1.2.0"
UTC = dt.timezone.utc

# ---------------------------------------------------------------- helpers
def iso(ts):
    return dt.datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%d %H:%M:%S")

def parse_iso(s):
    return dt.datetime.strptime(s, "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)

MAGIC = [
    (b"\x7fELF", "ELF executable", "exe"), (b"MZ", "Windows PE executable", "exe"),
    (b"\xff\xd8\xff", "JPEG image", "image"), (b"\x89PNG\r\n\x1a\n", "PNG image", "image"),
    (b"GIF8", "GIF image", "image"), (b"%PDF", "PDF document", "doc"),
    (b"PK\x03\x04", "ZIP / Office (OOXML) archive", "archive"),
    (b"\x1f\x8b", "GZIP archive", "archive"), (b"#!", "Script (shebang)", "script"),
    (b"SQLite format 3", "SQLite database", "data"), (b"Rar!", "RAR archive", "archive"),
]
EXT_KIND = {
    ".jpg": "image", ".jpeg": "image", ".png": "image", ".gif": "image", ".pdf": "doc",
    ".docx": "archive", ".xlsx": "archive", ".pptx": "archive", ".zip": "archive",
    ".txt": "text", ".log": "text", ".csv": "text", ".md": "text",
    ".exe": "exe", ".dll": "exe", ".sh": "script", ".py": "script", ".gz": "archive",
}

def sniff(head):
    for sig, name, kind in MAGIC:
        if head.startswith(sig):
            return name, kind
    try:
        head.decode("utf-8"); return "Text", "text"
    except UnicodeDecodeError:
        return "Unknown binary", "data"

# ---------------------------------------------------------------- metadata
_TYPES = {1: ("B", 1), 2: ("c", 1), 3: ("H", 2), 4: ("I", 4), 5: ("II", 8), 7: ("B", 1), 9: ("i", 4), 10: ("ii", 8)}

def _read_ifd(buf, off, e):
    out = {}
    if off + 2 > len(buf): return out
    (n,) = struct.unpack_from(e + "H", buf, off)
    for i in range(min(n, 200)):
        p = off + 2 + i * 12
        if p + 12 > len(buf): break
        tag, typ, cnt, val = struct.unpack_from(e + "HHI4s", buf, p)
        if typ not in _TYPES: continue
        fmt, size = _TYPES[typ]
        total = size * cnt
        data = val[:total] if total <= 4 else None
        if data is None:
            (o,) = struct.unpack(e + "I", val)
            if o + total > len(buf): continue
            data = buf[o:o + total]
        if typ == 2:
            out[tag] = data.split(b"\x00")[0].decode("latin-1").strip()
        elif typ in (5, 10):
            vals = []
            for k in range(cnt):
                a, b = struct.unpack_from(e + ("II" if typ == 5 else "ii"), data, k * 8)
                vals.append(a / b if b else 0.0)
            out[tag] = vals
        elif typ == 3:
            out[tag] = list(struct.unpack(e + "H" * cnt, data))
        elif typ == 4:
            out[tag] = list(struct.unpack(e + "I" * cnt, data))
        else:
            out[tag] = data
    return out

def exif_from_jpeg(path):
    """Minimal EXIF reader: camera, software, dates, GPS."""
    with open(path, "rb") as f:
        data = f.read(1 << 20)
    if not data.startswith(b"\xff\xd8"): return {}
    i = 2
    while i + 4 < len(data):
        if data[i] != 0xFF: break
        marker = data[i + 1]
        (ln,) = struct.unpack_from(">H", data, i + 2)
        if marker == 0xE1 and data[i + 4:i + 10] == b"Exif\x00\x00":
            t = data[i + 10:i + 2 + ln]
            e = "<" if t[:2] == b"II" else ">"
            (ifd0,) = struct.unpack_from(e + "I", t, 4)
            main = _read_ifd(t, ifd0, e)
            res = {}
            names = {0x010F: "Make", 0x0110: "Model", 0x0131: "Software", 0x0132: "DateTime"}
            for k, n in names.items():
                if k in main: res[n] = main[k]
            if 0x8769 in main:
                ex = _read_ifd(t, main[0x8769][0], e)
                if 0x9003 in ex: res["DateTimeOriginal"] = ex[0x9003]
            if 0x8825 in main:
                g = _read_ifd(t, main[0x8825][0], e)
                def deg(v):
                    return v[0] + v[1] / 60 + v[2] / 3600
                if 2 in g and 4 in g:
                    lat = deg(g[2]) * (-1 if g.get(1) == "S" else 1)
                    lon = deg(g[4]) * (-1 if g.get(3) == "W" else 1)
                    res["GPS"] = "%.6f, %.6f" % (lat, lon)
            return res
        if marker == 0xDA: break
        i += 2 + ln
    return {}

def meta_from_pdf(path):
    with open(path, "rb") as f:
        raw = f.read(2 << 20).decode("latin-1")
    res = {}
    for k in ("Author", "Creator", "Producer", "CreationDate", "ModDate", "Title"):
        m = re.search(r"/%s\s*\(([^)]*)\)" % k, raw)
        if m: res[k] = m.group(1)
    return res

def meta_from_ooxml(path):
    res = {}
    try:
        with zipfile.ZipFile(path) as z:
            if "docProps/core.xml" in z.namelist():
                x = z.read("docProps/core.xml").decode("utf-8", "replace")
                for k, tag in (("Author", "dc:creator"), ("LastModifiedBy", "cp:lastModifiedBy"),
                               ("Created", "dcterms:created"), ("Modified", "dcterms:modified"),
                               ("Title", "dc:title")):
                    m = re.search(r"<%s[^>]*>([^<]*)</%s>" % (tag, tag), x)
                    if m: res[k] = m.group(1)
    except zipfile.BadZipFile:
        pass
    return res

def file_metadata(path, kind_name):
    try:
        if kind_name.startswith("JPEG"): return exif_from_jpeg(path)
        if kind_name.startswith("PDF"): return meta_from_pdf(path)
        if kind_name.startswith("ZIP"): return meta_from_ooxml(path)
        if kind_name.startswith("PNG"): return png_text_meta(path)
    except Exception as ex:  # corrupted evidence must never crash the run
        return {"_error": str(ex)}
    return {}

# ---------------------------------------------------------- deep artifact analysis
def png_text_meta(path):
    """Read PNG tEXt chunks (software, comments, creation tool)."""
    res = {}
    with open(path, "rb") as f:
        data = f.read(1 << 20)
    if not data.startswith(b"\x89PNG\r\n\x1a\n"): return res
    i = 8
    while i + 8 < len(data):
        (ln,) = struct.unpack_from(">I", data, i)
        ctype = data[i + 4:i + 8]
        if ctype == b"tEXt":
            chunk = data[i + 8:i + 8 + ln]
            if b"\x00" in chunk:
                k, v = chunk.split(b"\x00", 1)
                key = k.decode("latin-1", "replace")[:40]
                val = v.decode("latin-1", "replace")[:200]
                if key and val: res[key] = val
        if ctype == b"IEND" or i + 12 + ln > len(data): break
        i += 12 + ln
    return res

def shannon_entropy(raw):
    if not raw: return 0.0
    import math
    cnt = Counter(raw)
    n = len(raw)
    return -sum((c / n) * math.log2(c / n) for c in cnt.values())

def trailing_after_image(path, kind_name):
    """Bytes hidden after the real end of a JPEG/PNG = classic stego/appended payload."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return 0
    if kind_name.startswith("JPEG"):
        idx = data.rfind(b"\xff\xd9")
        if idx != -1 and len(data) - (idx + 2) > 16:
            return len(data) - (idx + 2)
    if kind_name.startswith("PNG"):
        idx = data.rfind(b"IEND")
        if idx != -1 and len(data) - (idx + 8) > 16:
            return len(data) - (idx + 8)
    return 0

IOC_IPV4 = re.compile(r"\b(?!(?:0|127|169\.254|10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\b)\d{1,3}(?:\.\d{1,3}){3}\b")
IOC_URL = re.compile(r"https?://[\w.-]+(?::\d+)?(?:/[^\s'\"<>)\x00-\x1f]*)?")
IOC_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]{2,}\b")
SUSP_STRINGS = [
    (re.compile(r"powershell.{0,40}(-enc|-e |-ec|encodedcommand|downloadstring|iex)", re.I), "PowerShell download/encoded command"),
    (re.compile(r"\bnc(\.exe)?\s+-[a-z]*e\b|ncat.{0,20}-e", re.I), "netcat reverse shell"),
    (re.compile(r"/bin/(ba)?sh -[ci]", re.I), "shell invocation string"),
    (re.compile(r"\b(curl|wget)\b[^|\n]{0,80}\|\s*(ba)?sh", re.I), "download-and-execute string"),
    (re.compile(r"\b(mimikatz|sekurlsa|lsadump|psexec|procdump)\b", re.I), "credential-hack tool reference"),
    (re.compile(r"\b(cmd\.exe /c|regsvr32|rundll32|mshta|certutil -decode|bitsadmin)\b", re.I), "living-off-the-land binary string"),
    (re.compile(r"\b(bitcoin|btc)\b.{0,30}\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b"), "crypto wallet string"),
]
IOC_READ_MAX = 8 << 20

def extract_iocs(path, kind):
    """Pull IPs / URLs / emails / suspicious strings out of a file (capped read)."""
    out = {"ips": [], "urls": [], "emails": [], "suspicious": []}
    try:
        with open(path, "rb") as f:
            raw = f.read(IOC_READ_MAX)
    except OSError:
        return out
    if kind not in ("exe", "script", "text", "doc", "data") and "binary" not in kind.lower():
        return out
    text = raw.decode("utf-8", "replace")
    ips = Counter(m.group(0) for m in IOC_IPV4.finditer(text))
    out["ips"] = [ip for ip, _ in ips.most_common(10)]
    urls = Counter(m.group(0)[:150] for m in IOC_URL.finditer(text))
    out["urls"] = [u for u, _ in urls.most_common(10)]
    mails = Counter(m.group(0) for m in IOC_EMAIL.finditer(text))
    out["emails"] = [x for x, _ in mails.most_common(5)]
    for rx, label in SUSP_STRINGS:
        m = rx.search(text)
        if m: out["suspicious"].append(label + ": " + m.group(0)[:120])
    return out

# ---------------------------------------------------------- browser artifacts (read-only sqlite)
def _chrome_ts(micros):
    # WebKit timestamp: microseconds since 1601-01-01
    try:
        return (dt.datetime(1601, 1, 1, tzinfo=UTC) + dt.timedelta(microseconds=int(micros))).strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, OverflowError):
        return ""

def _ff_ts(micros):
    try:
        return dt.datetime.fromtimestamp(int(micros) / 1e6, UTC).strftime("%Y-%m-%d %H:%M:%S"
    )
    except (ValueError, OverflowError, OSError):
        return ""

def parse_browser_db(path):
    """Extract history/downloads/searches from Chrome 'History' or Firefox 'places.sqlite'.
    Opens read-only + immutable: never touches the original evidence."""
    import sqlite3
    base = os.path.basename(path).lower()
    events, summary = [], {"profile": None, "visits": 0, "downloads": 0, "searches": 0, "top_urls": []}
    try:
        con = sqlite3.connect("file:%s?mode=ro&immutable=1" % path.replace("?", "%3f"), uri=True)
    except Exception:
        return events, summary
    try:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if base == "history" and "urls" in tables:  # Chrome / Edge / Brave
            summary["profile"] = "Chromium"
            top = []
            for url, title, vc, last in con.execute(
                    "SELECT url, title, visit_count, last_visit_time FROM urls ORDER BY last_visit_time DESC LIMIT 2000"):
                ts = _chrome_ts(last)
                if ts:
                    events.append({"ts": ts, "source": "browser", "file": os.path.basename(path), "line": 0,
                                   "code": "BROWSER_VISIT", "ip": "", "user": "", "text": "VISIT %s (%s)" % (url[:180], (title or "")[:80])})
                top.append((url, vc))
                summary["visits"] += 1
            summary["top_urls"] = [u for u, _ in top[:15]]
            if "downloads" in tables:
                for target, url, start in con.execute(
                        "SELECT target_path, tab_url, start_time FROM downloads ORDER BY start_time DESC LIMIT 500"):
                    ts = _chrome_ts(start)
                    if ts:
                        events.append({"ts": ts, "source": "browser", "file": os.path.basename(path), "line": 0,
                                       "code": "BROWSER_DOWNLOAD", "ip": "", "user": "",
                                       "text": "DOWNLOAD %s <- %s" % ((target or "")[:120], (url or "")[:120])})
                        summary["downloads"] += 1
            if "keyword_search_terms" in tables:
                for term, in con.execute("SELECT term FROM keyword_search_terms ORDER BY normalized_term LIMIT 500"):
                    summary["searches"] += 1
                    events.append({"ts": "", "source": "browser", "file": os.path.basename(path), "line": 0,
                                   "code": "BROWSER_SEARCH", "ip": "", "user": "", "text": "SEARCH: %s" % term[:120]})
        elif base == "places.sqlite" and "moz_places" in tables:  # Firefox
            summary["profile"] = "Firefox"
            top = []
            for url, title, vc, last in con.execute(
                    "SELECT url, title, visit_count, last_visit_date FROM moz_places WHERE last_visit_date IS NOT NULL ORDER BY last_visit_date DESC LIMIT 2000"):
                ts = _ff_ts(last)
                if ts:
                    events.append({"ts": ts, "source": "browser", "file": os.path.basename(path), "line": 0,
                                   "code": "BROWSER_VISIT", "ip": "", "user": "", "text": "VISIT %s (%s)" % (url[:180], (title or "")[:80])})
                top.append((url, vc))
                summary["visits"] += 1
            summary["top_urls"] = [u for u, _ in top[:15]]
    except Exception:
        pass
    finally:
        con.close()
    return events, summary

# ---------------------------------------------------------------- file scan
def hash_file(path):
    h = {n: hashlib.new(n) for n in ("md5", "sha1", "sha256")}
    with open(path, "rb") as f:
        head = f.read(8192)
        for x in h.values(): x.update(head)
        while True:
            b = f.read(1 << 20)
            if not b: break
            for x in h.values(): x.update(b)
    return head, {k: v.hexdigest() for k, v in h.items()}

def scan_files(root):
    files = []
    for dp, dn, fn in os.walk(root):
        dn.sort()
        for name in sorted(fn):
            p = os.path.join(dp, name)
            rel = os.path.relpath(p, root)
            try:
                st = os.lstat(p)
                if not os.path.isfile(p):  # symlinks/devices are listed but never followed
                    files.append({"path": rel, "size": st.st_size, "type": "Non-regular file", "kind": "other",
                                  "mtime": iso(st.st_mtime), "atime": iso(st.st_atime), "ctime": iso(st.st_ctime),
                                  "mode": oct(st.st_mode & 0o7777), "md5": "", "sha1": "", "sha256": "", "meta": {}})
                    continue
                head, hs = hash_file(p)
                tname, kind = sniff(head)
                rec = {"path": rel, "size": st.st_size, "type": tname, "kind": kind,
                       "mtime": iso(st.st_mtime), "atime": iso(st.st_atime), "ctime": iso(st.st_ctime),
                       "mode": oct(st.st_mode & 0o7777), **hs, "meta": file_metadata(p, tname)}
                # deep artifact analysis (capped so big disks stay fast)
                if st.st_size <= (16 << 20):
                    try:
                        with open(p, "rb") as fh:
                            sample = fh.read(256 << 10)
                        rec["entropy"] = round(shannon_entropy(sample), 2)
                    except OSError:
                        rec["entropy"] = None
                else:
                    rec["entropy"] = None
                rec["trailing_bytes"] = trailing_after_image(p, tname) if kind == "image" else 0
                if kind in ("exe", "script", "text", "doc", "data") and st.st_size <= IOC_READ_MAX:
                    rec["iocs"] = extract_iocs(p, kind)
                else:
                    rec["iocs"] = {"ips": [], "urls": [], "emails": [], "suspicious": []}
                files.append(rec)
            except OSError as ex:
                files.append({"path": rel, "size": 0, "type": "UNREADABLE: %s" % ex, "kind": "other", "mtime": "", "atime": "",
                              "ctime": "", "mode": "", "md5": "", "sha1": "", "sha256": "", "meta": {}})
    return files

# ---------------------------------------------------------------- log parsing
MONTHS = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}
SYSLOG = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s(?P<time>\d\d:\d\d:\d\d)\s(?P<host>\S+)\s(?P<proc>[^:\[]+)(?:\[(?P<pid>\d+)\])?:\s(?P<msg>.*)$")
WEBLOG = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<req>[^"]*)" (?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')
ISOLINE = re.compile(r"^(?P<ts>\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d)\S*\s+(?P<msg>.*)$")

AUTH_RULES = [
    (re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)"), "LOGIN_FAIL", "low"),
    (re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>[\d.:a-fA-F]+)"), "INVALID_USER", "low"),
    (re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)"), "LOGIN_OK", "info"),
    (re.compile(r"^\s*(?P<user>\S+) : .*COMMAND=(?P<cmd>.*)$"), "SUDO", "info"),
    (re.compile(r"new user: name=(?P<user>[^,]+)"), "USER_ADDED", "high"),
    (re.compile(r"useradd.*new user: name=(?P<user>[^,]+)"), "USER_ADDED", "high"),
    (re.compile(r"(?:usermod|passwd).*(?:user|for)\s+'?(?P<user>\w+)"), "ACCOUNT_CHANGED", "medium"),
    (re.compile(r"session opened for user (?P<user>\S+)"), "SESSION_OPEN", "info"),
    (re.compile(r"authentication failure.*ruser=(?P<ruser>\S*).*rhost=(?P<ip>\S*)"), "AUTH_FAILURE", "low"),
]

def parse_syslog(path, year):
    ev = []
    with open(path, "r", errors="replace") as f:
        for n, line in enumerate(f, 1):
            line = line.rstrip("\n")
            m = SYSLOG.match(line)
            if not m: continue
            try:
                t = dt.datetime(year, MONTHS[m["mon"]], int(m["day"]), *map(int, m["time"].split(":")), tzinfo=UTC)
            except (ValueError, KeyError):
                continue
            e = {"ts": t.strftime("%Y-%m-%d %H:%M:%S"), "source": "auth", "file": os.path.basename(path), "line": n,
                 "code": "LOG", "ip": "", "user": "", "text": line[:300]}
            for rx, code, _sev in AUTH_RULES:
                mm = rx.search(m["msg"])
                if mm:
                    gd = mm.groupdict()
                    e.update(code=code, ip=gd.get("ip", "") or "", user=gd.get("user", "") or gd.get("ruser", "") or "")
                    if code == "SUDO": e["cmd"] = gd.get("cmd", "")
                    break
            ev.append(e)
    return ev

SCANNER_UA = re.compile(r"sqlmap|nikto|nmap|masscan|dirbuster|gobuster|wpscan|hydra|zgrab|nuclei", re.I)
ATTACK_PATH = [
    (re.compile(r"\.\./|%2e%2e", re.I), "WEB_TRAVERSAL"),
    (re.compile(r"union(\s|%20|\+)+select|' ?or ?'?1'? ?= ?'?1|sleep\(\d+\)", re.I), "WEB_SQLI"),
    (re.compile(r"<script|%3cscript|onerror=", re.I), "WEB_XSS"),
    (re.compile(r"/(wp-login\.php|xmlrpc\.php|phpmyadmin|\.env|\.git/|admin|cgi-bin/.*\.sh)", re.I), "WEB_PROBE"),
]

def parse_weblog(path):
    ev = []
    with open(path, "r", errors="replace") as f:
        for n, line in enumerate(f, 1):
            m = WEBLOG.match(line.strip())
            if not m: continue
            try:
                t = dt.datetime.strptime(m["ts"].split()[0], "%d/%b/%Y:%H:%M:%S").replace(tzinfo=UTC)
                if len(m["ts"].split()) > 1:  # normalise tz offset to UTC
                    off = m["ts"].split()[1]
                    sign = 1 if off[0] == "+" else -1
                    t -= sign * dt.timedelta(hours=int(off[1:3]), minutes=int(off[3:5]))
            except ValueError:
                continue
            req = m["req"]; ua = m["ua"] or ""
            code = "WEB_REQUEST"
            for rx, c in ATTACK_PATH:
                if rx.search(req): code = c; break
            scanner = bool(SCANNER_UA.search(ua))
            if scanner and code in ("WEB_REQUEST", "WEB_PROBE"): code = "WEB_SCANNER"
            ev.append({"ts": t.strftime("%Y-%m-%d %H:%M:%S"), "source": "web", "file": os.path.basename(path), "line": n,
                       "code": code, "ip": m["ip"], "user": "", "status": m["status"], "scanner": scanner, "text": '%s -> %s' % (req[:200], m["status"])})
    return ev

def parse_generic(path):
    ev = []
    with open(path, "r", errors="replace") as f:
        for n, line in enumerate(f, 1):
            m = ISOLINE.match(line.strip())
            if m:
                ev.append({"ts": m["ts"].replace("T", " "), "source": "log", "file": os.path.basename(path), "line": n,
                           "code": "LOG", "ip": "", "user": "", "text": m["msg"][:300]})
    return ev

def detect_and_parse(path, year):
    try:
        with open(path, "r", errors="replace") as f:
            sample = [next(f, "") for _ in range(15)]
    except OSError:
        return []
    if any(WEBLOG.match(s.strip()) for s in sample if s.strip()): return parse_weblog(path)
    if any(SYSLOG.match(s.strip()) for s in sample if s.strip()): return parse_syslog(path, year)
    if any(ISOLINE.match(s.strip()) for s in sample if s.strip()): return parse_generic(path)
    return []

# ---------------------------------------------------------------- analysis
def finding(sev, code, ar, en, detail="", ref=""):
    return {"severity": sev, "code": code, "ar": ar, "en": en, "detail": detail, "ref": ref}

def analyse(files, events):
    F = []
    # --- brute force / compromise
    fails = defaultdict(list); oks = defaultdict(list)
    for e in events:
        if e["code"] in ("LOGIN_FAIL", "INVALID_USER", "AUTH_FAILURE") and e["ip"]: fails[e["ip"]].append(e)
        if e["code"] == "LOGIN_OK" and e["ip"]: oks[e["ip"]].append(e)
    for ip, lst in fails.items():
        if len(lst) >= 5:
            users = sorted({x["user"] for x in lst if x["user"]})
            F.append(finding("high", "BRUTE_FORCE", "هجوم تخمين كلمات سر من %s" % ip,
                             "Brute-force attempt from %s" % ip,
                             "%d failed attempts between %s and %s. Users tried: %s" % (len(lst), lst[0]["ts"], lst[-1]["ts"], ", ".join(users[:8])), ip))
            later = [o for o in oks.get(ip, []) if o["ts"] >= lst[0]["ts"]]
            if later:
                F.append(finding("critical", "COMPROMISE", "دخول ناجح من نفس العنوان بعد التخمين: %s (احتمال اختراق)" % ip,
                                 "Successful login from the same IP after failures: %s (likely compromise)" % ip,
                                 "User '%s' logged in at %s" % (later[0]["user"], later[0]["ts"]), ip))
    for e in events:
        if e["code"] == "USER_ADDED":
            F.append(finding("high", "USER_ADDED", "تم إنشاء مستخدم جديد: %s" % e["user"], "New user account created: %s" % e["user"], e["text"], "%s:%d" % (e["file"], e["line"])))
        if e["code"] == "SUDO" and re.search(r"/etc/(shadow|passwd|sudoers)|chmod\s+[0-7]*7[0-7]*\s|nc\s|curl .*\|\s*(ba)?sh|wget .*\|\s*(ba)?sh|useradd|adduser", e.get("cmd", "")):
            F.append(finding("high", "SUDO_RISKY", "أمر sudo حساس: %s" % e["user"], "Sensitive sudo command by %s" % e["user"], e.get("cmd", ""), "%s:%d" % (e["file"], e["line"])))
        if e["code"] == "LOGIN_OK" and e["user"] == "root":
            F.append(finding("medium", "ROOT_LOGIN", "دخول مباشر بحساب root", "Direct root login", e["text"], "%s:%d" % (e["file"], e["line"])))
    # --- web
    webc = Counter(e["code"] for e in events if e["source"] == "web")
    webc["WEB_SCANNER"] = sum(1 for e in events if e.get("scanner"))
    labels = {"WEB_SQLI": ("high", "محاولات SQL Injection", "SQL injection attempts"),
              "WEB_TRAVERSAL": ("high", "محاولات Path Traversal", "Path traversal attempts"),
              "WEB_XSS": ("medium", "محاولات XSS", "XSS attempts"),
              "WEB_SCANNER": ("medium", "زيارات من أدوات فحص آلية", "Automated scanner traffic"),
              "WEB_PROBE": ("low", "فحص مسارات حساسة (admin/.env/.git)", "Probing of sensitive paths (admin/.env/.git)")}
    for c, (sev, ar, en) in labels.items():
        if webc.get(c):
            ips = Counter(e["ip"] for e in events if (e.get("scanner") if c == "WEB_SCANNER" else e["code"] == c)).most_common(3)
            F.append(finding(sev, c, "%s (%d)" % (ar, webc[c]), "%s (%d)" % (en, webc[c]),
                             "Top sources: " + ", ".join("%s x%d" % x for x in ips)))
    e404 = defaultdict(int)
    for e in events:
        if e["source"] == "web" and e.get("status") == "404": e404[e["ip"]] += 1
    for ip, n in e404.items():
        if n >= 10:
            F.append(finding("medium", "WEB_ENUM", "مسح مسارات (404 كثيرة) من %s" % ip, "Directory enumeration (many 404s) from %s" % ip, "%d x 404" % n, ip))
    # --- files
    now = dt.datetime.now(UTC)
    for f in files:
        base = os.path.basename(f["path"]); low = base.lower()
        ext = os.path.splitext(low)[1]
        if f["kind"] in ("exe",) and ext in EXT_KIND and EXT_KIND[ext] not in ("exe", "script"):
            F.append(finding("critical", "EXT_MISMATCH", "ملف تنفيذي متخفي بامتداد مختلف: %s" % f["path"],
                             "Executable disguised with a non-executable extension: %s" % f["path"], f["type"], f["path"]))
        elif ext in EXT_KIND and f["kind"] not in ("other",) and EXT_KIND[ext] != f["kind"] and not (
                EXT_KIND[ext] in ("text", "script") and f["kind"] in ("text", "script")) and not (
                EXT_KIND[ext] == "archive" and f["kind"] == "archive"):
            F.append(finding("medium", "EXT_MISMATCH", "امتداد الملف لا يطابق محتواه: %s" % f["path"],
                             "Extension does not match content: %s" % f["path"], "Real type: " + f["type"], f["path"]))
        if re.search(r"\.(pdf|docx?|xlsx?|jpg|png|txt)\.(exe|scr|bat|sh|js)$", low):
            F.append(finding("high", "DOUBLE_EXT", "امتداد مزدوج مشبوه: %s" % f["path"], "Suspicious double extension: %s" % f["path"], "", f["path"]))
        if base.startswith(".") and f["kind"] in ("script", "exe"):
            F.append(finding("medium", "HIDDEN_EXEC", "ملف مخفي قابل للتنفيذ: %s" % f["path"], "Hidden executable/script: %s" % f["path"], f["type"], f["path"]))
        if re.search(r"(^|/)(tmp|temp|dev/shm|var/tmp)/", f["path"].replace("\\", "/")) and f["kind"] in ("script", "exe"):
            F.append(finding("high", "EXEC_IN_TMP", "تنفيذي/سكربت داخل مجلد مؤقت: %s" % f["path"], "Executable/script in a temp folder: %s" % f["path"], f["type"], f["path"]))
        if f["mode"] and int(f["mode"], 8) & 0o4000:
            F.append(finding("high", "SETUID", "ملف SUID: %s" % f["path"], "SUID file: %s" % f["path"], f["mode"], f["path"]))
        if f["mtime"] and parse_iso(f["mtime"]) > now + dt.timedelta(days=1):
            F.append(finding("medium", "FUTURE_TS", "تاريخ تعديل في المستقبل (احتمال تلاعب): %s" % f["path"], "Modification time in the future (possible tampering): %s" % f["path"], f["mtime"], f["path"]))
        meta = f.get("meta") or {}
        if "GPS" in meta:
            F.append(finding("info", "EXIF_GPS", "صورة تحتوي موقع GPS: %s" % f["path"], "Image contains GPS location: %s" % f["path"], meta["GPS"], f["path"]))
        # steganography / appended payload hints
        if f.get("trailing_bytes"):
            F.append(finding("medium", "STEG_APPEND", "بيانات مُلحقة بعد نهاية الصورة (اشتباه إخفاء): %s" % f["path"],
                             "Data appended after the image end (steganography hint): %s" % f["path"],
                             "%d trailing bytes after the official end marker" % f["trailing_bytes"], f["path"]))
        ent = f.get("entropy")
        if ent is not None and f["kind"] in ("image", "doc") and f["size"] > 50 * 1024 and ent > 7.2:
            F.append(finding("low", "STEG_ENTROPY", "إنتروبيا عالية بشكل غير معتاد (%s): %s" % (ent, f["path"]),
                             "Unusually high entropy (%s): %s" % (ent, f["path"]),
                             "Compressed/encrypted content inside a document/image; review manually", f["path"]))
        # suspicious strings inside executables and scripts
        susp = (f.get("iocs") or {}).get("suspicious") or []
        if susp:
            sev = "high" if f["kind"] == "exe" else "medium"
            F.append(finding(sev, "SUSP_STRINGS", "سلاسل مشبوهة داخل %s: %s" % (f["type"], f["path"]),
                             "Suspicious strings inside %s: %s" % (f["type"], f["path"]),
                             " | ".join(susp[:4]), f["path"]))
    # --- timeline analysis: activity bursts and night activity
    hours = Counter(t["ts"][:13] for t in events if t.get("ts"))
    for hour, n in hours.most_common(5):
        if n >= 50:
            F.append(finding("medium", "ACTIVITY_BURST", "انفجار نشاط (%d حدث) في الساعة %s:00" % (n, hour),
                             "Activity burst (%d events) at %s:00" % (n, hour),
                             "A single hour holds an abnormal share of the log; review it closely", hour))
    night = [e for e in events if e.get("ts") and 0 <= int(e["ts"][11:13]) < 5 and e["source"] in ("auth", "web")]
    if len(night) >= 5:
        ips = Counter(e["ip"] for e in night if e.get("ip")).most_common(3)
        F.append(finding("low", "NIGHT_ACTIVITY", "نشاط ليلي غير معتاد (%d حدث بين 12 و 5 الفجر)" % len(night),
                         "Unusual night activity (%d events between 00:00 and 05:00)" % len(night),
                         "Top sources: " + ", ".join("%s x%d" % x for x in ips)))
    # duplicates by hash
    by = defaultdict(list)
    for f in files:
        if f["sha256"] and f["size"] > 0: by[f["sha256"]].append(f["path"])
    for h, ps in by.items():
        if len(ps) > 1:
            F.append(finding("info", "DUPLICATE", "ملفات مكررة (نفس الهاش): %s" % ", ".join(ps), "Duplicate files (same hash): %s" % ", ".join(ps), h[:16], ps[0]))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    F.sort(key=lambda x: order[x["severity"]])
    return F

def build_timeline(files, events):
    tl = []
    for f in files:
        for key, label in (("mtime", "FILE_MODIFIED"), ("ctime", "FILE_CHANGED"), ("atime", "FILE_ACCESSED")):
            if f[key]:
                tl.append({"ts": f[key], "source": "file", "code": label, "text": f["path"], "ip": "", "user": ""})
        for k in ("DateTimeOriginal", "DateTime", "Created", "Modified"):
            v = (f.get("meta") or {}).get(k)
            if v:
                v2 = v.replace(":", "-", 2).replace("T", " ").rstrip("Z")[:19] if re.match(r"\d{4}[:\-]", v) else None
                if v2 and re.match(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$", v2):
                    tl.append({"ts": v2, "source": "metadata", "code": "EMBEDDED_" + k.upper(), "text": "%s (%s)" % (f["path"], k), "ip": "", "user": ""})
    for e in events:
        tl.append({"ts": e["ts"], "source": e["source"], "code": e["code"], "text": e["text"], "ip": e.get("ip", ""), "user": e.get("user", "")})
    tl.sort(key=lambda x: (x["ts"], x["source"]))
    # collapse the 3 file timestamps when identical for the same file/code family
    return tl

# ---------------------------------------------------------------- report
SEV_LABEL = {"critical": ("حرج", "Critical"), "high": ("عالي", "High"), "medium": ("متوسط", "Medium"), "low": ("منخفض", "Low"), "info": ("معلومة", "Info")}

def bi(ar, en):
    return '<span class="ar">%s</span><span class="en">%s</span>' % (html.escape(ar), html.escape(en))

def render_html(case):
    e = html.escape
    S = case["summary"]
    sev_cards = "".join('<div class="card sev-%s"><b>%d</b><small>%s</small></div>' % (k, S["by_severity"].get(k, 0), bi(*SEV_LABEL[k])) for k in ("critical", "high", "medium", "low", "info"))
    frows = "".join('<tr class="sev-%s"><td><span class="badge b-%s">%s</span></td><td>%s<div class="sub">%s</div></td><td class="mono">%s</td></tr>' % (
        f["severity"], f["severity"], bi(*SEV_LABEL[f["severity"]]), bi(f["ar"], f["en"]), e(f["detail"]), e(f["ref"])) for f in case["findings"]) or '<tr><td colspan="3">%s</td></tr>' % bi("لا توجد نتائج مشبوهة", "No suspicious findings")
    trows = "".join('<tr data-src="%s"><td class="mono nowrap">%s</td><td><span class="tag t-%s">%s</span></td><td class="mono">%s</td><td>%s</td></tr>' % (
        t["source"], e(t["ts"]), e(t["source"]), e(t["source"]), e(t["code"]), e(t["text"])) for t in case["timeline"])
    firows = ""
    for f in case["files"]:
        m = "; ".join("%s=%s" % (k, v) for k, v in (f.get("meta") or {}).items())
        firows += '<tr><td class="mono">%s</td><td>%s</td><td class="num">%d</td><td class="mono nowrap">%s</td><td class="mono hash">%s</td><td class="sub">%s</td></tr>' % (
            e(f["path"]), e(f["type"]), f["size"], e(f["mtime"]), e(f["sha256"]), e(m))
    srcs = sorted({t["source"] for t in case["timeline"]})
    chips = "".join('<button class="chip on" data-src="%s">%s</button>' % (e(s), e(s)) for s in srcs)
    iocrows = "".join('<tr><td><span class="tag">%s</span></td><td class="mono">%s</td><td class="mono sub">%s</td></tr>' % (
        e(x["type"]), e(x["value"]), e(x["source"])) for x in case.get("iocs", []))
    brows = ""
    for b in case.get("browsers", []):
        urls = "".join('<li class="mono sub">%s</li>' % e(u) for u in b.get("top_urls", [])[:10])
        brows += '<div class="card"><b>%s</b> <span class="sub mono">%s</span><div class="sub">%s: %d · %s: %d · %s: %d</div><ol style="margin:6px 0">%s</ol></div>' % (
            e(b.get("profile") or "?"), e(b.get("path", "")),
            bi("زيارات", "visits"), b.get("visits", 0), bi("تنزيلات", "downloads"), b.get("downloads", 0),
            bi("عمليات بحث", "searches"), b.get("searches", 0), urls)
    ioc_sec = ('<h2>%s</h2><div class="wrap"><table><tr><th>%s</th><th>%s</th><th>%s</th></tr>%s</table></div>' % (
        bi("مؤشرات الاختراق المستخرجة (IOCs)", "Extracted indicators of compromise (IOCs)"),
        bi("النوع", "Type"), bi("القيمة", "Value"), bi("المصدر", "Found in"), iocrows)) if iocrows else ""
    br_sec = ('<h2>%s</h2>%s' % (bi("آثار المتصفح", "Browser artifacts"), brows)) if brows else ""
    c = case["case"]
    return """<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Forensic Investigator - %(id)s</title><style>
:root{--bg:#f6f8fc;--card:#fff;--ink:#1b2437;--mut:#6b7690;--line:#e3e8f2;--acc:#2f6bff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.6 "Segoe UI",Tahoma,"Noto Sans Arabic",system-ui,sans-serif}
html[lang=ar] .en{display:none}html[lang=en] .ar{display:none}
header{background:linear-gradient(135deg,#2f6bff,#6a8dff);color:#fff;padding:28px 6vw}
header h1{margin:0 0 4px;font-size:26px}header p{margin:0;opacity:.9}
.top{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
#lang{background:#fff;color:var(--acc);border:0;border-radius:999px;padding:7px 18px;font-weight:700;cursor:pointer}
main{padding:22px 6vw 60px;max-width:1300px;margin:auto}
h2{margin:34px 0 12px;font-size:19px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:14px 16px;box-shadow:0 1px 3px rgba(20,30,60,.04)}
.card b{display:block;font-size:26px}.card small{color:var(--mut)}
.sev-critical b{color:#c0152f}.sev-high b{color:#e0561b}.sev-medium b{color:#c98a00}.sev-low b{color:#2f6bff}.sev-info b{color:#6b7690}
.case{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:14px 18px;display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:6px 24px}
.case div{display:flex;gap:8px}.case span.k{color:var(--mut);min-width:110px}
table{width:100%%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:14px;overflow:hidden;font-size:13.5px}
th,td{padding:9px 12px;border-bottom:1px solid var(--line);vertical-align:top;text-align:start}th{background:#eef2fb;color:#44506b;position:sticky;top:0}
.wrap{max-height:520px;overflow:auto;border-radius:14px;border:1px solid var(--line)}.wrap table{border:0}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:12.5px;word-break:break-all}.nowrap{white-space:nowrap}.hash{max-width:260px}.num{text-align:end}
.sub{color:var(--mut);font-size:12.5px;word-break:break-word}
.badge{padding:2px 10px;border-radius:999px;font-size:12px;font-weight:700;color:#fff;white-space:nowrap}
.b-critical{background:#c0152f}.b-high{background:#e0561b}.b-medium{background:#d9a100}.b-low{background:#2f6bff}.b-info{background:#8892aa}
.tag{padding:1px 8px;border-radius:6px;background:#eef2fb;font-size:12px}.t-auth{background:#ffe9e0}.t-web{background:#e6f0ff}.t-file{background:#eaf7ee}.t-metadata{background:#f3e8ff}
.tools{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;align-items:center}
input[type=search]{padding:8px 14px;border:1px solid var(--line);border-radius:999px;min-width:240px;font:inherit}
.chip{border:1px solid var(--line);background:#fff;border-radius:999px;padding:5px 14px;cursor:pointer;color:var(--mut)}.chip.on{background:var(--acc);color:#fff;border-color:var(--acc)}
footer{color:var(--mut);font-size:12.5px;margin-top:40px;text-align:center}
@media print{header button,.tools{display:none}.wrap{max-height:none}}
</style></head><body>
<header><div class="top"><div><h1>%(t_title)s</h1><p>%(t_sub)s</p></div><button id="lang">English</button></div></header>
<main>
<h2>%(h_case)s</h2><div class="case">
<div><span class="k">%(k_id)s</span><b>%(id)s</b></div><div><span class="k">%(k_inv)s</span><b>%(inv)s</b></div>
<div><span class="k">%(k_gen)s</span><b>%(gen)s UTC</b></div><div><span class="k">%(k_root)s</span><b class="mono">%(root)s</b></div>
<div><span class="k">%(k_tool)s</span><b>Forensic Investigator v%(ver)s</b></div><div><span class="k">%(k_ev)s</span><b class="mono">%(evh)s</b></div></div>
<h2>%(h_sum)s</h2><div class="grid">%(sev_cards)s
<div class="card"><b>%(nfiles)d</b><small>%(l_files)s</small></div><div class="card"><b>%(nev)d</b><small>%(l_events)s</small></div><div class="card"><b>%(ntl)d</b><small>%(l_tl)s</small></div></div>
<h2>%(h_find)s</h2><div class="wrap"><table><tr><th>%(c_sev)s</th><th>%(c_find)s</th><th>%(c_ref)s</th></tr>%(frows)s</table></div>
%(ioc_sec)s
<h2>%(h_tl)s</h2><div class="tools"><input type="search" id="q" placeholder="%(ph)s">%(chips)s</div>
<div class="wrap"><table id="tl"><tr><th>%(c_time)s</th><th>%(c_src)s</th><th>%(c_code)s</th><th>%(c_desc)s</th></tr>%(trows)s</table></div>
<h2>%(h_files)s</h2><div class="wrap"><table><tr><th>%(c_path)s</th><th>%(c_type)s</th><th>%(c_size)s</th><th>%(c_mod)s</th><th>SHA-256</th><th>%(c_meta)s</th></tr>%(firows)s</table></div>
%(br_sec)s
<footer>%(foot)s</footer></main>
<script>
const L=document.documentElement;document.getElementById('lang').onclick=function(){const en=L.lang==='ar';L.lang=en?'en':'ar';L.dir=en?'ltr':'rtl';this.textContent=en?'العربية':'English'};
const q=document.getElementById('q'),chips=[...document.querySelectorAll('.chip')];
function f(){const s=q.value.toLowerCase(),on=new Set(chips.filter(c=>c.classList.contains('on')).map(c=>c.dataset.src));
document.querySelectorAll('#tl tr[data-src]').forEach(r=>{r.style.display=(on.has(r.dataset.src)&&r.textContent.toLowerCase().includes(s))?'':'none'})}
q.oninput=f;chips.forEach(c=>c.onclick=()=>{c.classList.toggle('on');f()});
</script></body></html>""" % dict(
        id=e(c["id"]), inv=e(c["investigator"]), gen=e(c["generated"]), root=e(c["root"]), ver=__version__, evh=e(c["evidence_hash"][:32] + "…"),
        t_title=bi("تقرير التحقيق الجنائي الرقمي", "Digital Forensics Investigation Report"),
        t_sub=bi("تحليل السجلات وبيانات الملفات وبناء الخط الزمني", "Log analysis, file metadata and event timeline"),
        h_case=bi("بيانات القضية", "Case information"), k_id=bi("رقم القضية", "Case ID"), k_inv=bi("المحقق", "Investigator"),
        k_gen=bi("وقت التقرير", "Generated"), k_root=bi("مجلد الأدلة", "Evidence root"), k_tool=bi("الأداة", "Tool"), k_ev=bi("بصمة الأدلة", "Evidence fingerprint"),
        h_sum=bi("الملخص", "Summary"), sev_cards=sev_cards, nfiles=S["files"], nev=S["events"], ntl=S["timeline"],
        l_files=bi("ملفات تم فحصها", "Files examined"), l_events=bi("أحداث من السجلات", "Log events"), l_tl=bi("عناصر الخط الزمني", "Timeline entries"),
        h_find=bi("النتائج والمؤشرات", "Findings and indicators"), c_sev=bi("الخطورة", "Severity"), c_find=bi("النتيجة", "Finding"), c_ref=bi("المرجع", "Reference"),
        frows=frows, h_tl=bi("الخط الزمني للأحداث", "Event timeline"), ph="Search / بحث…", chips=chips, trows=trows,
        c_time=bi("الوقت (UTC)", "Time (UTC)"), c_src=bi("المصدر", "Source"), c_code=bi("النوع", "Type"), c_desc=bi("الوصف", "Description"),
        h_files=bi("جرد الملفات والبيانات الوصفية", "File inventory and metadata"), c_path=bi("المسار", "Path"), c_type=bi("النوع الحقيقي", "Real type"),
        c_size=bi("الحجم", "Size"), c_mod=bi("آخر تعديل", "Modified"), c_meta=bi("بيانات وصفية", "Metadata"), firows=firows,
        ioc_sec=ioc_sec, br_sec=br_sec,
        foot=bi("أُنشئ بواسطة Forensic Investigator. الأداة للقراءة فقط ولا تعدل الأدلة. استخدمها فقط على أدلة مصرّح لك بفحصها.",
                "Generated by Forensic Investigator. Read-only: the evidence is never modified. Use only on evidence you are authorized to examine."))

def verify_manifest(files, manifest_path):
    """Compare current evidence against a previous hashes.csv (integrity / chain of custody)."""
    old = {}
    with open(manifest_path, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f): old[r["path"]] = r["sha256"]
    cur = {x["path"]: x["sha256"] for x in files}
    return {"modified": sorted(p for p in cur if p in old and cur[p] != old[p]),
            "added": sorted(set(cur) - set(old)), "removed": sorted(set(old) - set(cur)),
            "unchanged": sum(1 for p in cur if p in old and cur[p] == old[p])}

# ---------------------------------------------------------------- main
def investigate(root, case_id="CASE-001", investigator="Analyst", year=None):
    root = os.path.abspath(root)
    if not os.path.isdir(root): raise SystemExit("Evidence folder not found: %s" % root)
    files = scan_files(root)
    events = []
    for f in files:
        if f["kind"] in ("text",) or f["path"].endswith((".log", ".txt")) or "log" in f["path"].lower():
            if f["kind"] == "text" and f["size"] < 200 * 1024 * 1024:
                p = os.path.join(root, f["path"])
                y = year or dt.datetime.fromtimestamp(os.stat(p).st_mtime, UTC).year
                events += detect_and_parse(p, y)
    # browser history artifacts (Chrome History / Firefox places.sqlite), read-only
    browsers = []
    for f in files:
        base = os.path.basename(f["path"]).lower()
        if base in ("history", "places.sqlite"):
            bev, summ = parse_browser_db(os.path.join(root, f["path"]))
            if summ.get("profile"):
                summ["path"] = f["path"]
                browsers.append(summ)
                events += bev
    events = [e for e in events if e.get("ts")] + [e for e in events if not e.get("ts")]
    events.sort(key=lambda x: x["ts"])
    findings = analyse(files, events)
    timeline = build_timeline(files, events)
    # aggregate IOCs across all files
    iocs = []
    for f in files:
        io = f.get("iocs") or {}
        for typ, key in (("ip", "ips"), ("url", "urls"), ("email", "emails")):
            for v in io.get(key) or []:
                iocs.append({"type": typ, "value": v, "source": f["path"]})
    seen = set(); dedup = []
    for x in iocs:
        k = (x["type"], x["value"])
        if k not in seen:
            seen.add(k); dedup.append(x)
    ev_hash = hashlib.sha256("".join(sorted(f["sha256"] for f in files)).encode()).hexdigest()
    return {"case": {"id": case_id, "investigator": investigator, "generated": dt.datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S"),
                     "root": root, "evidence_hash": ev_hash, "tool_version": __version__},
            "summary": {"files": len(files), "events": len(events), "timeline": len(timeline), "findings": len(findings),
                        "iocs": len(dedup), "browsers": len(browsers),
                        "by_severity": dict(Counter(f["severity"] for f in findings))},
            "findings": findings, "timeline": timeline, "files": files,
            "iocs": dedup[:500], "browsers": browsers}

def main(argv=None):
    ap = argparse.ArgumentParser(description="Forensic Investigator: analyze an evidence folder (read-only) and generate an investigation report.")
    ap.add_argument("evidence", nargs="?", help="evidence folder (logs + files) / مجلد الأدلة")
    ap.add_argument("-o", "--out", default="report", help="output folder (must NOT be inside the evidence folder)")
    ap.add_argument("--app", action="store_true", help="open the web app in your browser (default when no folder is given)")
    ap.add_argument("--case", default="CASE-001"); ap.add_argument("--investigator", default="Analyst")
    ap.add_argument("--year", type=int, help="year for syslog lines (they carry none); default = file modified year")
    ap.add_argument("--verify", metavar="HASHES_CSV", help="compare evidence against an earlier hashes.csv (integrity check)")
    ap.add_argument("--version", action="version", version=__version__)
    a = ap.parse_args(argv)
    if a.app or not a.evidence:
        run_app()
        return 0
    ev = os.path.abspath(a.evidence); out = os.path.abspath(a.out)
    if out == ev or out.startswith(ev + os.sep):
        raise SystemExit("Refusing to write the report inside the evidence folder (read-only rule). Choose another --out.")
    case = investigate(ev, a.case, a.investigator, a.year)
    if a.verify:
        v = verify_manifest(case["files"], a.verify)
        case["integrity"] = v
        for p in v["modified"]: case["findings"].insert(0, finding("critical", "INTEGRITY_MODIFIED", "الدليل تغيّر منذ التجميع: %s" % p, "Evidence changed since acquisition: %s" % p, "", p))
        for p in v["added"]: case["findings"].insert(0, finding("high", "INTEGRITY_ADDED", "ملف جديد لم يكن في المانيفست: %s" % p, "File not in manifest: %s" % p, "", p))
        for p in v["removed"]: case["findings"].insert(0, finding("high", "INTEGRITY_REMOVED", "ملف محذوف عن المانيفست: %s" % p, "File missing vs manifest: %s" % p, "", p))
        case["summary"]["findings"] = len(case["findings"]); case["summary"]["by_severity"] = dict(Counter(f["severity"] for f in case["findings"]))
        print("Integrity: %d modified, %d added, %d removed, %d unchanged" % (len(v["modified"]), len(v["added"]), len(v["removed"]), v["unchanged"]))
    write_report_files(case, out)
    s = case["summary"]
    print("Files: %d | Log events: %d | Timeline: %d | Findings: %d %s" % (s["files"], s["events"], s["timeline"], s["findings"], s["by_severity"]))
    print("Report: " + os.path.join(out, "report.html"))
    return 0



# ---------------------------------------------------------------------------
# App mode (double-click): local web UI
# ---------------------------------------------------------------------------
APP_PAGE = r"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Forensic Investigator - أداة التحقيق الجنائي</title>
<style>
  :root { color-scheme: light; }
  * { box-sizing: border-box; }
  body { margin:0; font-family:"Segoe UI", Tahoma, Roboto, Arial, sans-serif; background:#f6f8fa; color:#202124; min-height:100vh; }
  .wrap { max-width:860px; margin:0 auto; padding:20px 16px 60px; }
  .topbar { display:flex; align-items:center; justify-content:space-between; margin-bottom:18px; }
  .brand { display:flex; align-items:center; gap:10px; }
  .logo { width:40px; height:40px; border-radius:12px; background:#2f6bff; color:#fff; display:flex; align-items:center; justify-content:center; font-weight:800; font-size:15px; }
  h1 { font-size:20px; margin:0; color:#2f6bff; }
  .sub { color:#5f6368; font-size:13px; margin-top:2px; }
  .lang { border:1px solid #dadce0; background:#fff; color:#2f6bff; border-radius:999px; padding:7px 16px; font-size:13px; cursor:pointer; font-family:inherit; }
  .card { background:#fff; border:1px solid #e0e3e7; border-radius:16px; padding:20px; margin-bottom:16px; }
  .legal { background:#fef7e0; border:1px solid #f9e3a1; border-radius:12px; padding:12px 14px; font-size:13px; color:#795100; margin-bottom:14px; line-height:1.7; }
  label.f { display:block; font-size:13px; font-weight:600; color:#3c4043; margin:12px 0 6px; }
  input[type=text] { width:100%; padding:11px 14px; border:1px solid #dadce0; border-radius:10px; font-size:15px; font-family:inherit; background:#fff; color:#202124; }
  input[type=text]:focus { outline:2px solid #a8c7fa; border-color:#2f6bff; }
  .path { direction:ltr; text-align:left; }
  .hint { font-size:12px; color:#80868b; margin-top:5px; }
  .row { display:flex; gap:12px; flex-wrap:wrap; }
  .row > div { flex:1; min-width:180px; }
  .scanbtn { width:100%; margin-top:18px; padding:14px; font-size:17px; font-weight:700; border:0; border-radius:12px; background:#2f6bff; color:#fff; cursor:pointer; font-family:inherit; }
  .scanbtn:disabled { background:#b3c7e8; cursor:not-allowed; }
  .demobtn { width:100%; margin-top:10px; padding:11px; font-size:14px; font-weight:600; border:1px solid #2f6bff; border-radius:12px; background:#fff; color:#2f6bff; cursor:pointer; font-family:inherit; }
  .demobtn:disabled { opacity:.5; cursor:not-allowed; }
  .progress-wrap { display:none; }
  .status { font-size:14px; color:#3c4043; display:flex; align-items:center; gap:10px; }
  .spinner { width:18px; height:18px; border:3px solid #d2e3fc; border-top-color:#2f6bff; border-radius:50%; animation:spin 1s linear infinite; flex:none; }
  @keyframes spin { to { transform:rotate(360deg); } }
  .log { margin-top:12px; background:#0f1622; color:#c8e1c8; font-family:ui-monospace,Consolas,monospace; font-size:12px; border-radius:10px; padding:12px; max-height:200px; overflow:auto; direction:ltr; text-align:left; white-space:pre-wrap; }
  .results { display:none; }
  .cards { display:flex; flex-wrap:wrap; gap:10px; margin-bottom:16px; }
  .stat { background:#fff; border:1px solid #e0e3e7; border-radius:12px; padding:12px 18px; min-width:110px; flex:1; text-align:center; }
  .stat .num { font-size:26px; font-weight:700; color:#2f6bff; }
  .stat .lbl { font-size:11px; color:#5f6368; margin-top:2px; }
  .dl { display:flex; gap:10px; flex-wrap:wrap; margin-top:4px; }
  .dl a { flex:1; text-align:center; text-decoration:none; border:1px solid #2f6bff; color:#2f6bff; background:#fff; padding:11px; border-radius:10px; font-size:14px; font-weight:600; min-width:140px; }
  .dl .primary { background:#2f6bff; color:#fff; }
  .err { background:#fce8e6; color:#a50e0e; border-radius:12px; padding:12px 14px; font-size:14px; display:none; margin-bottom:14px; direction:ltr; }
  footer { text-align:center; color:#9aa0a6; font-size:12px; margin-top:30px; }
</style>
</head>
<body>
<div class="wrap">
  <div class="topbar">
    <div class="brand">
      <div class="logo">FI</div>
      <div>
        <h1>Forensic Investigator</h1>
        <div class="sub" data-ar="أداة التحقيق الجنائي - قراءة فقط، لا تعدّل الأدلة" data-en="Digital forensics triage - read-only, evidence is never modified">أداة التحقيق الجنائي - قراءة فقط، لا تعدّل الأدلة</div>
      </div>
    </div>
    <button class="lang" id="langBtn">English</button>
  </div>

  <div class="card">
    <div class="legal" data-ar="افحص فقط أدلة مصرّح لك بفحصها. الأداة للقراءة فقط: لا تكتب أي شيء داخل مجلد الأدلة إطلاقًا، والتقرير يُحفظ في مجلد مؤقت منفصل."
         data-en="Examine only evidence you are authorized to examine. The tool is read-only: it never writes inside the evidence folder; reports go to a separate temporary folder.">
      افحص فقط أدلة مصرّح لك بفحصها. الأداة للقراءة فقط: لا تكتب أي شيء داخل مجلد الأدلة إطلاقًا، والتقرير يُحفظ في مجلد مؤقت منفصل.
    </div>
    <label class="f" data-ar="مسار مجلد الأدلة" data-en="Evidence folder path">مسار مجلد الأدلة</label>
    <input type="text" id="evidence" class="path" placeholder="/home/kali/evidence/case-001">
    <div class="hint" data-ar="مجلد فيه السجلات والملفات المضبوطة (انسخها من النظام المصاب أولًا). أو استخدم الزر التجريبي بالأسفل." data-en="A folder with the seized logs and files (copied from the affected system first). Or use the demo button below.">مجلد فيه السجلات والملفات المضبوطة (انسخها من النظام المصاب أولًا). أو استخدم الزر التجريبي بالأسفل.</div>
    <div class="row">
      <div>
        <label class="f" data-ar="رقم القضية (اختياري)" data-en="Case ID (optional)">رقم القضية (اختياري)</label>
        <input type="text" id="case_id" class="path" placeholder="CASE-001">
      </div>
      <div>
        <label class="f" data-ar="اسم المحقق (اختياري)" data-en="Investigator name (optional)">اسم المحقق (اختياري)</label>
        <input type="text" id="investigator" class="path" placeholder="Mina">
      </div>
    </div>
    <button class="scanbtn" id="go" data-ar="حقّق" data-en="Investigate">حقّق</button>
    <button class="demobtn" id="demo" data-ar="أنشئ بيانات تجريبية وهمية وحقّق فيها (للتجربة)" data-en="Generate fake demo evidence and investigate it (for practice)">أنشئ بيانات تجريبية وهمية وحقّق فيها (للتجربة)</button>
  </div>

  <div class="err" id="err"></div>

  <div class="card progress-wrap" id="prog">
    <div class="status"><div class="spinner"></div><span data-ar="جاري التحليل…" data-en="Analyzing…">جاري التحليل…</span></div>
    <div class="log" id="log"></div>
  </div>

  <div class="card results" id="res">
    <div class="cards">
      <div class="stat"><div class="num" id="s_files">0</div><div class="lbl" data-ar="ملفات" data-en="Files">ملفات</div></div>
      <div class="stat"><div class="num" id="s_events">0</div><div class="lbl" data-ar="أحداث سجلات" data-en="Log events">أحداث سجلات</div></div>
      <div class="stat"><div class="num" id="s_tl">0</div><div class="lbl" data-ar="عناصر الخط الزمني" data-en="Timeline entries">عناصر الخط الزمني</div></div>
      <div class="stat"><div class="num" id="s_find">0</div><div class="lbl" data-ar="نتائج مشبوهة" data-en="Findings">نتائج مشبوهة</div></div>
    </div>
    <div class="dl">
      <a class="primary" href="/report.html" target="_blank" data-ar="افتح التقرير التفاعلي" data-en="Open the interactive report">افتح التقرير التفاعلي</a>
      <a href="/timeline.csv" data-ar="الخط الزمني CSV" data-en="Timeline CSV">الخط الزمني CSV</a>
      <a href="/hashes.csv" data-ar="بصمات الملفات CSV" data-en="File hashes CSV">بصمات الملفات CSV</a>
      <a href="/report.json" data-ar="البيانات الخام JSON" data-en="Raw JSON">البيانات الخام JSON</a>
    </div>
  </div>

  <footer>Forensic Investigator v__VERSION__ - <span data-ar="للاستخدام المُصرَّح به فقط" data-en="authorized use only">للاستخدام المُصرَّح به فقط</span></footer>
</div>
<script>
const L = document.documentElement;
function setLang(en){
  L.lang = en ? 'en' : 'ar'; L.dir = en ? 'ltr' : 'rtl';
  document.getElementById('langBtn').textContent = en ? 'العربية' : 'English';
  document.querySelectorAll('[data-ar]').forEach(x => { x.textContent = en ? x.dataset.en : x.dataset.ar; });
}
document.getElementById('langBtn').onclick = () => setLang(L.lang === 'ar');
const errBox = document.getElementById('err'), prog = document.getElementById('prog'),
      res = document.getElementById('res'), logBox = document.getElementById('log'),
      goBtn = document.getElementById('go'), demoBtn = document.getElementById('demo');
let timer = null;
function showErr(m){ errBox.textContent = m; errBox.style.display = 'block'; }
async function start(useSample){
  errBox.style.display = 'none'; res.style.display = 'none';
  const body = { evidence: document.getElementById('evidence').value.trim(),
                 use_sample: useSample,
                 case_id: document.getElementById('case_id').value.trim(),
                 investigator: document.getElementById('investigator').value.trim() };
  if (!useSample && !body.evidence) { showErr(L.lang === 'ar' ? 'اكتب مسار مجلد الأدلة أولًا' : 'Enter the evidence folder path first'); return; }
  const r = await fetch('/api/investigate', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body) });
  const j = await r.json();
  if (!r.ok) { showErr(j.error || 'error'); return; }
  goBtn.disabled = true; demoBtn.disabled = true;
  prog.style.display = 'block'; logBox.textContent = '';
  timer = setInterval(poll, 700); poll();
}
async function poll(){
  const j = await (await fetch('/api/status')).json();
  logBox.textContent = (j.log || []).join('\n'); logBox.scrollTop = logBox.scrollHeight;
  if (j.state === 'done') {
    clearInterval(timer); goBtn.disabled = false; demoBtn.disabled = false; prog.style.display = 'none';
    document.getElementById('s_files').textContent = j.summary.files;
    document.getElementById('s_events').textContent = j.summary.events;
    document.getElementById('s_tl').textContent = j.summary.timeline;
    document.getElementById('s_find').textContent = j.summary.findings;
    res.style.display = 'block';
    window.open('/report.html', '_blank');
  } else if (j.state === 'error') {
    clearInterval(timer); goBtn.disabled = false; demoBtn.disabled = false; prog.style.display = 'none';
    showErr(j.error || 'error');
  }
}
goBtn.onclick = () => start(false);
demoBtn.onclick = () => start(true);
</script>
</body>
</html>"""


def write_report_files(case, out):
    """Write report.html / report.json / timeline.csv / hashes.csv into out (never the evidence folder)."""
    os.makedirs(out, exist_ok=True)
    hp = os.path.join(out, "report.html")
    jp = os.path.join(out, "report.json")
    cp = os.path.join(out, "timeline.csv")
    sp = os.path.join(out, "hashes.csv")
    with open(hp, "w", encoding="utf-8") as f: f.write(render_html(case))
    with open(jp, "w", encoding="utf-8") as f: json.dump(case, f, ensure_ascii=False, indent=2)
    with open(cp, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f); w.writerow(["time_utc", "source", "type", "ip", "user", "description"])
        for t in case["timeline"]: w.writerow([t["ts"], t["source"], t["code"], t["ip"], t["user"], t["text"]])
    with open(sp, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f); w.writerow(["path", "size", "md5", "sha1", "sha256"])
        for x in case["files"]: w.writerow([x["path"], x["size"], x["md5"], x["sha1"], x["sha256"]])
    # chain-of-custody record: who/when/what, with the evidence fingerprint
    c = case["case"]
    with open(os.path.join(out, "custody.txt"), "w", encoding="utf-8") as f:
        f.write("CHAIN OF CUSTODY / سجل حيازة الأدلة\n")
        f.write("Case ID: %s\nInvestigator: %s\n" % (c["id"], c["investigator"]))
        f.write("Evidence root: %s\n" % c["root"])
        f.write("Acquired/analyzed (UTC): %s\n" % c["generated"])
        f.write("Tool: Forensic Investigator v%s (read-only)\n" % c["tool_version"])
        f.write("Files examined: %d | Log events: %d | Timeline entries: %d\n" % (
            case["summary"]["files"], case["summary"]["events"], case["summary"]["timeline"]))
        f.write("Evidence fingerprint (SHA-256 over all file hashes):\n%s\n" % c["evidence_hash"])
        f.write("Companion files: report.html, report.json, timeline.csv, hashes.csv\n")
        f.write("Integrity rule: the evidence folder was opened read-only; hashes.csv allows re-verification at any later time.\n")
    return {"html": hp, "json": jp, "csv": cp, "hashes": sp}


def run_app():
    import threading, webbrowser
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    sample_gen = os.path.join(base, "make_sample.py")
    job = {"state": "idle", "log": [], "error": "", "summary": None, "files": {}}
    lock = threading.Lock()

    def log(m):
        with lock:
            job["log"].append(str(m))
            job["log"] = job["log"][-300:]

    def make_sample(dest):
        if not os.path.isfile(sample_gen):
            raise SystemExit("make_sample.py is not bundled with this build.")
        ns = {"__name__": "make_sample"}
        with open(sample_gen, encoding="utf-8") as fh:
            code = fh.read()
        exec(compile(code, sample_gen, "exec"), ns)
        ns["main"](dest)

    def do_investigate(evidence, use_sample, case_id, investigator):
        try:
            if use_sample:
                evidence = os.path.join(tempfile.mkdtemp(prefix="forensics_demo_"), "sample_evidence")
                log("Generating fake demo evidence: " + evidence)
                make_sample(evidence)
            evidence = os.path.abspath(evidence)
            if not os.path.isdir(evidence):
                raise SystemExit("Evidence folder not found: %s" % evidence)
            # read-only rule: the report always goes to a fresh temporary folder,
            # never inside the evidence folder
            out = tempfile.mkdtemp(prefix="forensics_report_")
            log("Analyzing %s ..." % evidence)
            case = investigate(evidence, case_id or "CASE-001", investigator or "Analyst")
            paths = write_report_files(case, out)
            s = case["summary"]
            log("Done: %d files, %d log events, %d timeline entries, %d findings" % (
                s["files"], s["events"], s["timeline"], s["findings"]))
            log("Report folder: " + out)
            with lock:
                job["summary"] = s
                job["files"] = paths
                job["state"] = "done"
        except (SystemExit, Exception) as e:
            with lock:
                job["state"] = "error"
                job["error"] = str(e)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body, ctype="text/html; charset=utf-8"):
            data = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _serve_file(self, key, ctype):
            with lock:
                p = job["files"].get(key)
            if not p or not os.path.isfile(p):
                self._send(404, "no report yet", "text/plain")
                return
            with open(p, "rb") as f:
                self._send(200, f.read(), ctype)

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path == "/" or path.startswith("/index"):
                self._send(200, APP_PAGE.replace("__VERSION__", __version__))
            elif path.startswith("/api/status"):
                with lock:
                    snap = {"state": job["state"], "log": list(job["log"]),
                            "error": job["error"], "summary": job["summary"]}
                self._send(200, json.dumps(snap), "application/json")
            elif path.startswith("/report.html"):
                self._serve_file("html", "text/html; charset=utf-8")
            elif path.startswith("/report.json"):
                self._serve_file("json", "application/json")
            elif path.startswith("/timeline.csv"):
                self._serve_file("csv", "text/csv; charset=utf-8")
            elif path.startswith("/hashes.csv"):
                self._serve_file("hashes", "text/csv; charset=utf-8")
            else:
                self._send(404, "not found", "text/plain")

        def do_POST(self):
            if not self.path.startswith("/api/investigate"):
                self._send(404, "not found", "text/plain")
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length) or b"{}")
            except (ValueError, json.JSONDecodeError):
                self._send(400, json.dumps({"error": "bad request"}), "application/json")
                return
            with lock:
                if job["state"] == "running":
                    self._send(409, json.dumps({"error": "an investigation is already running"}), "application/json")
                    return
                job.update({"state": "running", "log": [], "error": "", "summary": None, "files": {}})
            t = threading.Thread(target=do_investigate, args=(
                str(body.get("evidence") or ""), bool(body.get("use_sample")),
                str(body.get("case_id") or ""), str(body.get("investigator") or "")), daemon=True)
            t.start()
            self._send(200, json.dumps({"ok": True}), "application/json")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    url = "http://127.0.0.1:%d/" % port
    print("Forensic Investigator app is running. Open this page in your browser:")
    print("   " + url)
    print("(close this window to stop it)")
    try:
        webbrowser.open(url)
    except Exception:
        pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    sys.exit(main())
