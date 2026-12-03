# 🔎 Forensic Investigator | محقق الأدلة الرقمية

**AR:** أداة تحقيق جنائي رقمي (Digital Forensics) بلغة Python بدون أي مكتبات خارجية. تحلّل مجلد أدلة (سجلات النظام + ملفات)، تستخرج البيانات الوصفية والهاشات، تبني **خطًا زمنيًا موحّدًا** للأحداث، وتطلع **تقرير تحقيق** احترافي (HTML ثنائي اللغة عربي/English + JSON + CSV).
**EN:** A zero-dependency Python digital-forensics triage tool. It analyses an evidence folder (system/web logs + files), extracts metadata and hashes, builds a **unified event timeline**, and produces a clean **investigation report** (bilingual HTML + JSON + CSV).

![report](screenshots/report-ar.png)
![report-en](screenshots/report-en.png)

---

## 📱 Download the app (double-click) | حمّل الابليكيشن (دبل كليك)

**AR:** من صفحة [Releases](https://github.com/minasar326-rgb/forensics-investigator/releases) حمّل:
- **Windows:** `forensics-investigator-windows.exe` → دبل كليك.
- **Kali / Linux:** `forensics-investigator-linux` ثم `chmod +x forensics-investigator-linux` وشغّله (دبل كليك أو من الترمينال).

يفتح صفحة في المتصفح: اكتب مسار مجلد الأدلة (أو اضغط زر البيانات التجريبية) واضغط **حقّق** — يظهر التقرير التفاعلي في المتصفح، مع ملفات JSON وCSV وملف البصمات. التقرير يُحفظ في مجلد مؤقت منفصل — **الأداة لا تكتب أي شيء داخل مجلد الأدلة إطلاقًا** (قراءة فقط).

**EN:** From [Releases](https://github.com/minasar326-rgb/forensics-investigator/releases) download `forensics-investigator-windows.exe` (Windows, double-click) or `forensics-investigator-linux` (Kali/Linux, `chmod +x` then run). A page opens in your browser: enter the evidence folder path (or use the demo-data button) and click **Investigate** — the interactive report opens in the browser, with JSON/CSV/hash files. Reports go to a separate temporary folder — the tool **never writes inside the evidence folder** (read-only).

---

## ⚖️ Legal & ethics | الجانب القانوني
- **AR:** استخدم الأداة فقط على أدلة مصرّح لك بفحصها (جهازك، أو بتفويض كتابي). الفحص بدون إذن جريمة في أغلب الدول.
- **EN:** Use only on evidence you are authorized to examine. All sample data in this repo is fabricated (documentation-range IPs `203.0.113.x`, fake users, harmless files).

## ✨ Features | المميزات
| Area | What it does |
|---|---|
| **File inventory** | Walks the evidence tree, records size, mode (incl. SUID), mtime/atime/ctime, **MD5 + SHA-1 + SHA-256** in one pass |
| **Real file type** | Detects type by magic bytes (ELF, PE, JPEG, PNG, PDF, ZIP/OOXML, GZIP, SQLite, scripts) not by extension |
| **Metadata** | JPEG **EXIF** (camera, software, dates, **GPS**), PNG text chunks (authoring software/comments), PDF (author/creator/producer/dates), DOCX/XLSX/PPTX (author, last-modified-by, created/modified) |
| **IOC extraction (v1.2.0)** | Pulls public IPs, URLs, emails and suspicious strings (PowerShell `-enc`/`downloadstring`, netcat `-e`, curl\|sh, mimikatz, LOLBins, crypto wallets) out of executables, scripts, documents and databases — aggregated in a deduplicated IOC table with the source file for each |
| **Steganography hints (v1.2.0)** | Data appended after the JPEG/PNG end marker, abnormally high Shannon entropy in images/documents |
| **Browser artifacts (v1.2.0)** | Parses Chrome/Edge/Brave `History` and Firefox `places.sqlite` **read-only** (immutable sqlite): visits, downloads and search terms join the timeline as browser events, with a top-URLs summary per profile |
| **Timeline analysis (v1.2.0)** | On top of the merged UTC timeline: activity-burst detection (abnormal event spikes in one hour) and unusual night activity (00:00–05:00) findings |
| **Log parsing** | Linux `auth.log`/syslog (SSH, sudo, useradd, sessions), Apache/Nginx combined access logs, generic ISO-timestamp logs |
| **Detections** | Brute force, success-after-failures (compromise), new user, risky sudo (`/etc/shadow`, `chmod 777`, curl\|sh…), direct root login, SQLi / path traversal / XSS / scanner UAs / sensitive-path probing / 404 enumeration, executable disguised by extension, double extensions, hidden scripts, executables in `/tmp`, SUID files, future timestamps (tampering), GPS in photos, duplicate files |
| **Timeline** | Merges file timestamps + embedded metadata dates + log events, sorted in UTC; searchable and filterable in the report |
| **Integrity & custody** | Evidence fingerprint (hash of all hashes) + `--verify` against an earlier `hashes.csv` + `custody.txt` chain-of-custody record (case, investigator, UTC time, tool version, evidence fingerprint) |
| **Report** | `report.html` (light UI, Arabic RTL default + English toggle, printable), `report.json`, `timeline.csv`, `hashes.csv`, `custody.txt` |
| **Safety** | Read-only: refuses to write output inside the evidence folder; never follows symlinks; never executes evidence; corrupted files cannot crash a run |

## 🚀 Quick start | تشغيل سريع
```bash
git clone https://github.com/minasar326-rgb/forensics-investigator.git
cd forensics-investigator
python3 make_sample.py sample_evidence          # create the fake incident
python3 forensics.py sample_evidence -o report --case CASE-001 --investigator "Your Name" --year 2026
xdg-open report/report.html                      # Kali / Linux  (Windows: start report\report.html)
```
Needs only **Python 3.8+**. Works on Kali, any Linux, macOS, Windows.

## 🧰 Command reference | كل الأوامر والخيارات
```
python3 forensics.py EVIDENCE_DIR [options]
```
| Option | Meaning | الشرح |
|---|---|---|
| `EVIDENCE_DIR` | Folder with logs and files to analyse | مجلد الأدلة |
| `-o, --out DIR` | Output folder (default `report`). Must be **outside** the evidence | مجلد المخرجات (خارج الأدلة) |
| `--case ID` | Case number printed on the report | رقم القضية |
| `--investigator NAME` | Investigator name | اسم المحقق |
| `--year YYYY` | Year for syslog lines (syslog has no year). Default: file's modified year | سنة السجل |
| `--verify HASHES_CSV` | Compare against a previous `hashes.csv`: modified/added/removed → critical/high findings | فحص سلامة الأدلة |
| `--app` | Open the web app in your browser (also the default when no folder is given) | فتح واجهة الابليكيشن في المتصفح |
| `--version` | Print version | الإصدار |

`python3 make_sample.py [DEST]` creates the demo evidence. Tests: `python3 -m unittest discover -s tests`.

### Outputs | المخرجات
- `report.html` – the investigation report. `report.json` – everything machine-readable. `timeline.csv` – import into Excel/Timesketch. `hashes.csv` – acquisition manifest (keep it; use `--verify` later).

## 🛡️ Permissions & proper acquisition | الصلاحيات والتجميع الصحيح
The tool needs **read access only**. Recommended workflow on Kali:
```bash
# 1. Work on a COPY, never on the original system
sudo cp -a /var/log /cases/c1/evidence/var_log          # logs usually need root to read
sudo chown -R $USER /cases/c1/evidence
# 2. Disk image instead? Mount read-only:
sudo mount -o ro,noload,loop /cases/c1/disk.img /mnt/evidence
# 3. Analyse, then keep the manifest
python3 forensics.py /cases/c1/evidence -o /cases/c1/report --case C1 --investigator "Name"
sha256sum /cases/c1/report/hashes.csv > /cases/c1/report/hashes.csv.sha256
# 4. Later: prove nothing changed
python3 forensics.py /cases/c1/evidence -o /cases/c1/report2 --verify /cases/c1/report/hashes.csv
```
Never run the tool as root unless needed to read the files. Reading a file can update its *access time* on a writable mount: use `ro` mounts or work from a copy to preserve timestamps.

## 🧩 Related Kali tools (pro upgrade path) | أدوات كالي المكمّلة
`exiftool` (full metadata) · `sleuthkit` (`fls`, `mactime`, `icat`) · `autopsy` (GUI disk forensics) · `volatility3` (RAM) · `binwalk`/`foremost`/`photorec` (carving) · `bulk_extractor` · `chkrootkit`/`rkhunter` · `Timesketch` (timeline analysis; import `timeline.csv`). This tool gives fast triage; use those for deep dives.

## ⚠️ Limitations | حدود الأداة
- Triage tool, not a court-certified suite. Findings are **indicators**; verify manually.
- Syslog has no year/timezone: pass `--year`; timestamps are treated as UTC.
- EXIF reader covers common tags (Make, Model, Software, dates, GPS); use `exiftool` for the full set.
- Deleted-file recovery and memory analysis need `sleuthkit`/`volatility3`.

## 📁 Layout
```
forensics.py   main tool          make_sample.py  fake-incident generator
tests/         unit tests         sample_report/  example output (open report.html)
```

## 📜 License
MIT © 2026 Mina Sareany
