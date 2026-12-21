# ⚔ AnarkisHunter — Web Penetration Testing Framework

[![Python 3.11+](https://img.shields.io/badge/Python-3.11+-blue.svg)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Kali%20%7C%20Ubuntu%20%7C%20WSL2%20%7C%20macOS-green.svg)]()

> **⚠ LEGAL DISCLAIMER:** This tool is for **authorized penetration testing ONLY**. Use only on systems you have explicit written permission to test. Unauthorized use is illegal.

---

## 📋 Overview

**AnarkisHunter** is a professional-grade, modular web penetration testing CLI framework built in Python 3.11+. Inspired by tools like SQLMap, Nikto, and Gobuster — designed for academic cybersecurity research and controlled lab testing.

### Key Features

- 🤖 **Auto-Exploit Engine (`--auto` / `--full`)** — crawl target, temukan semua URL ber-parameter & form POST, cari parameter tersembunyi (JS bundle, robots.txt, sitemap.xml, komentar HTML, tebakan wordlist), uji semuanya otomatis, lalu **auto-chain** (SQLi → dump data, LFI → baca file, Cmdi → `id`, SSTI → RCE, SSRF → metadata cloud)
- 🎯 **CLI v4.0 yang ramah** — target posisional (`python webpentest.py pnc.ac.id --recon`), `-u/--url` tetap kompatibel, skema otomatis (`https://` lalu fallback `http://`), `--profile quick|full|stealth|bughunt`, `--exploit` tanpa nilai = smart-all, `--postexploit` tanpa nilai = semua modul
- 🔐 **Session & Auth** — `--cookie-file` (Netscape/header/JSON), `--header`, `--bearer`, `--csrf`, auto re-login saat sesi kedaluwarsa
- 🧩 **Discovery cerdas** — Param Hunter (+ inline `<script>`), rendering SPA/JS via Playwright (`--headless`, opsional), DOM XSS statis, konfirmasi XSS di browser asli (`--browser-xss`), JSON API body probing, multipart form probing, wordlist parameter 500+ nama (`--param-wordlist`)
- 🔗 **Auto-chain lebih dalam** — SQLi (UNION + **time-based blind extraction**), LFI, Cmdi, SSTI, SSRF (AWS/GCP/Azure/DigitalOcean/Alibaba metadata + header), Open Redirect → **OAuth `redirect_uri`**, Reflected XSS → payload exfil cookie/sesi
- 📡 **Real Out-of-Band (OOB)** — `--oob-url` (webhook.site / server callback sendiri) atau `--oob` (interact.sh)
- 🧬 **Multi-target & regression** — target dari `targets.txt` (**berurutan atau `--parallel N`** + ringkasan agregat), `--diff laporan_lama.json`, `--resume` (termasuk fase auto & exploit)
- 🌐 **Proxy & stealth** — rotasi proxy via `--proxy-file`, jitter acak `--jitter`, rate limit adaptif `--rps`
- 🧱 **Extensible** — plugin drop-in di `modules/plugins/*.py` dan template YAML
- 🔍 **13 Recon modules** — WHOIS, DNS, SSL, subdomain enum, tech detect, wayback, JS analysis
- 🔭 **13 Scanner modules** — Port scan, dir bruteforce (dengan kalibrasi soft-404), admin panel, CORS, WAF, Git exposure
- 🛡 **21 Vulnerability modules** — SQLi, XSS, LFI, RFI, SSTI, XXE, SSRF, CSRF, JWT, IDOR, upload
- 💉 **15 Exploit modules** — Full exploitation with data extraction (UNION + marker) and RCE testing; IDOR dua akun (`--cookies-a`/`--cookies-b`)
- 🔓 **6 Post-exploitation modules** — Privilege escalation, lateral movement, data exfil, persistence
- 🎯 **Low false-positive** — baseline + differential verification (SSRF control URL, SQLi timing nyata, XSS context-aware, soft-404 calibration)
- 📊 **Multi-format reports** — HTML (ter-escape aman), JSON, JSONL, SARIF (CI/GitHub Code Scanning), TXT, Markdown, PDF — tiap temuan dilengkapi perintah `curl` untuk reproduksi
- ⚡ **Performa** — response cache per-scan, `--rps` + adaptive slowdown otomatis saat 429/503, `--quiet` / `--no-color`, exit code CI (0 = aman, 1 = ada temuan, 2 = error argumen)
- 📄 **Template engine (YAML)** — Nuclei-style, mendukung matcher `header`, `negate`, `part`
- 🔐 **Proxy support** — Burp Suite, OWASP ZAP, SOCKS5, Tor

---

## 🚀 Installation

### Linux / macOS / WSL2
```bash
git clone https://github.com/YarouAnarkis/AnarkisHunter
cd AnarkisHunter
chmod +x install.sh && ./install.sh
source .venv/bin/activate
```

### Windows
```cmd
git clone https://github.com/YarouAnarkis/AnarkisHunter
cd AnarkisHunter
install.bat
.venv\Scripts\activate
```

### Manual
```bash
pip install -r requirements.txt
```

---

## 📖 Usage

### Quick Start (v4.0)

```bash
# 🎯 Target posisional — tanpa -u, skema otomatis (https → fallback http)
python webpentest.py pnc.ac.id --recon              # recon semua modul (termasuk subdomain)
python webpentest.py pnc.ac.id --recon --no-subdomain

# 🤖 AUTO-EXPLOIT: discovery (crawl + JS/robots/sitemap/komentar + tebak param)
#    → injection testing → auto-chain (dump data / baca file / RCE / metadata)
python webpentest.py pnc.ac.id --auto

# 🔥 FULL POWER: --all + --auto + auto-chain
python webpentest.py pnc.ac.id --full

# 💉 Exploit
python webpentest.py pnc.ac.id --exploit                 # smart-all: hanya modul yang applicable, sisanya di-skip dengan alasan
python webpentest.py pnc.ac.id --exploit sqli,xss       # daftar modul tertentu
python webpentest.py pnc.ac.id --full-exploit           # paksa SEMUA 15 modul exploit (shortcut --exploit all + --force-exploit)
python webpentest.py "http://target.local/page.php?id=1" --exploit sqli --dump-db
python webpentest.py "http://target.local/page?file=home" --exploit lfi --param file

# 🔓 Post-exploit: tanpa nilai = semua 6 modul (butuh sesi/cookie)
python webpentest.py pnc.ac.id --postexploit --cookies "session=abc123"
python webpentest.py pnc.ac.id --postexploit privesc exfil --cookies "session=abc123"

# 🎚 Profile siap pakai
python webpentest.py pnc.ac.id --profile quick      # auto cepat (tanpa time-based, crawl 15 halaman)
python webpentest.py pnc.ac.id --profile full       # --all + --auto
python webpentest.py pnc.ac.id --profile stealth    # auto + stealth medium
python webpentest.py pnc.ac.id --profile bughunt    # --all + --auto + stealth low + templates/
```

### Session, Auth & Kecepatan

```bash
# Sesi login (cookie file Netscape cookies.txt / header "a=b; c=d" / JSON)
python webpentest.py pnc.ac.id --auto --cookie-file cookies.txt

# Header kustom / Bearer token / CSRF token otomatis dari form
python webpentest.py pnc.ac.id --auto --header "X-API-Key: rahasia" --bearer "TOKEN"
python webpentest.py pnc.ac.id --auto --csrf

# Auto-login + re-login otomatis saat sesi kedaluwarsa
python webpentest.py pnc.ac.id --auto --login-url https://pnc.ac.id/login \
  --login-user admin --login-pass rahasia

# Rate limit adaptif (pelan otomatis saat 429/503) & cache respons
python webpentest.py pnc.ac.id --auto --rps 5 --no-cache
```

### Fitur Lanjutan (v4.1 — "overpower 90%")

```bash
# Render SPA/React/Vue/Next.js dengan browser headless (butuh Playwright)
python webpentest.py pnc.ac.id --auto --headless

# Wordlist kandidat parameter sendiri + matikan JSON body probing
python webpentest.py pnc.ac.id --auto --param-wordlist wordlists/params.txt --no-json-probe

# Multi-target paralel (mis. 4 target sekaligus) + rotasi proxy + jitter
python webpentest.py targets.txt --auto --parallel 4 --proxy-file proxies.txt --jitter 0.4

# Resume scan yang terputus — fase auto & exploit yang sudah selesai dilewati
python webpentest.py pnc.ac.id --full --resume

# IDOR dua akun dengan enumerasi rentang ID (mis. 1-50) lintas akun
python webpentest.py "https://target.local/invoice?id=1" --exploit idor \
  --cookies-a "session=AAA" --cookies-b "session=BBB" --id-range 1-50
```

Yang baru di v4.1:
- **Headless discovery** — `--headless` merender halaman dengan Playwright (fallback tenang ke crawl statis bila Playwright tidak terpasang); inline `<script>` di HTML ikut dipindai Param Hunter. JSON API body (`auto_json`) & form `multipart/form-data` ikut diuji.
- **Auto-chain lebih dalam** — XSS: konfirmasi refleksi + daftar cookie non-HttpOnly + payload exfil `document.cookie`; Redirect: dikenali sebagai OAuth `redirect_uri` bila ada `client_id`/`response_type`; SSRF: 7 target metadata (AWS, GCP, Azure, DigitalOcean, Alibaba, localhost, file lokal) dengan header wajibnya; SQLi blind/time-based: ekstraksi nama database via binary search `SLEEP()`/`pg_sleep()`.
- **IDOR dua akun** — `--id-range` (default 1-20, maks 100 ID) melaporkan semua ID yang bisa dibaca sesi B; judul temuan menyebut jumlah resource.
- **Wordlist & probing** — `wordlists/params.txt` diperluas jadi 500+ nama parameter (API/JSON/OAuth/fetch/pagination); `--param-wordlist` untuk file sendiri.
- **Operasional** — `--parallel N`, `--proxy-file`, `--jitter`, serta `--resume` untuk fase auto dan tiap exploit.
- **Laporan HTML** — kotak pencarian temuan (filter langsung di browser) + blok **Scan Metadata** (discovery, bukti auto-chain, exploit yang jalan/dilewati, diff). Nama file laporan memakai hash URL agar target berbeda di host yang sama tidak saling menimpa.

### Fitur Lanjutan (v4.0)

```bash
# IDOR dua akun: resource milik akun A diakses memakai cookie akun B
python webpentest.py "https://target.local/invoice?id=1" --exploit idor \
  --cookies-a "session=AAA" --cookies-b "session=BBB"

# Real OOB: webhook.site / server callback sendiri / interact.sh
python webpentest.py pnc.ac.id --oob --oob-url https://webhook.site/<uuid> --oob-wait 10
python webpentest.py pnc.ac.id --oob                       # interact.sh (butuh internet)

# Konfirmasi XSS di browser asli (Playwright opsional)
python webpentest.py pnc.ac.id --auto --browser-xss

# Multi-target dari file (berurutan + ringkasan agregat)
python webpentest.py targets.txt --auto --format html json sarif

# Regression / retest: bandingkan dengan laporan JSON lama (baru / hilang / tetap)
python webpentest.py pnc.ac.id --auto --diff reports/laporan_lama.json

# Matikan auto-chain / param hunter
python webpentest.py pnc.ac.id --auto --no-chain --no-param-hunter

# Output untuk CI: SARIF/JSONL, senyap, tanpa warna
python webpentest.py pnc.ac.id --auto --format sarif jsonl --quiet --no-color
# Exit code: 0 = tidak ada temuan, 1 = ada temuan, 2 = error argumen
```

### Quick Start (legacy, tetap kompatibel)

```bash
# 🚀 ONE-SHOT: crawl + uji semua parameter & form yang ditemukan (paling mudah)
python webpentest.py -u http://target.local --auto

# 🔥 FULL POWER: semua fase (recon+scan+vuln) + auto-exploit
python webpentest.py -u http://target.local --full

# Run all phases (tanpa auto-exploit)
python webpentest.py --url http://target.local --all

# Specific phases
python webpentest.py --url http://target.local --recon --scan --vuln

# Auto-exploit dengan batasan modul / halaman
python webpentest.py -u http://target.local --auto --auto-modules sqli,xss,ssrf,lfi
python webpentest.py -u http://target.local --auto --crawl-pages 50 --no-time-based

# Exploit specific vulnerability (parameter diteruskan dengan --param)
python webpentest.py --url "http://target.local/page.php?id=1" --exploit sqli --dump-db
python webpentest.py --url "http://target.local/search?q=test" --exploit xss
python webpentest.py --url "http://target.local/page?file=home" --exploit lfi --param file

# Stealth / WAF evasion (UA rotation + spoofed headers)
python webpentest.py -u http://target.local --auto --stealth medium

# Output ke folder khusus
python webpentest.py -u http://target.local --auto --format html json --output-dir hasil/

# Brute force login
python webpentest.py --url http://target.local/login --exploit bruteforce \
  --username admin --wordlist wordlists/passwords.txt

# JWT exploitation
python webpentest.py --url http://target.local/api --exploit jwt \
  --token "eyJhbGciOiJIUzI1NiJ9..."

# Post-exploitation (requires session cookie)
python webpentest.py --url http://target.local --postexploit privesc lateral exfil \
  --cookies "session=abc123"

# Custom report format
python webpentest.py --url http://target.local --all --format html json pdf
```

### Standalone Module Usage
```bash
# WHOIS lookup
python modules/recon/recon_whois.py --domain example.com

# DNS enumeration
python modules/recon/recon_dns.py --domain example.com

# Subdomain enumeration
python modules/recon/recon_subdomain.py --domain example.com --threads 30

# Port scan
python modules/scanner/scan_ports.py --url http://target.local

# SQLi scan
python modules/vuln/vuln_sqli.py --url "http://target.local/page.php?id=1"

# XSS exploit
python modules/exploit/exploit_xss.py --url "http://target.local/search?q=test"

# JWT analyzer
python modules/utils/utils_jwt.py --analyze "eyJ..."

# Proxy through Burp
python webpentest.py --url http://target.local --all --proxy http://127.0.0.1:8080
```

---

## 🗂 Project Structure

```
AnarkisHunter/
├── webpentest.py              # 🚀 Main CLI entry point
├── requirements.txt           # Dependencies
├── install.sh / install.bat   # Setup scripts
├── config/
│   └── settings.py            # Global configuration
├── modules/
│   ├── core/                  # Auto-Exploit engine (discovery → injection → chain)
│   │   ├── target.py          #   crawler ringan + ekstraksi parameter, form & script
│   │   ├── auto.py            #   orkestrasi semua modul vuln per parameter
│   │   ├── param_hunter.py    #   cari endpoint/param dari JS, robots, sitemap, komentar, tebakan
│   │   └── chain.py           #   auto-chain exploitation (dump data / baca file / RCE)
│   ├── plugins/               # Plugin drop-in: taruh file .py berisi run()/run_plugin()
│   │   └── __init__.py        #   auto-discovered & dijalankan otomatis
│   ├── recon/                 # 13 Reconnaissance modules
│   │   ├── recon_whois.py
│   │   ├── recon_dns.py
│   │   ├── recon_ssl.py
│   │   ├── recon_subdomain.py
│   │   └── ...
│   ├── scanner/               # 13 Scanner modules
│   │   ├── scan_ports.py
│   │   ├── scan_dirs.py
│   │   ├── scan_admin.py
│   │   └── ...
│   ├── vuln/                  # 21 Vulnerability detection modules
│   │   ├── vuln_sqli.py
│   │   ├── vuln_xss.py
│   │   ├── vuln_lfi.py
│   │   └── ...
│   ├── exploit/               # 15 Exploitation modules
│   │   ├── exploit_sqli.py
│   │   ├── exploit_xss.py
│   │   ├── exploit_bruteforce.py
│   │   └── ...
│   ├── postexploit/           # 6 Post-exploitation modules
│   │   ├── post_privesc.py
│   │   ├── post_lateral.py
│   │   ├── post_exfil.py
│   │   └── ...
│   └── utils/                 # Utility modules (request+cache, report, auth, oob, browser, dll)
│       ├── utils_request.py   #   HTTP client, rate limit adaptif, cache, retry, re-login
│       ├── utils_auth.py      #   cookie-file, header, bearer, CSRF token
│       ├── utils_oob.py       #   real OOB: webhook.site / URL callback / interact.sh
│       ├── utils_browser.py   #   konfirmasi XSS via Playwright (opsional)
│       ├── utils_payload.py
│       ├── utils_jwt.py
│       ├── report.py          #   HTML/JSON/JSONL/SARIF/TXT/MD/PDF + curl reproduce
│       └── ...
├── payloads/                  # Payload wordlists
│   ├── sqli.txt
│   ├── xss.txt
│   ├── lfi.txt
│   ├── cmd.txt
│   └── ssti.txt
├── wordlists/                 # Wordlists
│   ├── passwords.txt
│   ├── subdomains.txt
│   ├── admin_paths.txt
│   └── params.txt             #   kandidat nama parameter untuk Param Hunter
└── reports/                   # Auto-generated reports
```

---

## 📊 Supported Vulnerabilities

| Category | Vulnerabilities |
|----------|----------------|
| **Injection** | SQL Injection, Command Injection, SSTI, XXE, LFI, RFI |
| **Broken Auth** | Brute Force, Session Fixation, JWT Attacks, Weak Credentials |
| **OWASP A01** | IDOR, Privilege Escalation, Mass Assignment |
| **XSS** | Reflected, Stored, DOM-based |
| **CSRF/CORS** | CSRF token bypass, CORS misconfiguration |
| **Misconfig** | Open redirect, WAF detection, Admin panel exposure |
| **Cryptographic** | Weak JWT secrets, None algorithm, Missing HTTPS |
| **Components** | Git exposure, Backup files, PHP info leaks |

---

## ⚙ Configuration

Edit `config/settings.py` to customize:
- Request timeout, threads, delay
- Custom User-Agent
- WAF bypass headers
- OWASP mapping

---

## 📝 Report Output

Reports are auto-saved to `reports/` directory (atau folder dari `--output-dir`):
```
reports/anarkishunter_target.local_20240101_120000_a1b2c3.html
reports/anarkishunter_target.local_20240101_120000_a1b2c3.json
reports/anarkishunter_target.local_20240101_120000_a1b2c3.sarif   # jika --format sarif
reports/anarkishunter_target.local_20240101_120000_a1b2c3.jsonl   # jika --format jsonl
reports/anarkis_summary_YYYYMMDD_HHMMSS.json                # ringkasan multi-target
reports/anarkis_diff_YYYYMMDD_HHMMSS.json                   # hasil --diff
```

Setiap temuan di laporan JSON/HTML/TXT/MD menyertakan field `curl` untuk reproduksi.
Format JSON juga memuat `metadata` (ringkasan `discovery`, `chains`, `exploits`, `diff`).

### Testing / Akurasi
```bash
# Semua unit test + accuracy harness (server dummy lokal, tanpa internet)
python -m pytest tests -q
```
- `tests/test_accuracy.py` — server dummy (halaman aman vs rentan) untuk `AutoExploitEngine`.
- `tests/test_chain.py` — auto-chain LFI/CMDI pada server dummy.
- `tests/test_v4_features.py` — Param Hunter, DOM XSS statis, auth helper, OOB lokal end-to-end, IDOR dua akun, SARIF/JSONL, cache, diff.
- `tests/test_cli_args.py` — parsing CLI v4 (target posisional, `--exploit`, `--postexploit`, profile, recon subdomain).
- `tests/test_multitarget.py` — CLI multi-target via `targets.txt` + exit code.
- `tests/test_v41_features.py` — headless render (Playwright di-mock) + inline script, multipart & JSON body probing, auto-chain XSS/OAuth/SSRF metadata, blind SQLi, IDOR rentang dua akun, flag baru, rotasi proxy/jitter, resume exploit, HTML search + metadata.

### Optional Dependencies
- **Playwright** (untuk `--browser-xss` dan `--headless`): `pip install playwright && playwright install chromium`. Tanpa Playwright, tool tetap jalan: `--browser-xss` dilewati dan `--headless` otomatis fallback ke crawl HTML statis (dicatat di `discovery.errors`).
- **Internet** hanya dibutuhkan untuk OOB `interact.sh`/`webhook.site`; untuk lab bisa pakai URL callback lokal (`--oob-url http://127.0.0.1:9000/oob`).

---

## ⚖ Legal & Ethics

This tool is intended for:
- ✅ Authorized penetration testing
- ✅ Academic cybersecurity research
- ✅ Testing your own systems
- ✅ Controlled lab environments

**NOT for:**
- ❌ Unauthorized access to systems
- ❌ Any illegal activities
- ❌ Malicious use against production systems

---

## 🔮 Roadmap / Future Development

Ke depannya, proyek ini dapat dikembangkan menjadi *Enterprise-grade Security Tool* dengan menambahkan fitur-fitur mutakhir berikut:

1. **Migrasi Asynchronous (Performa Maksimal):** 
   Berpindah dari `Multithreading` (sinkron) ke arsitektur *Asynchronous* (`asyncio` + `aiohttp`) untuk menembakkan ribuan *request* per detik tanpa membebani CPU, mirip kinerja *ffuf* atau *nuclei*.
2. **Mekanisme Anti "False Positive" Cerdas:** 
   Alih-alih sekadar mencocokkan pola teks (regex), tool akan menganalisis secara heuristik struktur DOM HTML antara respons normal vs respons *error* untuk menembus WAF secara lebih akurat.
3. **Payload Berbasis Template (YAML):** 
   Mengadopsi format YAML untuk memisahkan logika pendeteksian dari kode Python murni. Pengguna dapat menambah CVE baru hanya dengan membuat *file template* tanpa perlu menulis kode (seperti cara kerja Nuclei).
4. **Integrasi Burp Suite / OWASP ZAP:** 
   Menambahkan fitur ekspor tangkapan data ke `.xml` atau `.json` yang bisa langsung diimpor ke dalam proksi keamanan profesional.
5. **Deteksi "Out-of-Band" (OOB / Blind Vulnerabilities) 📡:** 
   Mendeteksi celah *Blind* (seperti Blind SQLi / Blind SSRF) dengan memaksa server target melakukan *ping* atau *DNS request* balik ke *server monitoring* eksternal untuk verifikasi celah 100% tanpa respon layar.
6. **Auto-Login & Session Maintenance 🤖:** 
   Mekanisme otomatis (*headless*) yang bisa menavigasi ke halaman login, melewati proteksi CSRF, mengambil token/cookie JWT, dan menjaga sesi tetap hidup selama proses *Post-Exploitation*.

---

## 📚 References

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [OWASP Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [PortSwigger Web Security Academy](https://portswigger.net/web-security)

---

*Made with ❤ for cybersecurity education*
