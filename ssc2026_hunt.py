"""
SSC 2026 - Sevima Security Challenge Hunter Script
Hunting Period: 1-31 Juli 2026 | Authorized Lab Only

Target Lab (sesuai slide resmi SSC 2026):
  * universitas-a.ssc.sevimaplatform.com
  * universitas-b.ssc.sevimaplatform.com
  * edlink.ssc.sevimaplatform.com
  * api-edlink.ssc.sevimaplatform.com
  * cbt.ssc.sevimaplatform.com
  * sso.ssc.sevimaplatform.com

Jalankan:
  python ssc2026_hunt.py --phase blackbox --target sso
  python ssc2026_hunt.py --phase blackbox --target all
  python ssc2026_hunt.py --phase greybox --target api --token <jwt>

CATATAN: Script ini HANYA untuk digunakan pada lab SSC 2026 yang authorized.
"""

import sys
import io

# Fix Windows console encoding
if sys.platform == "win32":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")


import argparse
import sys
import time
from pathlib import Path
from datetime import datetime

# Pastikan root project ada di path
sys.path.insert(0, str(Path(__file__).parent))

from config.settings import DEFAULT_TIMEOUT, DEFAULT_THREADS
from config.security_review_rules import (
    Confidence, TrustBoundary, FindingStatus, build_finding, SECURITY_REVIEW_RULES
)

# ─── Target Definitions ───────────────────────────────────────────────────────

SSC_TARGETS = {
    "sso": {
        "url": "https://sso.ssc.sevimaplatform.com",
        "description": "Single Sign-On — Auth hub semua platform SEVIMA",
        "priority": 1,
        "attack_surface": ["jwt", "oauth", "session", "bruteforce", "auth_bypass"],
        "reward_potential": "Critical/High",
        "notes": "Entry point utama — temuan di sini berdampak ke semua sub-platform",
    },
    "api": {
        "url": "https://api-edlink.ssc.sevimaplatform.com",
        "description": "REST API Edlink — Backend API layer",
        "priority": 2,
        "attack_surface": ["idor", "broken_access", "cors", "mass_assign", "info_disclosure"],
        "reward_potential": "Critical/High",
        "notes": "API tanpa auth check = IDOR/BAC goldmine. Cek /api/v*/user/{id}",
    },
    "edlink": {
        "url": "https://edlink.ssc.sevimaplatform.com",
        "description": "Edlink platform — Manajemen akademik",
        "priority": 3,
        "attack_surface": ["xss_stored", "idor", "upload", "sqli", "redirect"],
        "reward_potential": "High/Medium",
        "notes": "Platform dengan banyak form input — cek upload, profile update",
    },
    "cbt": {
        "url": "https://cbt.ssc.sevimaplatform.com",
        "description": "Computer Based Test platform",
        "priority": 4,
        "attack_surface": ["idor", "answer_manipulation", "time_bypass", "xss"],
        "reward_potential": "High/Medium",
        "notes": "Cek manipulasi jawaban exam via API, akses soal sebelum ujian",
    },
    "univ_a": {
        "url": "https://universitas-a.ssc.sevimaplatform.com",
        "description": "Lab Universitas A — Multi-tenant instance A",
        "priority": 5,
        "attack_surface": ["idor", "tenant_isolation", "xss", "upload", "sqli"],
        "reward_potential": "High/Medium",
        "notes": "Cross-tenant access = Critical. Coba akses data univ-b dari univ-a",
    },
    "univ_b": {
        "url": "https://universitas-b.ssc.sevimaplatform.com",
        "description": "Lab Universitas B — Multi-tenant instance B",
        "priority": 6,
        "attack_surface": ["idor", "tenant_isolation", "xss", "upload", "sqli"],
        "reward_potential": "High/Medium",
        "notes": "Pasangan cross-tenant test dengan univ-a",
    },
}

# ─── Attack Runbooks ──────────────────────────────────────────────────────────

BLACKBOX_RUNBOOK = """
╔══════════════════════════════════╗
║  BLACK BOX HUNTING RUNBOOK       ║
║  Fase: 1-7 Juli 2026             ║
╚══════════════════════════════════╝

STEP 1: Recon Pasif (tidak perlu login)
───────────────────────────────────────
□ Tech fingerprinting (framework, server, CMS)
□ SSL/TLS analysis (cert SANs, weak ciphers)
□ HTTP Security Headers audit
□ robots.txt / sitemap.xml
□ JS file analysis (cari API endpoint, token, hardcoded creds)
□ Wayback Machine history
□ DNS enumeration

STEP 2: Surface Mapping
────────────────────────
□ Directory bruteforce (admin panel, backup files)
□ API endpoint discovery dari JS files
□ Identify login forms, registration, password reset
□ Identify file upload points
□ Identify redirect parameters (?redirect=, ?next=, ?url=)

STEP 3: Unauthenticated Checks (High Value)
────────────────────────────────────────────
□ CORS misconfiguration test
  → curl -H "Origin: https://evil.com" https://api-edlink.ssc.sevimaplatform.com/api/
□ CSRF token absent on state-changing requests
□ Exposed API endpoints tanpa auth
  → GET /api/v1/users, /api/v1/students, /api/v1/courses
□ Error/stack trace disclosure (trigger 500 errors)
□ GraphQL introspection enabled
  → POST /graphql {"query": "{__schema{types{name}}}"}
□ JWT none algorithm (jika ada token dari register)
□ Open redirect
  → /login?redirect=https://evil.com
□ SSO OAuth misconfiguration
  → redirect_uri bypass, state param missing

STEP 4: Cross-Tenant Isolation Test (Critical Potential)
─────────────────────────────────────────────────────────
□ Register di univ-a, coba akses resource univ-b
□ Manipulasi header: X-Tenant-ID, X-University-ID
□ Path traversal: /api/universitas-a/../universitas-b/students

STEP 5: Default Credentials
────────────────────────────
□ admin/admin, admin/password, admin/sevima
□ Cek login page untuk username enumeration (pesan error berbeda)
"""

GREYBOX_RUNBOOK = """
╔══════════════════════════════════╗
║  GREY BOX HUNTING RUNBOOK        ║
║  Fase: 8-31 Juli 2026            ║
╚══════════════════════════════════╝

STEP 1: Authenticated Recon
────────────────────────────
□ Intercept semua API call saat browse normal (Burp Suite)
□ Map semua endpoint dan parameter
□ Identify object IDs dalam response (student_id, course_id, dll)
□ Analyze JWT token (header, payload, algo)

STEP 2: IDOR Testing (HIGH Priority — sering ada di platform akademik)
────────────────────────────────────────────────────────────────────────
□ GET /api/v1/students/{id} → increment/decrement id
□ GET /api/v1/courses/{id} → akses course dari mahasiswa lain
□ GET /api/v1/grades/{id} → baca nilai mahasiswa lain
□ POST /api/v1/profile → ubah profile user lain
□ Horizontal privilege: student mengakses resource student lain
□ Vertical privilege: student mengakses endpoint dosen/admin

STEP 3: JWT Attack
───────────────────
□ Decode JWT: header, payload, signature
□ Test alg:none attack
□ Test alg switch HS256→RS256
□ Weak secret bruteforce (hashcat / jwt_tool)
□ Expired token masih diterima?
□ Token invalidation saat logout?

STEP 4: Mass Assignment
────────────────────────
□ POST /api/v1/profile dengan field tambahan: {"role": "admin", "is_active": true}
□ Cek field apa saja yang diterima tapi tidak ditampilkan di form

STEP 5: Business Logic Flaws (Platform CBT)
────────────────────────────────────────────
□ Submit jawaban setelah waktu habis
□ Akses soal exam sebelum waktu mulai
□ Manipulasi skor via direct API call
□ Ikut ujian yang tidak didaftarkan

STEP 6: File Upload Testing
────────────────────────────
□ Upload PHP webshell dengan extension bypass (.php5, .phtml)
□ Upload SVG dengan XSS payload
□ Upload large file (DoS)
□ Path traversal di filename

STEP 7: SQLi pada Filtered Parameter
──────────────────────────────────────
□ Search fields, filter dropdown
□ Time-based blind: SLEEP(5) via URL encode bypass
□ Boolean-based: ' AND 1=1-- vs ' AND 1=2--
"""

# ─── AnarkisHunter Command Builder ───────────────────────────────────────────

def build_commands(target_key: str, phase: str, token: str = None, cookie: str = None) -> list[str]:
    """Generate AnarkisHunter commands untuk target dan fase tertentu."""
    if target_key == "all":
        targets = list(SSC_TARGETS.keys())
    else:
        targets = [target_key] if target_key in SSC_TARGETS else []

    if not targets:
        print(f"[!] Target '{target_key}' tidak dikenal. Pilihan: {list(SSC_TARGETS.keys()) + ['all']}")
        return []

    commands = []

    for t in targets:
        info = SSC_TARGETS[t]
        url = info["url"]
        base_flags = f"--url {url} --timeout 15 --threads 5"

        if token:
            base_flags += f" --token \"{token}\""
        if cookie:
            base_flags += f" --cookies \"{cookie}\""

        commands.append(f"\n{'='*60}")
        commands.append(f"# TARGET: {t.upper()} | Priority #{info['priority']}")
        commands.append(f"# {info['description']}")
        commands.append(f"# Notes: {info['notes']}")
        commands.append(f"{'='*60}")

        if phase in ("blackbox", "both"):
            commands.append(f"\n## [RECON] {url}")
            commands.append(f"python webpentest.py {base_flags} --recon")
            commands.append(f"\n## [SCAN] {url}")
            commands.append(f"python webpentest.py {base_flags} --scan")
            commands.append(f"\n## [VULN — Unauthenticated Checks] {url}")
            commands.append(f"python webpentest.py {base_flags} --vuln")
            commands.append(f"\n## [CORS Deep Check] {url}")
            commands.append(f"python modules/vuln/vuln_cors_deep.py --url {url}")
            commands.append(f"\n## [Headers] {url}")
            commands.append(f"python modules/vuln/vuln_headers.py --url {url}")
            commands.append(f"\n## [Redirect] {url}")
            commands.append(f"python modules/vuln/vuln_redirect.py --url {url}")
            commands.append(f"\n## [JS Analysis] {url}")
            commands.append(f"python modules/recon/recon_js.py --url {url}")
            commands.append(f"\n## [Robots/Sitemap] {url}")
            commands.append(f"python modules/recon/recon_robots.py --url {url}")

        if phase in ("greybox", "both") and (token or cookie):
            commands.append(f"\n## [IDOR] {url}")
            commands.append(f"python modules/exploit/exploit_idor.py --url {url}/api/v1/users --id-range 1-500")
            commands.append(f"\n## [JWT Attack] {url}")
            commands.append(f"python modules/exploit/exploit_jwt.py --url {url}")
            commands.append(f"\n## [Mass Assignment] {url}")
            commands.append(f"python modules/exploit/exploit_mass.py --url {url}/api/v1/profile")
            commands.append(f"\n## [Auth Check] {url}")
            commands.append(f"python modules/vuln/vuln_auth.py --url {url}")
            commands.append(f"\n## [Session] {url}")
            commands.append(f"python modules/vuln/vuln_session.py --url {url}")

        commands.append(f"\n## [Full Report] {url}")
        commands.append(f"python webpentest.py {base_flags} --recon --scan --vuln --format html json")

    return commands


# ─── Reporting Helper ─────────────────────────────────────────────────────────

def print_target_intel():
    """Print intel lengkap semua target."""
    print("\n" + "═"*70)
    print("  SSC 2026 — TARGET INTELLIGENCE")
    print("═"*70)
    for key, info in sorted(SSC_TARGETS.items(), key=lambda x: x[1]["priority"]):
        print(f"\n  #{info['priority']} [{key.upper()}] {info['url']}")
        print(f"     Desc    : {info['description']}")
        print(f"     Reward  : {info['reward_potential']}")
        print(f"     Surface : {', '.join(info['attack_surface'])}")
        print(f"     Notes   : {info['notes']}")
    print()


def print_quick_wins():
    """Print quick wins yang paling mungkin ditemukan."""
    print("\n" + "═"*70)
    print("  SSC 2026 — QUICK WINS (Mulai dari sini!)")
    print("═"*70)
    quick_wins = [
        {
            "title": "Cross-Tenant IDOR (Critical)",
            "cmd": "curl -s https://universitas-a.ssc.sevimaplatform.com/api/students/1",
            "why": "Platform multi-tenant sering lupa isolasi data antar tenant",
        },
        {
            "title": "CORS Wildcard di API (High)",
            "cmd": 'curl -H "Origin: https://evil.com" -I https://api-edlink.ssc.sevimaplatform.com/api/',
            "why": "API platform akademik sering misconfigured CORS",
        },
        {
            "title": "JWT None Algorithm di SSO (Critical)",
            "cmd": "python modules/exploit/exploit_jwt.py --url https://sso.ssc.sevimaplatform.com",
            "why": "SSO JWT yang tidak verifikasi algo = auth bypass total",
        },
        {
            "title": "Open Redirect di SSO (Medium)",
            "cmd": "curl -I 'https://sso.ssc.sevimaplatform.com/login?redirect=https://evil.com'",
            "why": "OAuth/SSO redirect parameter sering tidak divalidasi",
        },
        {
            "title": "GraphQL Introspection (Info/High)",
            "cmd": 'curl -X POST https://api-edlink.ssc.sevimaplatform.com/graphql -d \'{"query":"{__schema{types{name}}}"}\'',
            "why": "Expose seluruh schema API = roadmap untuk serangan lanjutan",
        },
        {
            "title": "Username Enumeration di Login (Low/Medium)",
            "cmd": "Coba login dengan email valid vs invalid — bandingkan error message & response time",
            "why": "Mudah ditemukan, valid submission untuk Low reward",
        },
    ]
    for i, win in enumerate(quick_wins, 1):
        print(f"\n  {i}. 🎯 {win['title']}")
        print(f"     Command: {win['cmd']}")
        print(f"     Kenapa : {win['why']}")
    print()


# ─── CLI Interface ────────────────────────────────────────────────────────────

def parse_args():
    parser = argparse.ArgumentParser(
        description="SSC 2026 — Sevima Security Challenge Hunter",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python ssc2026_hunt.py --intel
  python ssc2026_hunt.py --quickwins
  python ssc2026_hunt.py --runbook blackbox
  python ssc2026_hunt.py --runbook greybox
  python ssc2026_hunt.py --phase blackbox --target sso
  python ssc2026_hunt.py --phase blackbox --target all
  python ssc2026_hunt.py --phase greybox --target api --token eyJ...
  python ssc2026_hunt.py --phase greybox --target all --cookie "session=abc123"
        """
    )
    parser.add_argument("--intel", action="store_true", help="Tampilkan intel semua target")
    parser.add_argument("--quickwins", action="store_true", help="Tampilkan quick wins")
    parser.add_argument("--runbook", choices=["blackbox", "greybox"], help="Tampilkan runbook fase")
    parser.add_argument("--phase", choices=["blackbox", "greybox", "both"], help="Fase hunting")
    parser.add_argument("--target", default="all",
                        help=f"Target ({'/'.join(SSC_TARGETS.keys())}/all)")
    parser.add_argument("--token", default=None, help="JWT token (untuk greybox)")
    parser.add_argument("--cookie", default=None, help="Session cookie (untuk greybox)")
    parser.add_argument("--run", action="store_true", help="Langsung jalankan commands (bukan hanya print)")
    return parser.parse_args()


def main():
    args = parse_args()

    print("""
╔══════════════════════════════════════════════════════════════════════════╗
║     ⚡ AnarkisHunter × SSC 2026 — Sevima Security Challenge            ║
║        Authorized Bug Bounty Hunting | Juli 2026                       ║
╚══════════════════════════════════════════════════════════════════════════╝
    """)

    if args.intel:
        print_target_intel()
        return

    if args.quickwins:
        print_quick_wins()
        return

    if args.runbook:
        print(BLACKBOX_RUNBOOK if args.runbook == "blackbox" else GREYBOX_RUNBOOK)
        return

    if args.phase:
        if args.phase == "greybox" and not args.token and not args.cookie:
            print("[!] Grey box phase memerlukan --token atau --cookie (dapat dari email 7 Juli)")
            print("    Contoh: python ssc2026_hunt.py --phase greybox --target api --token eyJ...")
            return

        cmds = build_commands(args.target, args.phase, args.token, args.cookie)
        if not cmds:
            return

        print(f"\n[*] Generated commands untuk phase={args.phase}, target={args.target}")
        print(f"[*] Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

        for cmd in cmds:
            print(cmd)

        if args.run:
            print("\n[!] --run flag detected. Menjalankan commands secara langsung...")
            print("[!] Pastikan kamu sudah di virtual environment AnarkisHunter")
            import subprocess
            for cmd in cmds:
                if cmd.startswith("python ") or cmd.startswith("curl "):
                    print(f"\n[→] {cmd}")
                    time.sleep(1)
                    subprocess.run(cmd, shell=True)
        return

    # Default: tampilkan help
    print_target_intel()
    print_quick_wins()
    print("\nGunakan --help untuk semua opsi.")
    print(f"Quick start: python ssc2026_hunt.py --phase blackbox --target sso\n")


if __name__ == "__main__":
    main()
