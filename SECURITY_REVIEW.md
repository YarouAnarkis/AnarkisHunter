# 🔐 Security Review Guidelines — AnarkisHunter

> **Berlaku untuk:** Semua kontributor, modul vuln/exploit/scanner, dan siapapun yang menggunakan output AnarkisHunter untuk melaporkan temuan keamanan.

---

## Prinsip Utama

Sebelum melaporkan sebuah temuan keamanan, WAJIB melewati pipeline verifikasi berikut.
Hanya laporkan findings yang **lolos semua checks yang relevan**.
Jika sebuah check tidak bisa diverifikasi, **nyatakan ketidakpastian secara eksplisit**
daripada langsung men-flag sebagai confirmed vulnerability.

---

## Rule #1 — Verify Actual Exploitability, Not Just Pattern Match

> Jangan flag code hanya karena menyerupai pola vulnerable (misal: string concatenation dekat SQL, eval-like calls, dll).

**Wajib dilakukan:**
- [ ] Trace data flow aktual: dari mana tainted input berasal, dan apakah untrusted party benar-benar bisa mengontrolnya?
- [ ] Jika input **hardcoded**, berasal dari **trusted internal source**, atau sudah **divalidasi/disanitasi upstream** → **bukan exploitable, nyatakan demikian.**

**Contoh benar:**
> "Parameter `id` di `GET /search?id=X` dikontrol langsung oleh user → tainted. Tidak ada sanitasi sebelum diteruskan ke raw SQL query di `vuln_sqli.py:142`. **Confirmed exploitable.**"

**Contoh salah:**
> ❌ "Ada string concatenation di query SQL → CRITICAL SQL Injection" *(tanpa trace data flow)*

---

## Rule #2 — Check for Existing Mitigations Before Flagging

> Cari sanitasi, parameterisasi, escaping, atau validasi di seluruh call chain sebelum melaporkan.

**Wajib dicek:**
- [ ] Apakah ada sanitasi/validasi di **middleware, decorator, ORM layer, atau framework default**?
- [ ] Apakah framework/library **sudah menangani risiko ini by default**?
  - ORM populer umumnya auto-parameterize queries
  - Template engine modern umumnya auto-escape output
- [ ] Apakah ada **security controls yang sudah aktif**: CSP headers, CORS config, auth/authz guards, rate limiting?

---

## Rule #3 — Confirm the Trust Boundary

> Identifikasi siapa yang **benar-benar bisa men-supply input** ke titik rentan.

| Aktor | Implikasi Severity |
|---|---|
| External / Unauthenticated | Potensi severity tinggi |
| External / Authenticated User | Severity bergantung pada scope |
| Admin / Privileged Only | Severity lebih rendah — bukan "critical externally-exploitable" |
| Internal Service / Trusted Network | Severity lebih rendah — noted, bukan critical |
| Config File / Developer-Controlled | Informational, bukan vulnerability |

**Rule:** Kerentanan yang hanya bisa dicapai oleh **internal/admin** TIDAK boleh dilaporkan sebagai *critical externally-exploitable issue*.

---

## Rule #4 — Distinguish Theoretical vs. Practical Risk

> Pertimbangkan apakah code path ini **benar-benar reachable** di penggunaan saat ini.

**Wajib dicatat:**
- [ ] **Dead code / disabled feature / test-only code** → catat sebagai demikian, jangan flag sebagai aktif
- [ ] **Precondition khusus** yang diperlukan untuk exploit → sebut eksplisit
  - Contoh: *"hanya exploitable jika `DEBUG=True` di production"*

---

## Rule #5 — Cite Specifics

> Setiap finding **WAJIB** menyertakan informasi spesifik berikut:

```
File    : modules/vuln/vuln_sqli.py
Line    : 142
Path    : user_input (GET ?id=) → controller.search() → cursor.execute(raw_query)
Asumsi  : "assumes endpoint /search tidak memerlukan autentikasi — konfirmasi di routes.py"
```

**Tanpa specifics ini, finding tidak valid untuk dilaporkan.**

---

## Rule #6 — Use Calibrated Severity/Confidence Language

### Confidence Levels

| Level | Kapan Digunakan |
|---|---|
| **Confirmed** | Exploitability & impact terbukti penuh |
| **Likely** | Data flow terlacak, mitigasi tidak ditemukan |
| **Possible** | Indikasi kuat, tapi ada gap verifikasi |
| **Theoretical** | Pola cocok, tapi belum ada bukti exploitability |

### Severity Rules

- Jangan gunakan **`CRITICAL`** atau **`HIGH`** kecuali exploitability **DAN** impact keduanya sudah jelas terbukti
- Trust boundary **Admin/Internal** → maximum `MEDIUM` kecuali ada justifikasi kuat
- Gunakan confidence level secara **eksplisit** di setiap finding

---

## Rule #7 — When Uncertain, Ask or Flag as "Needs Verification"

> Jika tidak bisa trace data flow penuh atau konfirmasi mitigasi tidak ada → **nyatakan eksplisit**.

**Prefer:**
> ✅ *"Ini perlu dilihat lebih lanjut karena X, tapi saya tidak bisa konfirmasi Y."*

**Jangan:**
> ❌ *Laporkan sebagai confirmed vulnerability dengan confident language*

**Status yang tersedia:**
- `reported` — semua checklist passed
- `needs_verification` — ada gap — jangan langsung laporkan sebagai vuln
- `false_positive` — terbukti bukan vulnerability
- `informational` — noted, tidak perlu aksi segera

---

## Rule #8 — Don't Double-Count Framework-Handled Classes of Bugs

> Jangan flag XSS/SQLi/CSRF hanya karena app menggunakan raw HTML/SQL/forms,
> jika **standard usage pattern framework sudah mitigasi kelas tersebut by default**.

| Framework / Library | Default Protection | Exception (ketika bisa vulnerable) |
|---|---|---|
| Django ORM | Auto-parameterize SQL | Gunakan `raw()`, `extra()`, atau `RawSQL()` |
| SQLAlchemy (Core) | Parameterized by default | `text()` dengan string format tanpa binding |
| Jinja2 | Auto-escape HTML | Gunakan `Markup()` atau filter `\|safe` |
| Laravel Blade | Auto-escape | Gunakan `{!! !!}` |
| React JSX | Auto-escape HTML | Gunakan `dangerouslySetInnerHTML` |
| Django CSRF middleware | CSRF protection | Middleware dinonaktifkan / `@csrf_exempt` |

---

## Implementasi di Kode

Rules ini diimplementasikan sebagai Python module di:

```
config/security_review_rules.py
```

### Quick Usage

```python
from config.security_review_rules import (
    build_finding, Confidence, TrustBoundary, FindingStatus
)

# Buat finding dengan builder
finding = build_finding(
    vuln_type="SQL Injection",
    title="Unauthenticated SQLi via id parameter",
    severity="HIGH",
    confidence=Confidence.CONFIRMED,
    file="modules/vuln/vuln_sqli.py",
    line="142",
    url="http://target.local/search?id=1",
    parameter="id",
    sink_path="GET ?id → search_handler() → cursor.execute(raw_sql)",
    trust_boundary=TrustBoundary.EXTERNAL_UNAUTHENTICATED,
    description="Parameter id tidak disanitasi sebelum dimasukkan ke raw SQL query.",
    evidence="id=1' OR '1'='1 → returns all rows",
    remediation="Gunakan parameterized query: cursor.execute('SELECT * FROM t WHERE id=%s', [id])",
    existing_mitigations="None found",
    owasp_id="A03",
)

# Validasi sebelum report
is_valid, issues = finding.validate()
if not is_valid:
    print("Finding belum siap dilaporkan:")
    for issue in issues:
        print(f"  - {issue}")
else:
    report_data = finding.to_report_dict()
```

### Mengakses Rule Descriptions

```python
from config.security_review_rules import SECURITY_REVIEW_RULES

for rule_id, rule in SECURITY_REVIEW_RULES.items():
    print(f"{rule_id}: {rule['title']}")
    for check in rule['checks']:
        print(f"  ✓ {check}")
```

---

## Checklist Ringkas (Pre-Report)

Sebelum melaporkan finding apapun, konfirmasi semua point berikut:

```
[ ] Rule #1: Data flow source→sink sudah di-trace penuh
[ ] Rule #1: Input benar-benar dikontrol oleh untrusted party
[ ] Rule #2: Tidak ada sanitasi/mitigasi upstream yang terlewat
[ ] Rule #2: Framework default tidak sudah menangani ini
[ ] Rule #3: Trust boundary sudah diidentifikasi dan dicatat
[ ] Rule #4: Code path ini reachable di production usage
[ ] Rule #4: Preconditions khusus (jika ada) sudah disebutkan
[ ] Rule #5: File, line, dan tainted path sudah di-cite
[ ] Rule #6: Confidence level eksplisit tercantum
[ ] Rule #6: Severity konsisten dengan confidence level
[ ] Rule #7: Ketidakpastian di-flag secara eksplisit (bukan di-suppress)
[ ] Rule #8: Bukan kelas bug yang sudah di-handle framework by default
```

---

*Security Review Guidelines v1.0 — AnarkisHunter Internal*
