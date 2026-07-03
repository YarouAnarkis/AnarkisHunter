"""
AnarkisHunter — Security Review Guidelines
==========================================
Rules yang WAJIB dipatuhi sebelum melaporkan sebuah temuan keamanan.
Modul ini mendefinisikan konstanta, enum, dan helper untuk memastikan
setiap finding melewati pipeline verifikasi sebelum dilaporkan.

Referensi: Security Review Guidelines v1.0 (AnarkisHunter Internal)
"""

from enum import Enum
from dataclasses import dataclass, field
from typing import Optional


# ─── Confidence Levels ────────────────────────────────────────────────────────

class Confidence(str, Enum):
    """
    Tingkat keyakinan atas sebuah temuan keamanan.

    Rules (Rule #6 — Calibrated Severity/Confidence Language):
    - Gunakan level ini secara eksplisit pada setiap finding.
    - Jangan gunakan "CRITICAL" / "HIGH" kecuali exploitability DAN
      dampaknya keduanya sudah jelas terbukti.
    """
    CONFIRMED    = "Confirmed"     # Exploitability & impact terbukti penuh
    LIKELY       = "Likely"        # Data flow terlacak, mitigasi tidak ditemukan
    POSSIBLE     = "Possible"      # Indikasi kuat, tapi ada gap verifikasi
    THEORETICAL  = "Theoretical"   # Pola cocok, tapi belum ada bukti exploitability


# ─── Trust Boundary ───────────────────────────────────────────────────────────

class TrustBoundary(str, Enum):
    """
    Siapa yang bisa mengendalikan input ke titik rentan.

    Rules (Rule #3 — Confirm the Trust Boundary):
    - Kerentanan yang hanya bisa dicapai oleh INTERNAL/ADMIN
      TIDAK boleh dilaporkan sebagai "critical externally-exploitable".
    - Selalu identifikasi aktor ini sebelum menetapkan severity.
    """
    EXTERNAL_UNAUTHENTICATED = "External / Unauthenticated"  # Siapa saja di internet
    EXTERNAL_AUTHENTICATED   = "External / Authenticated User"
    ADMIN_ONLY               = "Admin / Privileged User Only"
    INTERNAL_SERVICE         = "Internal Service / Trusted Network"
    CONFIG_FILE              = "Config File / Developer-Controlled"


# ─── Verification Checklist ───────────────────────────────────────────────────

@dataclass
class VerificationChecklist:
    """
    Checklist verifikasi yang HARUS dilengkapi sebelum finding dilaporkan.

    Setiap field merepresentasikan satu langkah verifikasi dari Security
    Review Guidelines. Semua field yang relevan harus diisi.

    Rules yang di-cover:
      Rule #1 — Verify actual exploitability, not just pattern match
      Rule #2 — Check for existing mitigations
      Rule #3 — Confirm the trust boundary
      Rule #4 — Distinguish theoretical vs. practical risk
      Rule #5 — Cite specifics
      Rule #7 — When uncertain, flag as "needs verification"
    """

    # Rule #1: Apakah tainted input benar-benar berasal dari untrusted party?
    input_origin_verified: bool = False
    input_origin_note: str = ""
    # Contoh: "Parameter `id` di GET /search berasal dari query string user"

    # Rule #1: Apakah data flow dari source ke sink sudah di-trace penuh?
    dataflow_traced: bool = False
    dataflow_note: str = ""
    # Contoh: "user input → controller → raw SQL query tanpa parameterisasi"

    # Rule #2: Apakah sudah dicek sanitasi/validasi upstream?
    mitigation_checked: bool = False
    mitigation_found: bool = False
    mitigation_note: str = ""
    # Contoh: "Tidak ditemukan input validation di middleware maupun controller"

    # Rule #2: Apakah framework/library sudah menangani risiko ini by default?
    framework_default_checked: bool = False
    framework_default_mitigates: bool = False
    framework_default_note: str = ""
    # Contoh: "Django ORM auto-parameterize — tetapi raw query digunakan di sini"

    # Rule #3: Trust boundary sudah diidentifikasi?
    trust_boundary: Optional[TrustBoundary] = None
    trust_boundary_note: str = ""

    # Rule #4: Apakah code path ini reachable di kondisi produksi?
    code_path_reachable: bool = False
    code_path_note: str = ""
    # Contoh: "Endpoint aktif, tidak ada feature flag atau dead code"

    # Rule #4: Adakah precondition khusus untuk exploit?
    has_special_precondition: bool = False
    precondition_note: str = ""
    # Contoh: "Hanya exploitable jika DEBUG=True di production"

    # Rule #5: Sudah cite exact file, line, dan tainted path?
    specifics_cited: bool = False
    file_ref: str = ""      # e.g. "modules/vuln/vuln_sqli.py"
    line_ref: str = ""      # e.g. "Line 142"
    sink_path: str = ""     # e.g. "user_input → cursor.execute(query)"

    # Rule #7: Ada ketidakpastian yang perlu di-flag?
    has_uncertainty: bool = False
    uncertainty_note: str = ""
    # Contoh: "Tidak bisa konfirmasi apakah endpoint ini butuh auth — cek routes.py"

    def is_ready_to_report(self) -> bool:
        """
        Return True jika checklist memenuhi syarat minimum untuk dilaporkan.
        Findings yang belum siap harus di-flag sebagai 'needs_verification'.
        """
        return (
            self.input_origin_verified
            and self.dataflow_traced
            and self.mitigation_checked
            and self.trust_boundary is not None
            and self.code_path_reachable
            and self.specifics_cited
        )

    def get_gaps(self) -> list[str]:
        """Return daftar item verifikasi yang belum lengkap."""
        gaps = []
        if not self.input_origin_verified:
            gaps.append("Input origin belum diverifikasi (Rule #1)")
        if not self.dataflow_traced:
            gaps.append("Data flow source-to-sink belum di-trace (Rule #1)")
        if not self.mitigation_checked:
            gaps.append("Existing mitigations belum dicek (Rule #2)")
        if not self.framework_default_checked:
            gaps.append("Framework default protections belum dicek (Rule #2)")
        if self.trust_boundary is None:
            gaps.append("Trust boundary belum diidentifikasi (Rule #3)")
        if not self.code_path_reachable:
            gaps.append("Reachability code path belum dikonfirmasi (Rule #4)")
        if not self.specifics_cited:
            gaps.append("File/line/sink path belum di-cite (Rule #5)")
        return gaps


# ─── Finding Status ───────────────────────────────────────────────────────────

class FindingStatus(str, Enum):
    """
    Status pipeline sebuah finding setelah melewati checklist.

    Rules (Rule #7):
    - NEEDS_VERIFICATION: Ada gap — jangan langsung laporkan sebagai vuln.
    - REPORTED: Semua checklist passed.
    - FALSE_POSITIVE: Terbukti bukan vulnerability.
    """
    REPORTED           = "reported"
    NEEDS_VERIFICATION = "needs_verification"
    FALSE_POSITIVE     = "false_positive"
    INFORMATIONAL      = "informational"


# ─── Security Finding Dataclass ───────────────────────────────────────────────

@dataclass
class SecurityFinding:
    """
    Representasi sebuah temuan keamanan yang sudah melewati pipeline verifikasi.

    Semua field wajib diisi sebelum finding ini di-pass ke report engine.
    Gunakan VerificationChecklist untuk memastikan semua rule terpenuhi.

    Rules yang di-cover: semua Rule #1–#8.
    """

    # ── Identitas Finding ──────────────────────────────────────────
    vuln_type: str = ""         # e.g. "SQL Injection", "Reflected XSS"
    owasp_id: str = ""          # e.g. "A03"
    title: str = ""

    # ── Severity & Confidence (Rule #6) ───────────────────────────
    severity: str = "INFO"      # CRITICAL | HIGH | MEDIUM | LOW | INFO
    confidence: Confidence = Confidence.THEORETICAL

    # ── Lokasi Spesifik (Rule #5) ─────────────────────────────────
    file: str = ""
    line: str = ""
    url: str = ""
    parameter: str = ""
    sink_path: str = ""         # Full tainted-input-to-sink path

    # ── Trust Boundary (Rule #3) ──────────────────────────────────
    trust_boundary: Optional[TrustBoundary] = None

    # ── Exploitability (Rule #1 & #4) ────────────────────────────
    is_reachable: bool = True
    preconditions: str = ""     # e.g. "DEBUG=True required"

    # ── Mitigasi yang Sudah Ada (Rule #2) ────────────────────────
    existing_mitigations: str = ""  # e.g. "None found" atau "Django ORM used"
    framework_handled: bool = False

    # ── Status & Ketidakpastian (Rule #7) ────────────────────────
    status: FindingStatus = FindingStatus.NEEDS_VERIFICATION
    uncertainty_note: str = ""
    assumption: str = ""
    # e.g. "assumes endpoint is unauthenticated — confirm in routes.py"

    # ── Deskripsi & Bukti ─────────────────────────────────────────
    description: str = ""
    evidence: str = ""          # Payload, response snippet, PoC
    remediation: str = ""

    # ── Checklist internal ────────────────────────────────────────
    checklist: VerificationChecklist = field(default_factory=VerificationChecklist)

    def validate(self) -> tuple[bool, list[str]]:
        """
        Validasi finding sebelum dilaporkan.
        Return (is_valid, list_of_issues).

        Rule #8: Jangan double-count framework-handled vuln classes.
        """
        issues = []

        # Rule #6: Severity vs Confidence sanity check
        if self.severity in ("CRITICAL", "HIGH") and self.confidence in (
            Confidence.THEORETICAL, Confidence.POSSIBLE
        ):
            issues.append(
                f"[Rule #6] Severity '{self.severity}' tidak konsisten dengan "
                f"confidence '{self.confidence.value}'. Turunkan severity atau "
                f"tingkatkan level verifikasi."
            )

        # Rule #8: Framework-handled class check
        if self.framework_handled and self.confidence == Confidence.CONFIRMED:
            issues.append(
                f"[Rule #8] Framework sudah menangani kelas vuln ini by default. "
                f"Verifikasi bahwa raw/unsafe API benar-benar digunakan, "
                f"bukan hanya karena pattern match."
            )

        # Rule #3: Trust boundary mismatch
        if self.trust_boundary in (
            TrustBoundary.ADMIN_ONLY, TrustBoundary.INTERNAL_SERVICE
        ) and self.severity == "CRITICAL":
            issues.append(
                f"[Rule #3] Trust boundary '{self.trust_boundary.value}' — "
                f"severity CRITICAL tidak tepat untuk akses internal/admin-only. "
                f"Turunkan ke MEDIUM atau LOW."
            )

        # Rule #5: Specifics mandatory
        if not self.file or not self.sink_path:
            issues.append(
                "[Rule #5] file dan sink_path wajib diisi. "
                "Cite exact file, line, dan tainted-input-to-sink path."
            )

        # Rule #7: Uncertainty harus di-flag eksplisit
        if not self.checklist.is_ready_to_report() and not self.uncertainty_note:
            gaps = self.checklist.get_gaps()
            issues.append(
                f"[Rule #7] Checklist belum lengkap tapi uncertainty_note kosong. "
                f"Gaps: {'; '.join(gaps)}"
            )

        is_valid = len(issues) == 0
        return is_valid, issues

    def to_report_dict(self) -> dict:
        """Serialize finding ke dict untuk report engine."""
        is_valid, issues = self.validate()
        return {
            "title": self.title,
            "vuln_type": self.vuln_type,
            "owasp_id": self.owasp_id,
            "severity": self.severity,
            "confidence": self.confidence.value,
            "status": self.status.value,
            "trust_boundary": self.trust_boundary.value if self.trust_boundary else None,
            "file": self.file,
            "line": self.line,
            "url": self.url,
            "parameter": self.parameter,
            "sink_path": self.sink_path,
            "is_reachable": self.is_reachable,
            "preconditions": self.preconditions,
            "existing_mitigations": self.existing_mitigations,
            "framework_handled": self.framework_handled,
            "description": self.description,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "assumption": self.assumption,
            "uncertainty_note": self.uncertainty_note,
            "validation_passed": is_valid,
            "validation_issues": issues,
        }


# ─── Rule Descriptions (untuk display / dokumentasi) ─────────────────────────

SECURITY_REVIEW_RULES: dict[str, dict] = {
    "Rule#1": {
        "title": "Verify actual exploitability, not just pattern match",
        "summary": (
            "Jangan flag code hanya karena menyerupai pola vulnerable. "
            "Trace data flow aktual: dari mana tainted input berasal dan "
            "apakah untrusted party benar-benar bisa mengontrolnya."
        ),
        "checks": [
            "Input hardcoded / dari trusted source → bukan exploitable",
            "Input sudah divalidasi/sanitasi upstream → bukan exploitable",
            "Trace lengkap source → sink sebelum melaporkan",
        ],
    },
    "Rule#2": {
        "title": "Check for existing mitigations before flagging",
        "summary": (
            "Cari sanitasi, parameterisasi, escaping, atau validasi di "
            "call chain (middleware, decorator, ORM, framework defaults)."
        ),
        "checks": [
            "ORM auto-parameterize? Template engine auto-escape?",
            "Ada CSP headers, CORS config, auth/authz guards, rate limiting?",
            "Framework default sudah mitigasi kelas bug ini?",
        ],
    },
    "Rule#3": {
        "title": "Confirm the trust boundary",
        "summary": (
            "Identifikasi siapa yang bisa supply input: external user, "
            "authenticated user, admin-only, internal service, atau config file."
        ),
        "checks": [
            "Hanya reachable oleh internal/admin → severity lebih rendah",
            "Jangan laporkan sebagai 'critical externally-exploitable' "
            "jika hanya bisa diakses aktor trusted",
        ],
    },
    "Rule#4": {
        "title": "Distinguish theoretical vs. practical risk",
        "summary": (
            "Apakah code path ini benar-benar reachable di usage saat ini? "
            "Dead code, disabled features, test-only code harus dicatat."
        ),
        "checks": [
            "Dead code / feature flag disabled → catat, jangan flag sebagai aktif",
            "Hanya exploitable dengan precondition khusus (misal: DEBUG=True) → sebut eksplisit",
        ],
    },
    "Rule#5": {
        "title": "Cite specifics",
        "summary": (
            "Setiap finding WAJIB menyebut exact file, line, "
            "dan tainted-input-to-sink path."
        ),
        "checks": [
            "File dan line number wajib ada",
            "Assumption disampaikan eksplisit (misal: 'assumes unauthenticated endpoint')",
        ],
    },
    "Rule#6": {
        "title": "Use calibrated severity/confidence language",
        "summary": (
            "Gunakan level confidence: Confirmed / Likely / Possible / Theoretical. "
            "Jangan gunakan 'critical' atau 'high severity' kecuali exploitability "
            "dan impact keduanya jelas terbukti."
        ),
        "checks": [
            "HIGH/CRITICAL hanya jika exploitability + impact keduanya established",
            "Gunakan confidence level secara eksplisit di setiap finding",
        ],
    },
    "Rule#7": {
        "title": "When uncertain, ask or flag as 'needs verification'",
        "summary": (
            "Jika tidak bisa trace data flow atau konfirmasi mitigasi, "
            "katakan eksplisit. Prefer 'perlu verifikasi' daripada false alarm."
        ),
        "checks": [
            "Uncertainty harus di-flag eksplisit, bukan di-report sebagai confirmed vuln",
            "'this looks worth a second look because X, but I couldn't confirm Y'",
        ],
    },
    "Rule#8": {
        "title": "Don't double-count framework-handled classes of bugs",
        "summary": (
            "Jangan flag XSS/SQLi/CSRF sebagai vulnerability hanya karena app "
            "menggunakan raw HTML/SQL/forms, jika standard usage pattern "
            "framework sudah mitigasi kelas tersebut by default."
        ),
        "checks": [
            "Django ORM → SQLi sudah di-handle kecuali raw() / extra() digunakan",
            "Jinja2 auto-escape → XSS sudah di-handle kecuali Markup() / |safe digunakan",
            "Laravel Blade → XSS sudah di-handle kecuali {!! !!} digunakan",
        ],
    },
}


# ─── Helper: Quick Finding Builder ───────────────────────────────────────────

def build_finding(
    vuln_type: str,
    title: str,
    severity: str,
    confidence: Confidence,
    file: str,
    line: str,
    url: str,
    parameter: str,
    sink_path: str,
    trust_boundary: TrustBoundary,
    description: str,
    evidence: str = "",
    remediation: str = "",
    existing_mitigations: str = "None found",
    framework_handled: bool = False,
    is_reachable: bool = True,
    preconditions: str = "",
    assumption: str = "",
    uncertainty_note: str = "",
    owasp_id: str = "",
) -> SecurityFinding:
    """
    Builder helper untuk membuat SecurityFinding yang sudah ter-pre-populate.
    Jalankan finding.validate() sebelum mengirim ke report engine.
    """
    checklist = VerificationChecklist(
        input_origin_verified=True,
        dataflow_traced=bool(sink_path),
        mitigation_checked=True,
        mitigation_found=bool(existing_mitigations and existing_mitigations != "None found"),
        mitigation_note=existing_mitigations,
        framework_default_checked=True,
        framework_default_mitigates=framework_handled,
        trust_boundary=trust_boundary,
        code_path_reachable=is_reachable,
        code_path_note=preconditions,
        has_special_precondition=bool(preconditions),
        precondition_note=preconditions,
        specifics_cited=bool(file and sink_path),
        file_ref=file,
        line_ref=line,
        sink_path=sink_path,
        has_uncertainty=bool(uncertainty_note),
        uncertainty_note=uncertainty_note,
    )

    status = (
        FindingStatus.REPORTED
        if checklist.is_ready_to_report()
        else FindingStatus.NEEDS_VERIFICATION
    )

    return SecurityFinding(
        vuln_type=vuln_type,
        owasp_id=owasp_id,
        title=title,
        severity=severity,
        confidence=confidence,
        file=file,
        line=line,
        url=url,
        parameter=parameter,
        sink_path=sink_path,
        trust_boundary=trust_boundary,
        is_reachable=is_reachable,
        preconditions=preconditions,
        existing_mitigations=existing_mitigations,
        framework_handled=framework_handled,
        status=status,
        uncertainty_note=uncertainty_note,
        assumption=assumption,
        description=description,
        evidence=evidence,
        remediation=remediation,
        checklist=checklist,
    )
