"""
SSC 2026 - Quick Scanner
Scan semua target untuk headers, CORS, dan tech stack
"""
import requests
import sys
from urllib3.exceptions import InsecureRequestWarning
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

TARGETS = [
    ("sso",    "https://sso.ssc.sevimaplatform.com"),
    ("api",    "https://api-edlink.ssc.sevimaplatform.com"),
    ("edlink", "https://edlink.ssc.sevimaplatform.com"),
    ("cbt",    "https://cbt.ssc.sevimaplatform.com"),
    ("univ-a", "https://universitas-a.ssc.sevimaplatform.com"),
    ("univ-b", "https://universitas-b.ssc.sevimaplatform.com"),
]

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

INFO_HEADERS = ["Server", "X-Powered-By", "X-Generator", "X-AspNet-Version", "Via"]

CORS_ORIGINS_TO_TEST = [
    "https://evil.com",
    "null",
    "https://evil.ssc.sevimaplatform.com",
]


def check_cors(url):
    findings = []
    for origin in CORS_ORIGINS_TO_TEST:
        try:
            headers = {"Origin": origin}
            r = requests.options(url, headers=headers, timeout=8, verify=False)
            acao = r.headers.get("Access-Control-Allow-Origin", "")
            acac = r.headers.get("Access-Control-Allow-Credentials", "")
            if acao:
                vuln = False
                if acao == "*":
                    findings.append(f"  [!] CORS WILDCARD: Origin={origin} -> ACAO=*")
                    vuln = True
                elif acao == origin:
                    findings.append(f"  [!] CORS REFLECTED: Origin={origin} -> ACAO={acao}")
                    vuln = True
                if vuln and acac.lower() == "true":
                    findings.append(f"      + Allow-Credentials: true  -> CRITICAL!")
        except Exception:
            pass
    return findings


def scan_target(name, url):
    print(f"\n{'='*65}")
    print(f"  TARGET: [{name.upper()}] {url}")
    print(f"{'='*65}")

    try:
        r = requests.get(url, timeout=10, verify=False, allow_redirects=True)
        print(f"  Status  : {r.status_code}")
        print(f"  Final   : {r.url}")
        h = r.headers

        # Server info disclosure
        print(f"\n  [INFO DISCLOSURE]")
        found_info = False
        for hdr in INFO_HEADERS:
            if hdr in h:
                print(f"    {hdr}: {h[hdr]}")
                found_info = True
        if not found_info:
            print("    (none found)")

        # Missing security headers
        print(f"\n  [SECURITY HEADERS]")
        missing = [hdr for hdr in SECURITY_HEADERS if hdr not in h]
        present = [hdr for hdr in SECURITY_HEADERS if hdr in h]
        for hdr in present:
            print(f"    OK  {hdr}: {h[hdr][:60]}")
        for hdr in missing:
            print(f"    MISSING  {hdr}  <-- TEMUAN VALID")

        # CORS
        print(f"\n  [CORS TEST]")
        cors_findings = check_cors(url)
        if cors_findings:
            for cf in cors_findings:
                print(cf)
        else:
            print("    Tidak ada CORS misconfiguration yang jelas")

        # API endpoints hint
        if r.url != url:
            print(f"\n  [REDIRECT] {url} -> {r.url}")

        # Content-Type
        ct = h.get("Content-Type", "")
        print(f"\n  [TECH] Content-Type: {ct}")

        # Check for API response
        if "application/json" in ct:
            print(f"  [!] Endpoint ini merespon JSON tanpa auth!")
            try:
                data = r.json()
                keys = list(data.keys()) if isinstance(data, dict) else type(data).__name__
                print(f"      Response keys: {keys}")
            except Exception:
                pass

        return True

    except requests.exceptions.ConnectionError:
        print(f"  [ERROR] Tidak bisa konek - target mungkin belum aktif")
        return False
    except Exception as e:
        print(f"  [ERROR] {e}")
        return False


def main():
    print("\n" + "="*65)
    print("  SSC 2026 - All Targets Quick Scan")
    print("  Authorized Lab: *.ssc.sevimaplatform.com")
    print("="*65)

    reachable = 0
    for name, url in TARGETS:
        ok = scan_target(name, url)
        if ok:
            reachable += 1

    print(f"\n\n{'='*65}")
    print(f"  SUMMARY: {reachable}/{len(TARGETS)} target reachable")
    print("="*65)


if __name__ == "__main__":
    main()
