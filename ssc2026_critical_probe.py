"""
SSC 2026 - CRITICAL PROBE: edlink exposed endpoints + robots.txt contents
edlink mengembalikan 200 pada SEMUA endpoint API termasuk /swagger.json dan /graphql!
"""
import requests
import json
from urllib3.exceptions import InsecureRequestWarning
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

S = requests.Session()
S.verify = False
S.timeout = 12

BASE = "https://edlink.ssc.sevimaplatform.com"

# Endpoint yang dapat 200 dari probe sebelumnya
FOUND_ENDPOINTS = [
    "/api", "/api/v1", "/api/v2",
    "/api/v1/users", "/api/v1/students", "/api/v1/courses",
    "/api/v1/auth", "/api/v1/login", "/api/v1/profile",
    "/api/v1/me", "/api/me", "/api/user",
    "/api/status", "/api/health",
    "/health", "/status", "/version", "/info",
    "/robots.txt", "/sitemap.xml",
    "/swagger", "/swagger-ui", "/swagger.json",
    "/openapi.json", "/docs", "/graphql", "/api/graphql",
]

# univ-a/b ada /docs/
UNIV_SPECIAL = [
    ("univ-a", "https://universitas-a.ssc.sevimaplatform.com/docs/"),
    ("univ-b", "https://universitas-b.ssc.sevimaplatform.com/docs/"),
]

# robots.txt pada semua target
ROBOTS_TARGETS = [
    ("sso",    "https://sso.ssc.sevimaplatform.com/robots.txt"),
    ("api",    "https://api-edlink.ssc.sevimaplatform.com/robots.txt"),
    ("edlink", "https://edlink.ssc.sevimaplatform.com/robots.txt"),
    ("cbt",    "https://cbt.ssc.sevimaplatform.com/robots.txt"),
]


def deep_probe_edlink():
    print("\n" + "="*65)
    print("  DEEP PROBE: edlink.ssc.sevimaplatform.com")
    print("  (semua endpoint return 200 — ini sangat tidak normal!)")
    print("="*65)

    critical = []
    for path in FOUND_ENDPOINTS:
        url = BASE + path
        try:
            r = S.get(url, allow_redirects=True)
            ct = r.headers.get("Content-Type", "")
            size = len(r.content)

            print(f"\n  [{r.status_code}] {path}")
            print(f"    Content-Type : {ct}")
            print(f"    Size         : {size} bytes")
            print(f"    Final URL    : {r.url}")

            # Jika JSON, tampilkan isi
            if "json" in ct:
                try:
                    data = r.json()
                    print(f"    JSON response:")
                    if isinstance(data, dict):
                        for k, v in list(data.items())[:10]:
                            print(f"      {k}: {str(v)[:80]}")
                        critical.append({"path": path, "type": "json_response", "keys": list(data.keys())})
                    elif isinstance(data, list):
                        print(f"      Array dengan {len(data)} items")
                        if data:
                            print(f"      Item[0]: {str(data[0])[:120]}")
                        critical.append({"path": path, "type": "json_array", "count": len(data)})
                except Exception:
                    print(f"    (parse JSON gagal)")

            # Swagger / OpenAPI
            elif path in ["/swagger.json", "/openapi.json"]:
                body = r.text[:500]
                print(f"    Content snippet:\n      {body}")
                critical.append({"path": path, "type": "api_docs", "snippet": body[:200]})

            # GraphQL
            elif path in ["/graphql", "/api/graphql"]:
                # Test introspection
                try:
                    ir = S.post(url,
                               json={"query": "{__schema{types{name}}}"},
                               headers={"Content-Type": "application/json"})
                    ict = ir.headers.get("Content-Type", "")
                    print(f"    GraphQL introspection -> status={ir.status_code}")
                    if "json" in ict:
                        try:
                            gdata = ir.json()
                            if "data" in gdata and "__schema" in str(gdata):
                                types = [t["name"] for t in gdata["data"]["__schema"]["types"] if not t["name"].startswith("__")]
                                print(f"    [!!!] GRAPHQL INTROSPECTION ENABLED!")
                                print(f"    Types: {types[:20]}")
                                critical.append({"path": path, "type": "graphql_introspection", "types": types})
                            else:
                                print(f"    Response: {str(gdata)[:200]}")
                        except Exception:
                            print(f"    Response text: {ir.text[:200]}")
                except Exception as e:
                    print(f"    GraphQL test error: {e}")

            # Health/Status/Version
            elif path in ["/health", "/status", "/version", "/info"]:
                body = r.text[:300]
                print(f"    Content: {body}")
                if any(kw in body.lower() for kw in ["version", "laravel", "php", "database", "env"]):
                    critical.append({"path": path, "type": "info_disclosure", "content": body[:200]})

        except Exception as e:
            print(f"  [ERROR] {path}: {e}")

    return critical


def check_robots():
    print("\n" + "="*65)
    print("  ROBOTS.TXT CONTENTS")
    print("="*65)

    for name, url in ROBOTS_TARGETS:
        print(f"\n  [{name}] {url}")
        try:
            r = S.get(url)
            if r.status_code == 200:
                print(f"  Content:\n{r.text[:500]}")
            else:
                print(f"  Status: {r.status_code}")
        except Exception as e:
            print(f"  Error: {e}")


def check_univ_docs():
    print("\n" + "="*65)
    print("  UNIV-A/B /docs/ - Possible API Documentation")
    print("="*65)

    for name, url in UNIV_SPECIAL:
        print(f"\n  [{name}] {url}")
        try:
            r = S.get(url, allow_redirects=True)
            ct = r.headers.get("Content-Type", "")
            print(f"  Status: {r.status_code} | CT: {ct}")
            print(f"  Final: {r.url}")
            if r.status_code == 200:
                body = r.text[:500]
                print(f"  Content snippet: {body}")
        except Exception as e:
            print(f"  Error: {e}")


def check_cbt_directlogin():
    """CBT redirect ke /directlogin - cek apa isinya dan endpoint sekitar."""
    print("\n" + "="*65)
    print("  CBT: /directlogin Analysis")
    print("="*65)

    base = "https://cbt.ssc.sevimaplatform.com"
    paths = [
        "/directlogin",
        "/api/login",
        "/api/v1/login",
        "/login",
        "/api/exams",
        "/api/v1/exams",
        "/api/questions",
        "/api/results",
    ]
    for path in paths:
        url = base + path
        try:
            r = S.get(url, allow_redirects=False)
            if r.status_code != 404:
                loc = r.headers.get("Location", "")
                ct = r.headers.get("Content-Type", "")
                print(f"  [{r.status_code}] {path} | {ct} | -> {loc}")
                if r.status_code == 200 and "json" in ct:
                    try:
                        d = r.json()
                        print(f"    JSON: {str(d)[:200]}")
                    except Exception:
                        pass
        except Exception as e:
            print(f"  [ERROR] {path}: {e}")


def main():
    print("\n" + "="*65)
    print("  SSC 2026 - CRITICAL ANALYSIS")
    print("  edlink returns 200 on ALL endpoints - investigating...")
    print("="*65)

    check_robots()
    critical = deep_probe_edlink()
    check_univ_docs()
    check_cbt_directlogin()

    print("\n" + "="*65)
    print("  CRITICAL FINDINGS:")
    print("="*65)
    if critical:
        for c in critical:
            print(f"  - {c}")
    else:
        print("  (edlink mungkin SPA yang return index.html untuk semua route)")

    with open("reports/ssc2026_critical_probe.json", "w") as f:
        json.dump({"critical": critical}, f, indent=2)
    print(f"\n  Saved: reports/ssc2026_critical_probe.json")


if __name__ == "__main__":
    main()
