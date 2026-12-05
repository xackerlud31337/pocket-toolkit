import requests

SECURITY_HEADERS = {
    "Strict-Transport-Security": "forces HTTPS",
    "Content-Security-Policy": "limits which scripts can run (XSS defence)",
    "X-Frame-Options": "blocks clickjacking",
    "X-Content-Type-Options": "stops MIME sniffing",
    "Referrer-Policy": "controls referrer leakage",
    "Permissions-Policy": "restricts browser features",
}


def check_headers(target):
    url = target if target.startswith("http") else f"https://{target}"
    response = requests.get(url, timeout=10)
    return [
        (header, header in response.headers, purpose)
        for header, purpose in SECURITY_HEADERS.items()
    ]


def run(target):
    print(f"Security headers for {target}\n")
    results = check_headers(target)
    for header, present, purpose in results:
        mark = "OK     " if present else "MISSING"
        print(f"  [{mark}] {header} - {purpose}")
    found = sum(present for _, present, _ in results)
    print(f"\n{found}/{len(results)} headers present")