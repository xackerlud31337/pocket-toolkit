import requests
import socket
import ssl
from datetime import datetime, timezone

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

def check_tls(target, port=443):
    host = target.removeprefix("https://").removeprefix("http://").split("/")[0]
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=10) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
            version = tls.version()

    expires = datetime.fromtimestamp(
        ssl.cert_time_to_seconds(cert["notAfter"]), tz=timezone.utc
    )
    days_left = (expires - datetime.now(timezone.utc)).days
    issuer = dict(item[0] for item in cert["issuer"]).get(
        "organizationName", "unknown"
    )
    return {
        "issuer": issuer,
        "version": version,
        "expires": expires,
        "days_left": days_left,
    }

EXPOSED_PATHS = {
    "/.git/HEAD": lambda body: body.startswith("ref:"),
    "/.git/config": lambda body: "[core]" in body,
    "/.env": lambda body: "=" in body and "<html" not in body.lower(),
    "/.DS_Store": lambda body: "Bud1" in body[:16],
}


def check_exposed(target):
    base = target if target.startswith("http") else f"https://{target}"
    base = base.rstrip("/")
    found = []
    for path, looks_real in EXPOSED_PATHS.items():
        try:
            response = requests.get(base + path, timeout=10, allow_redirects=False)
        except requests.RequestException:
            continue
        if response.status_code == 200 and looks_real(response.text):
            found.append(path)
    return found

def grade(headers, tls, exposed):
    score = 10 * sum(present for _, present, _ in headers)  # up to 60
    if tls["days_left"] >= 14:
        score += 10
    if tls["version"] in ("TLSv1.2", "TLSv1.3"):
        score += 10
    if not exposed:
        score += 20

    for limit, letter in ((90, "A"), (75, "B"), (60, "C"), (40, "D")):
        if score >= limit:
            return score, letter
    return score, "F"

def run(target):
    try:
        results = check_headers(target)
        tls = check_tls(target)
    except (requests.exceptions.SSLError, ssl.SSLCertVerificationError):
        print(f"[FAIL] {target} has an invalid TLS certificate")
        print("       (expired, self-signed or issued for another domain)")
        print("\nGrade: F (0/100)")
        return
    except (requests.RequestException, OSError):
        print(f"Could not connect to {target}.")
        print("Check the domain name and your internet connection.")
        return

    print(f"Security headers for {target}\n")
    for header, present, purpose in results:
        mark = "OK     " if present else "MISSING"
        print(f"  [{mark}] {header} - {purpose}")
    found = sum(present for _, present, _ in results)
    print(f"\n{found}/{len(results)} headers present")

    print("\nTLS certificate\n")
    print(f"  Issuer:   {tls['issuer']}")
    print(f"  Protocol: {tls['version']}")
    print(f"  Expires:  {tls['expires']:%Y-%m-%d} ({tls['days_left']} days left)")
    if tls["days_left"] < 14:
        print("  [WARNING] certificate expires soon")

    exposed = check_exposed(target)
    print("\nExposed files\n")
    if exposed:
        for path in exposed:
            print(f"  [EXPOSED] {path}")
    else:
        print(f"  None found ({len(EXPOSED_PATHS)} paths checked)")

    score, letter = grade(results, tls, exposed)
    print(f"\nGrade: {letter} ({score}/100)")