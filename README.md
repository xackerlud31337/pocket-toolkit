# pocket-toolkit

A command-line security toolkit written in Python. Built on a Mac,
designed to also run on a phone through iSH.

## Features

- `ptk audit <domain>`: website security report
  - Security headers (HSTS, CSP, X-Frame-Options and more)
  - TLS certificate: issuer, protocol, days until expiry
  - Exposed files (`/.git/`, `/.env`, `.DS_Store`), verified by content
    to avoid false positives
  - Overall grade from A to F
- `ptk recon <domain>`: subdomain discovery (in progress)
- `ptk map`: local network mapper
  - Detects your network and scans it in parallel for common open ports
  - Guesses each device's type (router, printer, iPhone and more)
  - Refuses to scan public networks

## Install

```
git clone https://github.com/xackerlud31337/pocket-toolkit
cd pocket-toolkit
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

## Usage

```
$ ptk audit github.com
Security headers for github.com

  [OK     ] Strict-Transport-Security - forces HTTPS
  [OK     ] Content-Security-Policy - limits which scripts can run (XSS defence)
  [OK     ] X-Frame-Options - blocks clickjacking
  [OK     ] X-Content-Type-Options - stops MIME sniffing
  [OK     ] Referrer-Policy - controls referrer leakage
  [MISSING] Permissions-Policy - restricts browser features

5/6 headers present

TLS certificate

  Issuer:   Sectigo Limited
  Protocol: TLSv1.3
  Expires:  2027-01-27 (49 days left)

Exposed files

  None found (4 paths checked)

Grade: A (90/100)
```

A site with no security headers scores lower:

```
$ ptk audit example.com
...
0/6 headers present
...
Grade: D (40/100)
```

Map the devices on your own network:

```
$ ptk map
$ ptk map --network 192.168.1.0/24
```

## Tests

```
pip install pytest
python -m pytest
```

## Disclaimer

Only scan systems you own or have permission to test.