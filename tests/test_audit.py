from pt import audit


class FakeResponse:
    def __init__(self, headers):
        self.headers = headers


def test_detects_present_and_missing_headers(monkeypatch):
    fake = FakeResponse({"Strict-Transport-Security": "max-age=31536000"})
    monkeypatch.setattr(audit.requests, "get", lambda url, timeout: fake)

    results = {h: present for h, present, _ in audit.check_headers("example.com")}

    assert results["Strict-Transport-Security"] is True
    assert results["Content-Security-Policy"] is False


def test_adds_https_when_missing(monkeypatch):
    seen = {}

    def fake_get(url, timeout):
        seen["url"] = url
        return FakeResponse({})

    monkeypatch.setattr(audit.requests, "get", fake_get)
    audit.check_headers("example.com")

    assert seen["url"] == "https://example.com"
    
def test_keeps_existing_https(monkeypatch):
    seen = {}

    def fake_get(url, timeout):
        seen["url"] = url
        return FakeResponse({})

    monkeypatch.setattr(audit.requests, "get", fake_get)
    audit.check_headers("https://example.com")

    assert seen["url"] == "https://example.com"
    
def test_grade_perfect_site():
    headers = [(h, True, "") for h in audit.SECURITY_HEADERS]
    tls = {"days_left": 60, "version": "TLSv1.3"}

    assert audit.grade(headers, tls, []) == (100, "A")
    
def test_run_reports_invalid_certificate(monkeypatch, capsys):
    def broken(target):
        raise audit.requests.exceptions.SSLError("certificate expired")

    monkeypatch.setattr(audit, "check_headers", broken)
    audit.run("expired.example.com")

    output = capsys.readouterr().out
    assert "invalid TLS certificate" in output
    assert "Grade: F" in output


def test_run_handles_unreachable_host(monkeypatch, capsys):
    def broken(target):
        raise audit.requests.exceptions.ConnectionError("no such host")

    monkeypatch.setattr(audit, "check_headers", broken)
    audit.run("does-not-exist.example")

    assert "Could not connect" in capsys.readouterr().out