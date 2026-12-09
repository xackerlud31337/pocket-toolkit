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