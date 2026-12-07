import pytest

from app.target import Target, TargetError, is_public, parse_target, resolve


@pytest.mark.parametrize(
    "raw,host,port",
    [
        ("example.com", "example.com", 443),
        ("https://Example.COM/path?q=1", "example.com", 443),
        ("example.com:8443", "example.com", 8443),
        ("bücher.de", "xn--bcher-kva.de", 443),
        ("8.8.8.8", "8.8.8.8", 443),
    ],
)
def test_parse_ok(raw, host, port):
    t = parse_target(raw)
    assert (t.host, t.port) == (host, port)


@pytest.mark.parametrize(
    "raw",
    ["", "http://example.com", "example.com:22", "user:pw@example.com", "localhost", "printer.local", "foo", "a..b", "-a.com", "ftp://x.com", "x" * 400],
)
def test_parse_rejects(raw):
    with pytest.raises(TargetError):
        parse_target(raw)


@pytest.mark.parametrize(
    "ip,ok",
    [("8.8.8.8", True), ("10.0.0.1", False), ("127.0.0.1", False), ("169.254.169.254", False), ("192.168.1.1", False),
     ("100.64.0.1", False), ("::1", False), ("fd00::1", False), ("::ffff:10.0.0.1", False), ("2606:4700::1111", True), ("224.0.0.1", False)],
)
def test_is_public(ip, ok):
    assert is_public(ip) is ok


def test_resolve_blocks_private_literal():
    with pytest.raises(TargetError):
        resolve(parse_target("https://127.0.0.1"))
    with pytest.raises(TargetError):
        resolve(parse_target("169.254.169.254"))


def test_resolve_blocks_private_dns(monkeypatch):
    import socket

    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443)), (2, 1, 6, "", ("10.1.2.3", 443))])
    with pytest.raises(TargetError):
        resolve(parse_target("rebind.example.com"))


def test_resolve_pins_ip(monkeypatch):
    import socket

    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(10, 1, 6, "", ("2606:4700::1", 443, 0, 0)), (2, 1, 6, "", ("93.184.216.34", 443))])
    assert resolve(parse_target("example.com")) == Target("example.com", 443, "93.184.216.34")
