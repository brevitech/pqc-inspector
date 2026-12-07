from app.tls_probe import build_args, parse_output
from app.target import Target

OUT_35_HYBRID = """CONNECTED(00000003)
---
Certificate chain
 0 s:CN=example.com
-----BEGIN CERTIFICATE-----
MIIB
-----END CERTIFICATE-----
---
Server certificate
subject=CN=example.com
---
No client certificate CA names sent
Negotiated TLS1.3 group: X25519MLKEM768
---
SSL handshake has read 5012 bytes and written 1594 bytes
Verification: OK
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Server public key is 256 bit
Verify return code: 0 (ok)
---
"""

OUT_TLS12 = """CONNECTED(00000003)
---
Peer signing digest: SHA256
Peer signature type: RSA-PSS
Server Temp Key: X25519, 253 bits
---
New, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256
SSL-Session:
    Protocol  : TLSv1.2
    Cipher    : ECDHE-RSA-AES128-GCM-SHA256
    Verify return code: 21 (unable to verify the first certificate)
"""

OUT_ECDH = "Server Temp Key: ECDH, prime256v1, 256 bits\nNew, TLSv1.2, Cipher is ECDHE-ECDSA-AES256-GCM-SHA384\n"

OUT_FAIL = """CONNECTED(00000003)
40C7:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure
---
no peer certificate available
---
New, (NONE), Cipher is (NONE)
"""


def test_hybrid():
    h = parse_output(OUT_35_HYBRID)
    assert h.ok and h.protocol == "TLSv1.3" and h.group == "X25519MLKEM768" and h.cipher == "TLS_AES_256_GCM_SHA384"
    assert h.verify_code == 0 and h.leaf_pem.startswith("-----BEGIN CERTIFICATE-----")


def test_tls12():
    h = parse_output(OUT_TLS12)
    assert h.ok and h.protocol == "TLSv1.2" and h.group == "X25519" and h.verify_code == 21


def test_ecdh_named_curve():
    assert parse_output(OUT_ECDH).group == "prime256v1"


def test_failure():
    assert not parse_output(OUT_FAIL).ok


def test_args_use_pinned_ip_and_sni():
    a = build_args(Target("example.com", 443, "93.184.216.34"), groups="X25519MLKEM768", version="tls1_3")
    assert a[1:4] == ["s_client", "-connect", "93.184.216.34:443"]
    assert a[a.index("-servername") + 1] == "example.com" and "-tls1_3" in a
    assert build_args(Target("example.com", 443, "2606:4700::1"))[3] == "[2606:4700::1]:443"
    legacy = build_args(Target("example.com", 443, "1.2.3.4"), version="tls1")
    assert "@SECLEVEL=0" in legacy[-1]
