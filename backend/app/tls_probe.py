"""Run TLS handshakes with the OpenSSL CLI (3.5+ for ML-KEM hybrid groups) and parse the output.

The OpenSSL CLI is used because Python's ssl module cannot offer or report
post-quantum key-exchange groups. Arguments are passed as a list (no shell).
"""
from __future__ import annotations

import asyncio
import os
import re
from dataclasses import dataclass, field

from .target import Target

OPENSSL = os.environ.get("OPENSSL_BIN", "openssl")
HANDSHAKE_TIMEOUT = float(os.environ.get("HANDSHAKE_TIMEOUT", "8"))

HYBRID_GROUPS = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"]
CLASSICAL_GROUPS = ["X25519", "secp256r1", "secp384r1", "ffdhe2048"]
# What a modern PQ-capable client (e.g. Chrome) offers.
DEFAULT_GROUPS = ":".join(["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"])

_LEGACY_CIPHERS = "DEFAULT:@SECLEVEL=0"


@dataclass
class Handshake:
    ok: bool
    protocol: str | None = None
    cipher: str | None = None
    group: str | None = None
    verify_code: int | None = None
    verify_text: str | None = None
    leaf_pem: str | None = None
    error: str | None = None
    raw_tail: str = field(default="", repr=False)


_RE_CIPHER = re.compile(r"Cipher is (\S+)|^\s*Cipher\s*:\s*(\S+)", re.M)
_RE_PROTO = re.compile(r"^\s*Protocol\s*:\s*(\S+)", re.M)
_RE_NEW = re.compile(r"^(?:New|Reused), (TLSv[\d.]+|SSLv\d)", re.M)
_RE_GROUP = re.compile(r"Negotiated TLS1\.3 group:\s*(\S+)")
_RE_TEMP = re.compile(r"(?:Peer|Server) Temp Key:\s*([^,\n]+)(?:,\s*([^,\n]+))?")
_RE_VERIFY = re.compile(r"Verify return code:\s*(\d+)\s*\(([^)]*)\)")
_RE_PEM = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)


def parse_output(out: str) -> Handshake:
    m = _RE_CIPHER.search(out)
    cipher = (m.group(1) or m.group(2)) if m else None
    if not cipher or cipher in ("(NONE)", "0000"):
        return Handshake(ok=False, error="handshake failed", raw_tail=out[-400:])
    proto = None
    if (m := _RE_PROTO.search(out)) or (m := _RE_NEW.search(out)):
        proto = m.group(1)
    group = None
    if m := _RE_GROUP.search(out):
        group = m.group(1)
    elif m := _RE_TEMP.search(out):
        a, b = m.group(1).strip(), (m.group(2) or "").strip()
        # "ECDH, prime256v1, 256 bits" -> prime256v1 ; "X25519, 253 bits" -> X25519
        group = b if a in ("ECDH", "DH") and b and "bits" not in b else a
    verify = _RE_VERIFY.search(out)
    pem = _RE_PEM.search(out)
    return Handshake(
        ok=True,
        protocol=proto,
        cipher=cipher,
        group=group,
        verify_code=int(verify.group(1)) if verify else None,
        verify_text=verify.group(2) if verify else None,
        leaf_pem=pem.group(0) if pem else None,
        raw_tail=out[-400:],
    )


def build_args(t: Target, *, groups: str | None = None, version: str | None = None, show_certs: bool = False) -> list[str]:
    ip = t.ip or t.host
    connect = f"[{ip}]:{t.port}" if ":" in ip else f"{ip}:{t.port}"
    args = [OPENSSL, "s_client", "-connect", connect]
    if not t.is_ip_literal:
        args += ["-servername", t.host, "-verify_hostname", t.host]
    if groups:
        args += ["-groups", groups]
    if version:
        args.append(f"-{version}")
        if version in ("tls1", "tls1_1"):
            args += ["-cipher", _LEGACY_CIPHERS]
    if show_certs:
        args.append("-showcerts")
    return args


async def handshake(t: Target, **kw) -> Handshake:
    args = build_args(t, **kw)
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
    except FileNotFoundError:
        return Handshake(ok=False, error="openssl binary not found")
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=HANDSHAKE_TIMEOUT)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return Handshake(ok=False, error="timeout")
    text = out[:200_000].decode("utf-8", "replace")
    hs = parse_output(text)
    if not hs.ok and ("unknown option" in text or "Call to SSL_CONF_cmd" in text or "Error with command" in text):
        hs.error = "unsupported by local OpenSSL"
    return hs


async def openssl_version() -> str:
    try:
        proc = await asyncio.create_subprocess_exec(OPENSSL, "version", stdout=asyncio.subprocess.PIPE)
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=5)
        return out.decode().strip()
    except Exception:  # noqa: BLE001
        return "unknown"


@dataclass
class ProbeSet:
    default: Handshake
    hybrid: dict[str, Handshake]
    versions: dict[str, Handshake]


async def probe(t: Target) -> ProbeSet:
    versions = ["tls1_3", "tls1_2", "tls1_1", "tls1"]
    tasks = [handshake(t, groups=DEFAULT_GROUPS, show_certs=True)]
    tasks += [handshake(t, groups=g, version="tls1_3") for g in HYBRID_GROUPS]
    tasks += [handshake(t, version=v) for v in versions]
    res = list(await asyncio.gather(*tasks))
    if not res[0].ok and res[0].error == "unsupported by local OpenSSL":
        # Older OpenSSL without ML-KEM: still assess with a classical offer.
        res[0] = await handshake(t, groups=":".join(CLASSICAL_GROUPS[:3]), show_certs=True)
    return ProbeSet(
        default=res[0],
        hybrid=dict(zip(HYBRID_GROUPS, res[1 : 1 + len(HYBRID_GROUPS)])),
        versions=dict(zip(versions, res[1 + len(HYBRID_GROUPS) :])),
    )
