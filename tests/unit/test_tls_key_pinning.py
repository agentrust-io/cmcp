"""Key pinning, certificate pinning and backup pins, against real TLS servers.

A renewal with the same key keeps a key pin and breaks a certificate pin; a
backup pin lets a planned key rotation through; a key-pinned entry written
before key pinning was enforced still holds a certificate hash and keeps
working, with a warning, until it is regenerated.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import ipaddress
import logging
import shutil
import ssl
import subprocess
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from cmcp_runtime.errors import UpstreamUnavailable
from cmcp_runtime.mcp import tls_pinning
from tests.unit.test_tls_pinning import _make_proxy, _MockMCPHandler, _QuietHTTPServer

_NOW = datetime.datetime.now(datetime.UTC)
_CA_KEY = ec.generate_private_key(ec.SECP256R1())
_CA_NAME = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
_CA = (
    x509.CertificateBuilder()
    .subject_name(_CA_NAME).issuer_name(_CA_NAME).public_key(_CA_KEY.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(_NOW - datetime.timedelta(minutes=5))
    .not_valid_after(_NOW + datetime.timedelta(hours=2))
    .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
    # What X.509 strict verification requires of a CA, as a real CA sets it.
    .add_extension(x509.KeyUsage(
        digital_signature=False, content_commitment=False, key_encipherment=False,
        data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
        encipher_only=False, decipher_only=False), critical=True)
    .add_extension(x509.SubjectKeyIdentifier.from_public_key(_CA_KEY.public_key()),
                   critical=False)
    .sign(_CA_KEY, hashes.SHA256())
)


def _cert(key: ec.EllipticCurvePrivateKey) -> x509.Certificate:
    """A certificate the test CA issues for *key*: each call is a new certificate
    (another serial), so issuing twice for one key is a renewal."""
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
        .issuer_name(_CA_NAME).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_NOW - datetime.timedelta(minutes=5))
        .not_valid_after(_NOW + datetime.timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName(
            [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(_CA_KEY.public_key()),
                       critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                       critical=False)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
                       critical=False)
        .sign(_CA_KEY, hashes.SHA256())
    )


class _Server:
    """One TLS server per certificate; all of them trusted by the CA check."""

    def __init__(self, tmp_path, key, cert, name):
        # A certificate, or its DER bytes as built by hand.
        self.der = cert if isinstance(cert, bytes) else cert.public_bytes(serialization.Encoding.DER)
        self.cert_file = tmp_path / f"{name}.pem"
        key_file = tmp_path / f"{name}.key"
        self.cert_file.write_text(ssl.DER_cert_to_PEM_cert(self.der))
        key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                               serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
        self.server = _QuietHTTPServer(("127.0.0.1", 0), _MockMCPHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(str(self.cert_file), str(key_file))
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"https://127.0.0.1:{self.server.server_port}/mcp"

    @property
    def key_pin(self) -> str:
        return tls_pinning.key_fingerprint_from_der(self.der)

    @property
    def cert_pin(self) -> str:
        return tls_pinning.fingerprint_from_der(self.der)


@pytest.fixture
def servers(tmp_path, monkeypatch):
    """`old`: key K, first certificate. `renewed`: key K, a new certificate.
    `rotated`: a new key."""
    key, other_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    made = {
        "old": _Server(tmp_path, key, _cert(key), "old"),
        "renewed": _Server(tmp_path, key, _cert(key), "renewed"),
        "rotated": _Server(tmp_path, other_key, _cert(other_key), "rotated"),
    }
    bundle = tmp_path / "ca.pem"  # only the CA is trusted, as in a real deployment
    bundle.write_bytes(_CA.public_bytes(serialization.Encoding.PEM))
    def strict() -> ssl.SSLContext:
        # As Python 3.13 (and current 3.11, 3.12) verifies by default: X.509 strict.
        context = ssl.create_default_context(cafile=str(bundle))
        context.verify_flags |= ssl.VERIFY_X509_STRICT
        return context

    monkeypatch.setattr(tls_pinning, "default_ssl_context", strict)
    yield made
    for s in made.values():
        s.server.shutdown()


async def _call(url: str, pin: str, mode: str, next_pins: tuple[str, ...] = ()) -> str:
    proxy, entry = _make_proxy(url, pin, rotation_mode=mode, next_fingerprints=next_pins)
    return await proxy._forward_to_upstream("c1", entry, "test.echo", {})


async def test_a_key_pin_survives_a_renewal_with_the_same_key(servers):
    pin = servers["old"].key_pin
    assert servers["renewed"].key_pin == pin
    assert await _call(servers["old"].url, pin, "key-pinned") == "echo:test.echo"
    assert await _call(servers["renewed"].url, pin, "key-pinned") == "echo:test.echo"
    with pytest.raises(UpstreamUnavailable, match="fingerprint does not match"):
        await _call(servers["rotated"].url, pin, "key-pinned")


async def test_a_certificate_pin_breaks_at_any_renewal(servers):
    pin = servers["old"].cert_pin
    assert await _call(servers["old"].url, pin, "cert-pinned") == "echo:test.echo"
    with pytest.raises(UpstreamUnavailable, match="fingerprint does not match"):
        await _call(servers["renewed"].url, pin, "cert-pinned")


async def test_a_key_pin_is_not_a_certificate_pin(servers):
    with pytest.raises(UpstreamUnavailable, match="fingerprint does not match"):
        await _call(servers["old"].url, servers["old"].key_pin, "cert-pinned")


async def test_a_backup_pin_lets_a_planned_rotation_through(servers):
    current, upcoming = servers["old"].key_pin, servers["rotated"].key_pin
    assert await _call(servers["rotated"].url, current, "key-pinned", (upcoming,)) == "echo:test.echo"
    assert await _call(servers["old"].url, current, "key-pinned", (upcoming,)) == "echo:test.echo"
    other = "SHA256:" + base64.b64encode(hashlib.sha256(b"x").digest()).decode()
    with pytest.raises(UpstreamUnavailable, match="fingerprint does not match"):
        await _call(servers["rotated"].url, current, "key-pinned", (other,))


async def test_a_legacy_key_pinned_entry_still_works_and_says_so(servers, caplog):
    """Written before key pinning was enforced: key-pinned, but a certificate hash."""
    legacy = servers["old"].cert_pin
    with caplog.at_level(logging.WARNING, logger="cmcp_runtime.mcp.tls_pinning"):
        assert await _call(servers["old"].url, legacy, "key-pinned") == "echo:test.echo"
        assert await _call(servers["old"].url, legacy, "key-pinned") == "echo:test.echo"
    warnings = [r for r in caplog.records if "holds a certificate hash" in r.getMessage()]
    assert len(warnings) == 1 and servers["old"].key_pin in warnings[0].getMessage()
    # As before, it breaks at the next renewal.
    with pytest.raises(UpstreamUnavailable, match="fingerprint does not match"):
        await _call(servers["renewed"].url, legacy, "key-pinned")


@pytest.mark.parametrize(
    "mode, next_pins",
    [("pinned-somehow", ()), ("key-pinned", ("SHA256:not-a-pin",))],
)
async def test_a_malformed_pin_or_mode_fails_closed(servers, mode, next_pins):
    with pytest.raises(UpstreamUnavailable, match="malformed"):
        await _call(servers["old"].url, servers["old"].key_pin, mode, next_pins)


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")
def test_the_key_pin_is_rfc_7469_pin_sha256(servers):
    """Computed independently with openssl, as RFC 7469 section 2.4 describes."""
    pem = servers["old"].cert_file.read_bytes()
    spki = subprocess.run(
        "openssl x509 -pubkey -noout | openssl pkey -pubin -outform der",
        input=pem, shell=True, capture_output=True, check=True,  # noqa: S602 - fixed command
    ).stdout
    expected = "SHA256:" + base64.b64encode(hashlib.sha256(spki).digest()).decode()
    assert servers["old"].key_pin == expected


def test_pin_of_refuses_an_unknown_mode():
    with pytest.raises(ValueError, match="rotation_mode"):
        tls_pinning.pin_of(b"", "pinned-somehow")
    with pytest.raises(ValueError, match="rotation_mode"):
        tls_pinning.PinnedTransport("SHA256:" + "A" * 43 + "=", rotation_mode="nope")
    with pytest.raises(ValueError, match="SHA256"):
        tls_pinning.PinnedTransport("SHA256:" + "A" * 43 + "=", next_fingerprints=("x",))


# ── The catalog field ─────────────────────────────────────────────────────────


def _catalog(tmp_path, **server_changes):
    import json

    from cmcp_runtime.catalog.loader import _compute_definition_hash

    definition = {"description": "echo", "input_schema": {"type": "object"}, "output_schema": None}
    server = {"display_name": "Pinned", "url": "https://tools.example.com/mcp",
              "tls_fingerprint": "SHA256:" + "B" * 43 + "=", "transport": "streamable-http",
              "rotation_mode": "key-pinned", **server_changes}
    entry = {"tool_name": "test.echo", "server": server, "approved_definition": definition,
             "definition_hash": _compute_definition_hash(definition),
             "compliance_domain": "internal", "requires_baa": False, "sensitivity_level": "public",
             "added_at": "2026-11-21T00:00:00Z", "approved_by": "test"}
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps([entry]))
    return str(path)


def test_an_unpadded_primary_and_its_padded_backup_are_one_pin(tmp_path):
    from cmcp_runtime.catalog.loader import load_catalog
    from cmcp_runtime.errors import ConfigError

    with pytest.raises(ConfigError, match="repeats tls_fingerprint"):
        load_catalog(_catalog(tmp_path, tls_fingerprint="SHA256:" + "B" * 43,
                              next_tls_fingerprints=["SHA256:" + "B" * 43 + "="]))


@pytest.mark.parametrize("primary", ["SHA256:" + "A" * 43 + "=", "SHA256:" + "A" * 43, None])
def test_backup_pins_need_a_pinned_primary(tmp_path, primary):
    from cmcp_runtime.catalog.loader import load_catalog
    from cmcp_runtime.errors import ConfigError

    path = _catalog(tmp_path, tls_fingerprint=primary,
                    next_tls_fingerprints=["SHA256:" + "C" * 43 + "="])
    if primary is None:
        import json
        import pathlib

        file = pathlib.Path(path)
        entries = json.loads(file.read_text())
        del entries[0]["server"]["tls_fingerprint"]
        file.write_text(json.dumps(entries))
    with pytest.raises(ConfigError, match="needs a pinned tls_fingerprint|schema violation"):
        load_catalog(path)


def test_pin_key_is_what_the_matcher_compares():
    padded, bare = "SHA256:" + "B" * 43 + "=", "SHA256:" + "B" * 43
    assert tls_pinning.pin_key(padded) == tls_pinning.pin_key(bare)
    assert tls_pinning.fingerprints_equal(padded, bare)
    assert tls_pinning.pin_key("SHA256:" + "C" * 43) != tls_pinning.pin_key(bare)


def test_backup_pins_load(tmp_path):
    from cmcp_runtime.catalog.loader import load_catalog

    pins = ["SHA256:" + "C" * 43 + "=", "SHA256:" + "D" * 43 + "="]
    catalog = load_catalog(_catalog(tmp_path, next_tls_fingerprints=pins))
    assert catalog.entries["test.echo"].server.next_tls_fingerprints == tuple(pins)


@pytest.mark.parametrize(
    "pins, message",
    [
        (["SHA256:" + "B" * 43 + "="], "repeats tls_fingerprint"),
        (["SHA256:" + c * 43 + "=" for c in "CDEFG"], "schema violation"),
        (["md5:abc"], "schema violation"),
        (["SHA256:" + "C" * 43 + "="] * 2, "schema violation"),
        # The same pin with and without its padding: the matcher takes them as one.
        (["SHA256:" + "B" * 43], "repeats tls_fingerprint"),
        (["SHA256:" + "C" * 43 + "=", "SHA256:" + "C" * 43], "lists one pin twice"),
        (["SHA256:" + "C" * 43 + "=", "SHA256:" + "D" * 43, "SHA256:" + "D" * 43 + "="],
         "lists one pin twice"),
    ],
)
def test_bad_backup_pins_are_refused(tmp_path, pins, message):
    from cmcp_runtime.catalog.loader import load_catalog
    from cmcp_runtime.errors import ConfigError

    with pytest.raises(ConfigError, match=message):
        load_catalog(_catalog(tmp_path, next_tls_fingerprints=pins))


# ── The transport's own paths ─────────────────────────────────────────────────


class _Handshaken:
    """A TLS stream after the handshake, presenting *der* (None: no certificate)."""

    def __init__(self, der):
        self.der, self.closed = der, False

    def get_extra_info(self, info):
        if info != "ssl_object":
            return None
        return type("SSLObject", (), {"getpeercert": lambda _s, binary_form: self.der})()

    async def aclose(self):
        self.closed = True


class _Plain:
    """A connection before TLS: start_tls hands back *tls*."""

    def __init__(self, tls):
        self.tls = tls

    async def start_tls(self, ssl_context, server_hostname=None, timeout=None):
        return self.tls


@pytest.mark.parametrize("der", [None, b""])
async def test_a_peer_with_no_certificate_is_refused_before_any_request(der):
    tls = _Handshaken(der)
    stream = tls_pinning._PinnedStream(_Plain(tls), ("SHA256:" + "B" * 43 + "=",), "key-pinned")
    with pytest.raises(tls_pinning.TLSPinMismatchError, match="no peer certificate"):
        await stream.start_tls(ssl.create_default_context())
    assert tls.closed  # torn down: nothing was written to it


async def test_a_unix_socket_connection_is_pinned_as_well():
    class _Backend:
        async def connect_unix_socket(self, path, timeout=None, socket_options=None):
            return _Plain(_Handshaken(None))

    pins = ("SHA256:" + "B" * 43 + "=", "SHA256:" + "C" * 43 + "=")
    backend = tls_pinning._PinnedBackend(_Backend(), pins, "cert-pinned")
    stream = await backend.connect_unix_socket("/run/mcp.sock")
    assert isinstance(stream, tls_pinning._PinnedStream)
    assert (stream._pins, stream._rotation_mode) == (pins, "cert-pinned")
    with pytest.raises(tls_pinning.TLSPinMismatchError):
        await stream.start_tls(ssl.create_default_context())


# ── A certificate's key, read from its bytes ─────────────────────────────────


def _tlv(data: bytes, at: int = 0) -> tuple[int, bytes, int]:
    tag, size, at = data[at], data[at + 1], at + 2
    if size & 0x80:
        count = size & 0x7F
        size, at = int.from_bytes(data[at : at + count], "big"), at + count
    return tag, data[at : at + size], at + size


def _items(data: bytes) -> list[tuple[int, bytes]]:
    out, at = [], 0
    while at < len(data):
        tag, value, at = _tlv(data, at)
        out.append((tag, value))
    return out


def _der(tag: int, value: bytes) -> bytes:
    size = len(value)
    head = bytes([size]) if size < 0x80 else (
        bytes([0x80 | ((size.bit_length() + 7) // 8)]) + size.to_bytes((size.bit_length() + 7) // 8, "big"))
    return bytes([tag]) + head + value


def _resigned(cert: x509.Certificate, change) -> bytes:
    """*cert* with its TBSCertificate's elements changed by *change*, signed again
    by the test CA: a certificate a strict parser may refuse but OpenSSL accepts."""
    items = _items(_tlv(cert.tbs_certificate_bytes)[1])
    tbs = _der(0x30, b"".join(_der(tag, value) for tag, value in change(items)))
    signature = _CA_KEY.sign(tbs, ec.ECDSA(hashes.SHA256()))
    algorithm = _der(0x30, _der(0x06, bytes.fromhex("2a8648ce3d040302")))  # ecdsa-with-SHA256
    return _der(0x30, tbs + algorithm + _der(0x03, b"\x00" + signature))


def _explicit_default(items):
    """Write the ExtendedKeyUsage extension's critical FALSE out, which DER forbids."""
    out = []
    for tag, value in items:
        if tag == 0xA3:  # [3] extensions
            extensions = []
            for _, ext in _items(_tlv(value)[1]):
                fields = _items(ext)
                if fields[0][1] == bytes.fromhex("551d25"):  # extKeyUsage
                    fields.insert(1, (0x01, b"\x00"))
                extensions.append(_der(0x30, b"".join(_der(t, v) for t, v in fields)))
            value = _der(0x30, b"".join(extensions))
        out.append((tag, value))
    return out


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")
async def test_a_key_pin_reads_a_certificate_a_strict_parser_refuses(tmp_path, servers):
    """OpenSSL accepts an encoded default; cryptography's parser does not. The pin
    is read from the certificate's bytes, so the server can still be key-pinned."""
    key = ec.generate_private_key(ec.SECP256R1())
    der = _resigned(_cert(key), _explicit_default)
    with pytest.raises(ValueError, match="EncodedDefault"):
        x509.load_der_x509_certificate(der)
    server = _Server(tmp_path, key, der, "lenient")
    try:
        spki = subprocess.run(
            "openssl x509 -pubkey -noout | openssl pkey -pubin -outform der",
            input=server.cert_file.read_bytes(), shell=True, capture_output=True,  # noqa: S602
            check=True,
        ).stdout
        assert server.key_pin == "SHA256:" + base64.b64encode(hashlib.sha256(spki).digest()).decode()
        assert await _call(server.url, server.key_pin, "key-pinned") == "echo:test.echo"
        with pytest.raises(UpstreamUnavailable, match="fingerprint does not match"):
            await _call(server.url, servers["rotated"].key_pin, "key-pinned")
    finally:
        server.server.shutdown()


def test_the_key_is_read_from_every_kind_of_certificate():
    """The SubjectPublicKeyInfo read from the bytes is the one the key encodes, for
    each key type, and for a version 1 certificate (no version element)."""
    from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

    def spki(key) -> bytes:
        return key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    for key in (ec.generate_private_key(ec.SECP384R1()), ed25519.Ed25519PrivateKey.generate(),
                rsa.generate_private_key(public_exponent=65537, key_size=2048)):
        assert tls_pinning.spki_from_der(_cert(key).public_bytes(serialization.Encoding.DER)) == spki(key)
    key = ec.generate_private_key(ec.SECP256R1())
    version_1 = _resigned(_cert(key), lambda items: [i for i in items if i[0] not in (0xA0, 0xA3)])
    assert x509.load_der_x509_certificate(version_1).version == x509.Version.v1
    assert tls_pinning.spki_from_der(version_1) == spki(key)


@pytest.mark.parametrize("der", [
    b"\x30", b"\x30\x02\x30\x00", b"\x30\x05\x30\x03\x02\x01", b"\x31\x00", b"\x30\x84\xff\xff\xff\xff",
], ids=["truncated", "empty", "short", "not-a-sequence", "huge-length"])
async def test_an_unreadable_certificate_matches_no_pin(der):
    with pytest.raises(ValueError, match="certificate"):
        tls_pinning.spki_from_der(der)
    tls = _Handshaken(der)
    stream = tls_pinning._PinnedStream(_Plain(tls), ("SHA256:" + "B" * 43 + "=",), "key-pinned")
    with pytest.raises(tls_pinning.TLSPinMismatchError, match="unreadable certificate"):
        await stream.start_tls(ssl.create_default_context())
    assert tls.closed
