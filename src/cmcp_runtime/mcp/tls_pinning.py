"""
TLS certificate fingerprint pinning for upstream MCP forwarding - implements #281.

The attested catalog binds each tool to a server URL *and* a TLS pin
(``server.tls_fingerprint``, ``"SHA256:" + base64(sha256(...))``, matching
``^SHA256:[A-Za-z0-9+/=]{43,44}$`` from schemas/catalog-entry.schema.json).
``server.rotation_mode`` says what is hashed: ``key-pinned`` hashes the
certificate's public key (SubjectPublicKeyInfo, as RFC 7469's pin-sha256), so a
renewal with the same key keeps the pin; ``cert-pinned`` hashes the whole
certificate, so any renewal changes it. ``server.next_tls_fingerprints`` lists
backup pins, accepted as well, so a planned key rotation needs no catalog change
at the moment it happens. Without enforcement, the catalog only pins the URL: a
DNS or BGP level swap of the upstream MCP server goes undetected as long as the
attacker presents any publicly-trusted certificate.

Enforcement point (fail closed, pre-request):
    ``PinnedTransport`` wraps the httpcore network backend so that the peer
    certificate is checked inside ``AsyncNetworkStream.start_tls()`` - that is,
    immediately after the TLS handshake completes and *before a single request
    byte is written*. On a fingerprint mismatch the connection is closed and
    ``TLSPinMismatchError`` is raised, so the request payload is never exposed
    to the unverified peer.

Standard CA verification is unchanged and runs first as part of the normal
handshake; the pin is additive, never a replacement for PKI validation.

Dev/demo escape hatches (explicit, never silent - the proxy warns once per
server in both cases):
  * ``PLACEHOLDER_FINGERPRINT`` (``"SHA256:" + "A" * 43 + "="``, used by every
    shipped example catalog) means "no pin recorded yet": the proxy proceeds
    with standard CA verification only.
  * ``http://`` upstreams cannot be pinned at all; plain HTTP is for local
    dev/demo only.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import re
import ssl
import typing

import httpcore
import httpx

logger = logging.getLogger(__name__)

# "No pin recorded" placeholder used by the example catalogs and docs. A real
# SHA-256 fingerprint of all-zero bits would be "SHA256:" followed by 43
# base64 chars of actual digest data; 43 literal "A"s decode to 32 zero bytes,
# which no real certificate hashes to, so the value is safe to special-case.
PLACEHOLDER_FINGERPRINT = "SHA256:" + "A" * 43 + "="

# Mirrors server.tls_fingerprint in schemas/catalog-entry.schema.json.
FINGERPRINT_PATTERN = re.compile(r"^SHA256:[A-Za-z0-9+/=]{43,44}$")


class TLSPinMismatchError(Exception):
    """The peer certificate's fingerprint did not match the catalog pin.

    Raised from inside the TLS handshake hook, before any request bytes are
    written, and deliberately not an ``httpx.HTTPError`` subclass so callers
    cannot accidentally swallow it with a generic transport-error handler.
    """

    def __init__(self, *, expected: str, actual: str) -> None:
        super().__init__(
            f"TLS certificate fingerprint mismatch: expected {expected}, got {actual}"
        )
        self.expected = expected
        self.actual = actual


def fingerprint_from_der(der: bytes) -> str:
    """Catalog-format fingerprint of a certificate in DER encoding."""
    return "SHA256:" + base64.b64encode(hashlib.sha256(der).digest()).decode("ascii")


def _element(data: bytes, start: int) -> tuple[int, int, int]:
    """One DER element at *start*: (tag, where its value starts, where it ends)."""
    if start + 2 > len(data):
        raise ValueError("certificate: truncated element")
    tag, size, at = data[start], data[start + 1], start + 2
    if size & 0x80:
        count = size & 0x7F
        if not 1 <= count <= 4 or at + count > len(data):
            raise ValueError("certificate: bad length")
        size, at = int.from_bytes(data[at : at + count], "big"), at + count
    if at + size > len(data):
        raise ValueError("certificate: truncated element")
    return tag, at, at + size


def spki_from_der(der: bytes) -> bytes:
    """The SubjectPublicKeyInfo of a DER certificate, its bytes as they appear in
    it: what RFC 7469's pin-sha256 hashes. Read by walking the certificate's
    elements, not by re-encoding its key, so a certificate the TLS handshake
    accepted is read even where a strict parser would refuse it (an encoded
    default, for one)."""
    tag, at, _ = _element(der, 0)  # Certificate
    if tag != 0x30:
        raise ValueError("certificate: not a SEQUENCE")
    tag, at, end = _element(der, at)  # TBSCertificate
    if tag != 0x30:
        raise ValueError("certificate: no TBSCertificate")
    if at < end and der[at] == 0xA0:  # [0] version
        at = _element(der, at)[2]
    for _ in range(5):  # serialNumber, signature, issuer, validity, subject
        at = _element(der, at)[2]
    tag, _, spki_end = _element(der, at)
    if tag != 0x30 or spki_end > end:
        raise ValueError("certificate: no SubjectPublicKeyInfo")
    return der[at:spki_end]


def key_fingerprint_from_der(der: bytes) -> str:
    """Catalog-format fingerprint of the public key in a DER certificate: SHA-256
    of its SubjectPublicKeyInfo, as RFC 7469's pin-sha256. It stays the same when
    the certificate is renewed with the same key."""
    return "SHA256:" + base64.b64encode(hashlib.sha256(spki_from_der(der)).digest()).decode("ascii")


#: Pin a certificate's public key (it survives renewal with the same key), or
#: the certificate itself (any renewal is an identity change).
ROTATION_MODES = ("key-pinned", "cert-pinned")

#: key-pinned entries whose pin turned out to be a certificate hash, warned once.
_legacy_warned: set[str] = set()


def pin_of(der: bytes, rotation_mode: str) -> str:
    """The fingerprint *rotation_mode* pins for a DER certificate."""
    if rotation_mode == "key-pinned":
        return key_fingerprint_from_der(der)
    if rotation_mode == "cert-pinned":
        return fingerprint_from_der(der)
    raise ValueError(f"rotation_mode must be one of {ROTATION_MODES}")


def matched_pin(
    der: bytes, pins: typing.Sequence[str], rotation_mode: str
) -> str | None:
    """Which of *pins* the certificate satisfies under *rotation_mode*, or None.

    A key-pinned entry written before key pinning was enforced holds the
    certificate's hash. Until the catalog is regenerated it still matches, with
    a warning: the pin then breaks at the next renewal, as it always did.
    """
    actual = pin_of(der, rotation_mode)
    for pin in pins:
        if fingerprints_equal(actual, pin):
            return pin
    if rotation_mode == "key-pinned":
        legacy = fingerprint_from_der(der)
        for pin in pins:
            if fingerprints_equal(legacy, pin):
                if pin not in _legacy_warned:
                    _legacy_warned.add(pin)
                    logger.warning(
                        "TLS pin %s is key-pinned but holds a certificate hash; it will "
                        "break at the next renewal. Regenerate the catalog to pin the key "
                        "(%s).", pin, actual,
                    )
                return pin
    return None


def pin_key(pin: str) -> str:
    """*pin* as pins are compared: without its optional base64 '=' padding, so
    a padded and an unpadded spelling of one digest are the same pin."""
    return pin.rstrip("=")


def fingerprints_equal(a: str, b: str) -> bool:
    """Constant-time fingerprint compare, tolerant of optional base64 '=' padding."""
    return hmac.compare_digest(pin_key(a), pin_key(b))


def default_ssl_context() -> ssl.SSLContext:
    """Standard CA-verifying client SSL context.

    Module-level seam so tests can substitute a context that trusts a local
    test CA while keeping CA verification itself enabled (the pin must stay
    additive to PKI validation, not a replacement for it).
    """
    return httpx.create_ssl_context()


class _PinnedStream(httpcore.AsyncNetworkStream):
    """Delegating stream that verifies the peer certificate in ``start_tls()``."""

    def __init__(
        self, inner: httpcore.AsyncNetworkStream, pins: tuple[str, ...], rotation_mode: str
    ) -> None:
        self._inner = inner
        self._pins = pins
        self._rotation_mode = rotation_mode

    async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        return await self._inner.read(max_bytes, timeout=timeout)

    async def write(self, buffer: bytes, timeout: float | None = None) -> None:
        await self._inner.write(buffer, timeout=timeout)

    async def aclose(self) -> None:
        await self._inner.aclose()

    def get_extra_info(self, info: str) -> typing.Any:
        return self._inner.get_extra_info(info)

    async def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore.AsyncNetworkStream:
        """Complete the TLS handshake, then enforce the fingerprint pin.

        Runs after standard CA verification (part of the handshake itself) and
        before httpcore writes any request bytes, so a mismatched peer never
        sees the request. Fail closed: no peer certificate, or any mismatch,
        tears the connection down and raises TLSPinMismatchError.
        """
        tls_stream = await self._inner.start_tls(
            ssl_context, server_hostname=server_hostname, timeout=timeout
        )
        ssl_object = tls_stream.get_extra_info("ssl_object")
        der: bytes | None = (
            ssl_object.getpeercert(binary_form=True) if ssl_object is not None else None
        )
        expected = " or ".join(self._pins)
        if not der:
            await tls_stream.aclose()
            raise TLSPinMismatchError(expected=expected, actual="<no peer certificate>")
        try:
            matched = matched_pin(der, self._pins, self._rotation_mode)
            actual = pin_of(der, self._rotation_mode)
        except ValueError:  # a certificate whose key cannot be read matches no pin
            matched, actual = None, "<unreadable certificate>"
        if matched is None:
            await tls_stream.aclose()
            raise TLSPinMismatchError(expected=expected, actual=actual)
        return tls_stream


class _PinnedBackend(httpcore.AsyncNetworkBackend):
    """Network backend that wraps every new connection in a ``_PinnedStream``."""

    def __init__(
        self, inner: httpcore.AsyncNetworkBackend, pins: tuple[str, ...], rotation_mode: str
    ) -> None:
        self._inner = inner
        self._pins = pins
        self._rotation_mode = rotation_mode

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: typing.Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        stream = await self._inner.connect_tcp(
            host,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )
        return _PinnedStream(stream, self._pins, self._rotation_mode)

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: typing.Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        stream = await self._inner.connect_unix_socket(
            path, timeout=timeout, socket_options=socket_options
        )
        return _PinnedStream(stream, self._pins, self._rotation_mode)

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class PinnedTransport(httpx.AsyncHTTPTransport):
    """httpx transport that enforces a TLS pin.

    Verification happens at handshake time inside the network backend (see
    ``_PinnedStream.start_tls``), so enforcement is pre-request: a peer whose
    key (``key-pinned``) or certificate (``cert-pinned``) matches neither
    ``expected_fingerprint`` nor one of ``next_fingerprints`` never receives the
    request. Connection reuse is safe because the pin is checked on every new
    TLS handshake and a pooled connection keeps the certificate it was
    verified with.

    ``ssl_context`` defaults to ``default_ssl_context()`` (standard CA
    verification); the pin is enforced in addition to, never instead of,
    normal certificate validation.
    """

    def __init__(
        self,
        expected_fingerprint: str,
        *,
        rotation_mode: str = "cert-pinned",
        next_fingerprints: typing.Sequence[str] = (),
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        if rotation_mode not in ROTATION_MODES:
            raise ValueError(f"rotation_mode must be one of {ROTATION_MODES}")
        pins = (expected_fingerprint, *next_fingerprints)
        if not all(FINGERPRINT_PATTERN.match(pin) for pin in pins):
            raise ValueError("every TLS pin must be SHA256:<base64>")
        ctx = ssl_context if ssl_context is not None else default_ssl_context()
        super().__init__(verify=ctx)
        # httpx.AsyncHTTPTransport exposes no public hook for a custom httpcore
        # network backend, so rebuild the (not-yet-opened) connection pool with
        # one that pins the handshake. ``self._pool`` is what the inherited
        # handle_async_request() drives; stable across httpx 0.27/0.28.
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ctx,
            network_backend=_PinnedBackend(httpcore.AnyIOBackend(), pins, rotation_mode),
        )
