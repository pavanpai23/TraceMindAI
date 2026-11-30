import errno
import http.client
import socket
import ssl
import time
from dataclasses import dataclass

import certifi
import dns.exception
import dns.resolver

from .url_safety import (
    UnsafeWebsiteUrl,
    WebsiteDnsNameNotFound,
    WebsiteDnsResolutionError,
    parse_website_url,
    resolve_public_addresses,
)


CHECK_TIMEOUT_SECONDS = 3
MAX_ADDRESS_ATTEMPTS = 2
USER_AGENT = "TraceMind-AI-Monitor/1.0"


def classify_health_status(status_code, is_reachable):
    if status_code is not None:
        if 200 <= status_code < 300:
            return "healthy"
        if 300 <= status_code < 400:
            return "redirect"
        if 400 <= status_code < 500:
            return "warning"
        if 500 <= status_code < 600:
            return "critical"
        return "unknown"
    if is_reachable is False:
        return "offline"
    if is_reachable is None:
        return "pending"
    return "unknown"


def _interleave_address_families(addresses):
    ipv4 = [address for address in addresses if address.version == 4]
    ipv6 = [address for address in addresses if address.version == 6]
    ordered = []
    for index in range(max(len(ipv4), len(ipv6))):
        if index < len(ipv4):
            ordered.append(ipv4[index])
        if index < len(ipv6):
            ordered.append(ipv6[index])
    return ordered


def _connection_error_code(error):
    if isinstance(error, ssl.SSLCertVerificationError):
        verify_code = getattr(error, "verify_code", None)
        if verify_code in {9, 10}:
            return "tls_certificate_time_invalid"
        if verify_code == 62:
            return "tls_hostname_mismatch"
        if verify_code in {18, 19, 20, 21, 27, 28}:
            return "tls_certificate_untrusted"
        return "tls_certificate_validation_failed"
    if isinstance(error, ssl.SSLError):
        return "tls_handshake_failed"
    if isinstance(error, (socket.timeout, TimeoutError)):
        return "connection_timeout"
    if isinstance(error, ConnectionRefusedError):
        return "connection_refused"
    if isinstance(error, ConnectionResetError):
        return "connection_reset"
    if isinstance(error, ConnectionAbortedError):
        return "connection_aborted"
    if isinstance(error, socket.gaierror):
        return "dns_failure"
    if isinstance(error, http.client.HTTPException):
        return "http_protocol_error"
    if isinstance(error, PermissionError):
        return "outbound_access_denied"
    if isinstance(error, OSError):
        error_number = error.errno
        windows_error = getattr(error, "winerror", None)
        if error_number in {errno.ENETUNREACH, errno.EHOSTUNREACH} or (
            windows_error in {10051, 10065}
        ):
            return "network_unreachable"
        if error_number in {errno.EACCES, errno.EPERM} or windows_error == 10013:
            return "outbound_access_denied"
    return "connection_failed"


def _create_tls_context():
    context = ssl.create_default_context(
        purpose=ssl.Purpose.SERVER_AUTH
    )
    context.load_verify_locations(cafile=certifi.where())
    return context


@dataclass(frozen=True)
class WebsiteCheckResult:
    is_online: bool
    status_code: int | None
    response_time_ms: float | None
    error_code: str | None

    @property
    def is_reachable(self):
        return self.is_online

    @property
    def health_status(self):
        return classify_health_status(self.status_code, self.is_reachable)


def _request_status(target, address):
    family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
    remote_address = (
        (str(address), target.port, 0, 0)
        if address.version == 6
        else (str(address), target.port)
    )
    connection = socket.socket(family, socket.SOCK_STREAM)
    connection.settimeout(CHECK_TIMEOUT_SECONDS)
    try:
        connection.connect(remote_address)
        if target.scheme == "https":
            context = _create_tls_context()
            connection = context.wrap_socket(
                connection,
                server_hostname=target.hostname,
            )

        request = (
            f"GET {target.request_target} HTTP/1.1\r\n"
            f"Host: {target.host_header}\r\n"
            f"User-Agent: {USER_AGENT}\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        connection.sendall(request)
        response = http.client.HTTPResponse(connection)
        response.begin()
        return response.status
    finally:
        connection.close()


def check_website(url):
    started_at = time.perf_counter()
    try:
        target = parse_website_url(url)
        addresses = resolve_public_addresses(target.hostname)
    except (WebsiteDnsNameNotFound, WebsiteDnsResolutionError):
        return WebsiteCheckResult(False, None, None, "dns_failure")
    except UnsafeWebsiteUrl:
        return WebsiteCheckResult(False, None, None, "unsafe_target")
    except dns.exception.DNSException:
        return WebsiteCheckResult(False, None, None, "dns_failure")

    last_error = None
    for address in _interleave_address_families(addresses)[:MAX_ADDRESS_ATTEMPTS]:
        try:
            status_code = _request_status(target, address)
            elapsed_ms = round((time.perf_counter() - started_at) * 1000, 1)
            return WebsiteCheckResult(
                is_online=True,
                status_code=status_code,
                response_time_ms=elapsed_ms,
                error_code=None if status_code < 500 else "http_server_error",
            )
        except (
            OSError,
            ssl.SSLError,
            http.client.HTTPException,
            ValueError,
        ) as error:
            last_error = _connection_error_code(error)

    elapsed_ms = round((time.perf_counter() - started_at) * 1000, 1)
    return WebsiteCheckResult(False, None, elapsed_ms, last_error or "connection_failed")
