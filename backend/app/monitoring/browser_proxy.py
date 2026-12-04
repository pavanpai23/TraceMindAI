import ipaddress
import logging
import select
import socket
import socketserver
import threading
from urllib.parse import urlsplit

from .url_safety import (
    UnsafeWebsiteUrl,
    parse_website_url,
    resolve_public_addresses,
)


logger = logging.getLogger(__name__)
MAX_HEADER_BYTES = 64 * 1024
MAX_CONNECTION_BYTES = 8 * 1024 * 1024
MAX_PROXY_CONNECTIONS = 8
PROXY_TIMEOUT_SECONDS = 10


def _host_port(authority, default_port):
    try:
        parsed = urlsplit("//" + authority)
        hostname = parsed.hostname
        port = parsed.port or default_port
    except ValueError as error:
        raise UnsafeWebsiteUrl("Invalid browser request destination.") from error
    if (
        not hostname
        or parsed.username is not None
        or parsed.password is not None
        or port != default_port
    ):
        raise UnsafeWebsiteUrl("Unsupported browser request destination.")
    try:
        address = ipaddress.ip_address(hostname)
        hostname = str(address)
    except ValueError:
        try:
            hostname = hostname.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError as error:
            raise UnsafeWebsiteUrl("Invalid browser request hostname.") from error
    if not hostname:
        raise UnsafeWebsiteUrl("Invalid browser request hostname.")
    if ":" in hostname:
        safe_host = f"[{hostname}]"
    else:
        safe_host = hostname
    parse_website_url(
        f"{'https' if default_port == 443 else 'http'}://{safe_host}/"
    )
    return hostname, port


def _open_pinned_connection(hostname, port):
    addresses = resolve_public_addresses(hostname)
    last_error = None
    for address in addresses[:4]:
        connection = socket.socket(
            socket.AF_INET6 if address.version == 6 else socket.AF_INET,
            socket.SOCK_STREAM,
        )
        connection.settimeout(PROXY_TIMEOUT_SECONDS)
        try:
            target = (
                (str(address), port, 0, 0)
                if address.version == 6
                else (str(address), port)
            )
            connection.connect(target)
            return connection
        except OSError as error:
            last_error = error
            connection.close()
    if last_error:
        raise last_error
    raise OSError("No public address was available.")


class _BrowserProxyHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(PROXY_TIMEOUT_SECONDS)
        upstream = None
        try:
            header, remainder = self._read_header(self.request)
            if not header:
                return
            first_line, headers = header.split(b"\r\n", 1)
            method, destination, protocol = first_line.decode("latin-1").split(" ", 2)
            if method.upper() == "CONNECT":
                hostname, port = _host_port(destination, 443)
                upstream = _open_pinned_connection(hostname, port)
                self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if remainder:
                    upstream.sendall(remainder)
                self._relay(self.request, upstream)
                return

            parsed = urlsplit(destination)
            scheme = parsed.scheme.lower()
            default_port = {"http": 80, "https": 443}.get(scheme)
            if default_port != 80 or not parsed.netloc:
                raise UnsafeWebsiteUrl("Unsupported browser request protocol.")
            hostname, port = _host_port(parsed.netloc, 80)
            host_headers = [
                line.split(b":", 1)[1].strip()
                for line in headers.split(b"\r\n")
                if line.lower().startswith(b"host:")
            ]
            if len(host_headers) != 1:
                raise UnsafeWebsiteUrl("Invalid browser request host header.")
            header_host, header_port = _host_port(
                host_headers[0].decode("latin-1"),
                80,
            )
            if header_host != hostname or header_port != port:
                raise UnsafeWebsiteUrl("Browser request host did not match its URL.")

            upstream = _open_pinned_connection(hostname, port)
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            header_lines = headers.split(b"\r\n")
            forwarded_headers = b"\r\n".join(
                line
                for line in header_lines
                if line
                and not line.lower().startswith(b"proxy-")
                and not line.lower().startswith(b"connection:")
            )
            upgrade = any(
                line.lower().startswith(b"upgrade:")
                for line in header_lines
            )
            connection_header = (
                b"Connection: Upgrade\r\n"
                if upgrade
                else b"Connection: close\r\n"
            )
            upstream.sendall(
                f"{method} {path} {protocol}\r\n".encode("latin-1")
                + forwarded_headers
                + b"\r\n"
                + connection_header
                + b"\r\n"
            )
            if remainder:
                upstream.sendall(remainder)
            self._relay(self.request, upstream)
        except (
            OSError,
            UnicodeError,
            ValueError,
            RuntimeError,
        ) as error:
            logger.debug(
                "Browser proxy rejected or failed a request: %s",
                type(error).__name__,
            )
            try:
                self.request.sendall(
                    b"HTTP/1.1 502 Bad Gateway\r\n"
                    b"Connection: close\r\nContent-Length: 0\r\n\r\n"
                )
            except OSError:
                pass
        finally:
            if upstream is not None:
                upstream.close()

    @staticmethod
    def _read_header(connection):
        data = bytearray()
        while b"\r\n\r\n" not in data:
            chunk = connection.recv(4096)
            if not chunk:
                return b""
            data.extend(chunk)
            if len(data) > MAX_HEADER_BYTES:
                raise ValueError("Browser proxy header limit exceeded.")
        boundary = data.index(b"\r\n\r\n")
        return bytes(data[: boundary + 2]), bytes(data[boundary + 4 :])

    @staticmethod
    def _relay(client, upstream):
        client.settimeout(PROXY_TIMEOUT_SECONDS)
        upstream.settimeout(PROXY_TIMEOUT_SECONDS)
        sockets = [client, upstream]
        transferred = 0
        while sockets:
            readable, _, exceptional = select.select(
                sockets,
                [],
                sockets,
                PROXY_TIMEOUT_SECONDS,
            )
            if exceptional or not readable:
                return
            for source in readable:
                destination = upstream if source is client else client
                data = source.recv(65536)
                if not data:
                    sockets.remove(source)
                    try:
                        destination.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    continue
                transferred += len(data)
                if transferred > MAX_CONNECTION_BYTES:
                    return
                destination.sendall(data)


class _BoundedThreadingTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, handler):
        self._slots = threading.BoundedSemaphore(MAX_PROXY_CONNECTIONS)
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        if not self._slots.acquire(timeout=0.1):
            request.close()
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class SafeBrowserProxy:
    def __init__(self):
        self._server = _BoundedThreadingTCPServer(
            ("127.0.0.1", 0),
            _BrowserProxyHandler,
        )
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="tracemind-browser-proxy",
            daemon=True,
        )

    @property
    def endpoint(self):
        host, port = self._server.server_address
        return f"http://{host}:{port}"

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *_args):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)
