import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

import dns.exception
import dns.resolver


MAX_URL_LENGTH = 2048
DNS_TIMEOUT_SECONDS = 2
BLOCKED_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".test",
    ".invalid",
    ".example",
    ".home.arpa",
)
BLOCKED_HOSTNAMES = {
    "localhost",
    "local",
    "internal",
    "test",
    "invalid",
    "example",
    "home.arpa",
}
BLOCKED_METADATA_ADDRESSES = {
    ipaddress.ip_address("168.63.129.16"),
}


class UnsafeWebsiteUrl(ValueError):
    pass


class WebsiteDnsNameNotFound(UnsafeWebsiteUrl):
    pass


class WebsiteDnsResolutionError(RuntimeError):
    pass


@dataclass(frozen=True)
class WebsiteTarget:
    url: str
    scheme: str
    hostname: str
    port: int
    host_header: str
    request_target: str


def _is_public_address(address):
    return (
        address not in BLOCKED_METADATA_ADDRESSES
        and address.is_global
        and not address.is_private
        and not address.is_loopback
        and not address.is_link_local
        and not address.is_multicast
        and not address.is_reserved
        and not address.is_unspecified
    )


def parse_website_url(url):
    if (
        not isinstance(url, str)
        or not url
        or len(url) > MAX_URL_LENGTH
        or any(character in url for character in ("\r", "\n", "\0"))
    ):
        raise UnsafeWebsiteUrl("Enter a valid website URL.")

    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as error:
        raise UnsafeWebsiteUrl("Enter a valid website URL.") from error

    scheme = parsed.scheme.lower()
    expected_port = {"http": 80, "https": 443}.get(scheme)
    if (
        expected_port is None
        or not parsed.netloc
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or port not in (None, expected_port)
    ):
        raise UnsafeWebsiteUrl(
            "Use an HTTP or HTTPS URL without credentials, query strings, "
            "fragments, or non-standard ports."
        )

    try:
        hostname = parsed.hostname.encode("idna").decode("ascii").lower()
    except UnicodeError as error:
        raise UnsafeWebsiteUrl("Enter a valid public website hostname.") from error
    hostname = hostname.rstrip(".")
    if (
        not hostname
        or "%" in hostname
        or hostname in BLOCKED_HOSTNAMES
        or any(hostname.endswith(suffix) for suffix in BLOCKED_SUFFIXES)
    ):
        raise UnsafeWebsiteUrl("Private or local website names are not allowed.")

    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        address = None
    if address is None and re.fullmatch(r"[0-9.]+", hostname):
        raise UnsafeWebsiteUrl("Enter a valid public IP address or hostname.")
    if address is not None and not _is_public_address(address):
        raise UnsafeWebsiteUrl("Private or non-public IP addresses are not allowed.")

    host_header = f"[{hostname}]" if ":" in hostname else hostname
    if port is not None:
        host_header = f"{host_header}:{port}"

    request_path = quote(
        parsed.path or "/",
        safe="/%:@!$&'()*+,;=-._~",
    )
    return WebsiteTarget(
        url=f"{scheme}://{parsed.netloc}{parsed.path or '/'}",
        scheme=scheme,
        hostname=hostname,
        port=expected_port,
        host_header=host_header,
        request_target=request_path,
    )


def resolve_public_addresses(hostname):
    try:
        address = ipaddress.ip_address(hostname)
        addresses = [address]
    except ValueError:
        resolver = dns.resolver.Resolver(configure=True)
        resolver.timeout = DNS_TIMEOUT_SECONDS
        resolver.lifetime = DNS_TIMEOUT_SECONDS
        addresses = []
        for record_type in ("A", "AAAA"):
            try:
                answers = resolver.resolve(
                    hostname,
                    record_type,
                    lifetime=DNS_TIMEOUT_SECONDS,
                    search=False,
                )
            except dns.resolver.NoAnswer:
                continue
            except dns.resolver.NXDOMAIN as error:
                raise WebsiteDnsNameNotFound(
                    "The website hostname could not be resolved."
                ) from error
            except dns.exception.DNSException as error:
                raise WebsiteDnsResolutionError(
                    "Website DNS resolution failed."
                ) from error
            addresses.extend(
                ipaddress.ip_address(answer.address) for answer in answers
            )

    addresses = list(dict.fromkeys(addresses))
    if not addresses:
        raise WebsiteDnsNameNotFound(
            "The website hostname could not be resolved."
        )
    if any(not _is_public_address(address) for address in addresses):
        raise UnsafeWebsiteUrl(
            "The website hostname resolves to a private or non-public address."
        )
    return addresses


def validate_public_website_url(url):
    target = parse_website_url(url)
    resolve_public_addresses(target.hostname)
    return target.url
