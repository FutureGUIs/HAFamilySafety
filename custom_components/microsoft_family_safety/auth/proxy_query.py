"""Encode proxy query strings so Home Assistant can route them safely.

Microsoft's authentication endpoints sometimes use query values beginning
with a slash. Home Assistant's HTTP security filter intentionally rejects
that shape before a custom integration's view is called. The native auth
proxy therefore carries the complete upstream query as an opaque base64url
value and restores it only after the request reaches the token-scoped proxy
view.
"""
from __future__ import annotations

import base64
import binascii
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

PROXY_QUERY_PARAM = "__mfs_q"


def encode_proxy_query(query: str) -> str:
    """Return an unpadded base64url representation of an upstream query."""
    encoded = base64.urlsafe_b64encode(query.encode("utf-8")).decode("ascii")
    return encoded.rstrip("=")


def decode_proxy_query(value: str) -> str:
    """Restore an upstream query from its base64url representation."""
    if not value:
        raise ValueError("Packed proxy query is empty")
    padding = "=" * (-len(value) % 4)
    try:
        decoded = base64.b64decode(
            value + padding,
            altchars=b"-_",
            validate=True,
        )
        return decoded.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError) as err:
        raise ValueError("Invalid packed proxy query") from err


def encode_proxy_query_string(query: str) -> str:
    """Wrap a complete upstream query in the proxy's reserved parameter."""
    if not query:
        return ""
    return urlencode({PROXY_QUERY_PARAM: encode_proxy_query(query)})


def decode_proxy_query_string(query: str) -> str:
    """Restore a packed proxy query, leaving ordinary queries unchanged.

    The reserved parameter must be the only item when present. Rejecting a
    mixed or repeated marker avoids ambiguous query interpretation.
    """
    if not query:
        return ""
    items = parse_qsl(query, keep_blank_values=True)
    packed = [value for key, value in items if key == PROXY_QUERY_PARAM]
    if not packed:
        return query
    if len(items) != 1 or len(packed) != 1:
        raise ValueError("Packed proxy query must be the only query parameter")
    return decode_proxy_query(packed[0])


def encode_proxy_url_query(value: str) -> str:
    """Replace a URL's query with its opaque proxy representation."""
    parsed = urlsplit(value)
    if not parsed.query:
        return value
    return urlunsplit(
        (
            parsed.scheme,
            parsed.netloc,
            parsed.path,
            encode_proxy_query_string(parsed.query),
            parsed.fragment,
        )
    )


def ensure_proxy_url_query_encoded(value: str) -> str:
    """Encode a URL query unless it is already in the proxy representation."""
    parsed = urlsplit(value)
    if not parsed.query:
        return value
    try:
        decoded = decode_proxy_query_string(parsed.query)
    except ValueError:
        # A malformed or mixed reserved parameter is still an ordinary upstream
        # query at this boundary. Encapsulate the complete value safely.
        return encode_proxy_url_query(value)
    if decoded != parsed.query:
        return value
    return encode_proxy_url_query(value)


def decode_proxy_url_query(value: str) -> str:
    """Restore a URL query previously encoded for the proxy."""
    parsed = urlsplit(value)
    if not parsed.query:
        return value
    query = decode_proxy_query_string(parsed.query)
    if query == parsed.query:
        return value
    return urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, query, parsed.fragment)
    )
