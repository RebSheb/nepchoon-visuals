"""Read-only SigV4 client for the deployed IAM-authenticated query URL."""

from __future__ import annotations

import json
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlparse
from urllib.request import Request, urlopen


class AwsQueryError(RuntimeError):
    pass


def region_from_function_url(url: str) -> str:
    host = urlparse(url).hostname or ""
    # https://id.lambda-url.us-east-1.on.aws/
    parts = host.split(".")
    if "lambda-url" in parts:
        index = parts.index("lambda-url")
        if index + 1 < len(parts):
            return parts[index + 1]
    return ""


def fetch_query(
    base_url: str,
    path: str,
    params: dict[str, str] | None = None,
    region: str = "",
    session=None,
) -> Any:
    """GET one query path from the deployed function URL.

    The request is signed with the caller's local AWS credentials. Only GET
    is used, so this client cannot write to the graph.
    """
    if not path.startswith("/api/"):
        raise AwsQueryError("only /api/ query paths can be requested")

    base = base_url.rstrip("/")
    query = urlencode({key: value for key, value in (params or {}).items() if value})
    url = f"{base}{path}"
    if query:
        url = f"{url}?{query}"

    signed_headers = _sign_get(url, region or region_from_function_url(base_url), session)
    request = Request(url, headers=signed_headers, method="GET")
    try:
        with urlopen(request, timeout=20) as response:
            body = response.read()
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise AwsQueryError(f"query endpoint returned {exc.code}: {detail}") from exc
    except URLError as exc:
        raise AwsQueryError(f"query endpoint could not be reached: {exc.reason}") from exc

    try:
        return json.loads(body.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise AwsQueryError("query endpoint returned invalid JSON") from exc


def _sign_get(url: str, region: str, session=None) -> dict[str, str]:
    if not region:
        raise AwsQueryError("AWS region is required to sign the query request")
    try:
        from botocore.auth import SigV4Auth
        from botocore.awsrequest import AWSRequest
        from botocore.session import Session
    except ImportError as exc:
        raise AwsQueryError("botocore is required to read a deployed stack") from exc

    session = session or Session()
    credentials = session.get_credentials()
    if credentials is None:
        raise AwsQueryError(
            "no AWS credentials found; configure a local profile or environment variables"
        )
    frozen = credentials.get_frozen_credentials()
    aws_request = AWSRequest(method="GET", url=url, headers={"Accept": "application/json"})
    SigV4Auth(frozen, "lambda", region).add_auth(aws_request)
    return dict(aws_request.headers.items())
