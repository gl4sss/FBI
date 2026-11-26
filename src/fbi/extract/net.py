"""시스템이 바깥으로 내는 통신 (NFR-07).

상대는 아래 목록으로 고정한다. 설정으로 바꿀 수 없고, 펌웨어에서 나온 주소로는 통신하지
않는다 (P-8). 보내는 것은 공개 구성요소의 이름과 버전뿐이며, 펌웨어의 내용은 보내지 않는다.
"""

from __future__ import annotations

import json
import urllib.parse
import urllib.request

OSV_HOST = "api.osv.dev"
NVD_HOST = "services.nvd.nist.gov"
OPENWRT_HOST = "downloads.openwrt.org"
CDNJS_HOST = "api.cdnjs.com"
ALLOWED_HOSTS = frozenset({OSV_HOST, NVD_HOST, OPENWRT_HOST, CDNJS_HOST})

TIMEOUT_SECONDS = 60
MAX_RESPONSE_BYTES = 64 * 1024 * 1024


def check_url(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS or parts.port is not None:
        raise ValueError(f"허용하지 않은 주소이다: {url}")
    return url


class _CheckedRedirect(urllib.request.HTTPRedirectHandler):
    """다른 주소로 넘기는 응답은 목록에 있는 상대일 때만 따른다."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_CheckedRedirect)


def http_get(url: str, body: dict | None = None) -> bytes:
    """허용한 상대에게만 요청을 보낸다. `body`가 있으면 JSON으로 POST한다."""
    check_url(url)
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"User-Agent": "fbi"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers)  # noqa: S310
    with _OPENER.open(request, timeout=TIMEOUT_SECONDS) as response:
        payload = response.read(MAX_RESPONSE_BYTES + 1)
    if len(payload) > MAX_RESPONSE_BYTES:
        raise ValueError(f"응답이 너무 크다: {url}")
    return payload


def http_json(url: str, body: dict | None = None) -> dict:
    return json.loads(http_get(url, body).decode("utf-8"))
