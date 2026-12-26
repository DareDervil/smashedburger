"""Save the agent's web lookups once, then play them back.

The agent's own tool code still runs. Only the network underneath is swapped,
so the app's side effects (what it stores, what it remembers) stay real.
Calls to Claude don't use `requests`, so they are never recorded or replayed.
"""
import json
from pathlib import Path

import requests
from requests.adapters import HTTPAdapter

FILE = Path(__file__).with_name("recordings.json")

saved: dict[str, dict] = json.loads(FILE.read_text()) if FILE.exists() else {}
problems: list[str] = []   # lookups with no recording, or that failed to record
_send_live = HTTPAdapter.send


def _key(request) -> str:
    body = request.body or ""
    if isinstance(body, bytes):
        body = body.decode()
    return f"{request.method} {request.url} {body}".strip()


def _replay(adapter, request, **kwargs):
    key = _key(request)
    if key not in saved:
        problems.append(key)
        raise requests.ConnectionError(f"no recording for {key}")
    response = requests.Response()
    response.status_code = saved[key]["status"]
    response.headers.update(saved[key]["headers"])
    response._content = saved[key]["body"].encode()
    response.encoding = "utf-8"
    response.url, response.request = request.url, request
    return response


def _record(adapter, request, **kwargs):
    key = _key(request)
    try:
        response = _send_live(adapter, request, **kwargs)
    except requests.RequestException as exc:
        problems.append(f"{key}: {type(exc).__name__}")
        raise
    # 404 is a real answer ("no such CVE"). Other errors are a bad day, not data.
    if response.status_code >= 400 and response.status_code != 404:
        problems.append(f"{key}: HTTP {response.status_code}")
        return response
    saved[key] = {
        "status": response.status_code,
        "headers": {h: response.headers[h] for h in ("Content-Type", "Location")
                    if h in response.headers},
        "body": response.text,
    }
    return response


def install(record: bool = False) -> None:
    HTTPAdapter.send = _record if record else _replay


def save() -> None:
    FILE.write_text(json.dumps(saved, indent=1, sort_keys=True, ensure_ascii=False) + "\n")
