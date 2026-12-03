"""Fingerprint lookups of extracted files: VirusTotal and MalwareBazaar (opt-in).

Only fingerprints leave the machine: the SHA-256 of each extracted file and, for
programs, the import hash (imphash). File contents never do. Both services need a free
API key: ``VT_API_KEY`` / ``MALWAREBAZAAR_API_KEY``, ``--vt-key`` / ``--mb-key``, or the
app's Tools → Fingerprint lookup keys.

Why both kinds of fingerprint: a program extracted from memory almost never has the same
SHA-256 as the file on disk (loading it rearranges sections and fills its import table),
and even two running copies of one program hash differently. Its import table survives,
so the imphash can still tie a dump to known samples of the same family (MalwareBazaar's
``get_imphash``). Exact-hash lookups still matter for files whose bytes do match.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from memtriage import __version__

VT_URL = "https://www.virustotal.com/api/v3/files/{}"
MB_URL = "https://mb-api.abuse.ch/api/v1/"
USER_AGENT = f"memtriage/{__version__}"
TIMEOUT_S = 20
VT_FREE_DELAY_S = 15.5  # the free VirusTotal API allows 4 requests a minute
_HEX = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{64}$")

# transport(method, url, headers, form) -> (HTTP status, parsed JSON or None)
Transport = Callable[[str, str, dict, dict | None], tuple[int, dict | None]]


class KeyRejected(Exception):
    pass


class RateLimited(Exception):
    pass


def http_transport(method: str, url: str, headers: dict, form: dict | None
                   ) -> tuple[int, dict | None]:
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"User-Agent": USER_AGENT, **headers})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as resp:
            body = resp.read()
            status = resp.status
    except urllib.error.HTTPError as exc:
        body, status = exc.read(), exc.code
    try:
        return status, json.loads(body) if body else None
    except ValueError:
        return status, None


def _check(status: int, provider: str) -> None:
    if status in (401, 403):
        raise KeyRejected(f"{provider} rejected the API key (HTTP {status})")
    if status == 429:
        raise RateLimited(f"{provider} rate limit reached; try again later")


def virustotal_file(sha256: str, key: str, transport: Transport = http_transport) -> dict:
    status, body = transport("GET", VT_URL.format(sha256), {"x-apikey": key}, None)
    _check(status, "VirusTotal")
    link = f"https://www.virustotal.com/gui/file/{sha256}"
    if status == 404:
        return {"found": False, "link": link}
    if status != 200 or not body:
        return {"error": f"HTTP {status}"}
    attrs = (body.get("data") or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    label = ((attrs.get("popular_threat_classification") or {})
             .get("suggested_threat_label"))
    return {"found": True, "malicious": int(stats.get("malicious", 0)),
            "suspicious": int(stats.get("suspicious", 0)),
            "engines": sum(int(v) for v in stats.values() if isinstance(v, int)),
            "label": label, "name": attrs.get("meaningful_name"), "link": link}


def _mb(form: dict, key: str, transport: Transport) -> tuple[int, dict | None]:
    status, body = transport("POST", MB_URL, {"Auth-Key": key}, form)
    _check(status, "MalwareBazaar")
    if body and body.get("query_status") in ("unknown_auth_key", "illegal_auth_key"):
        raise KeyRejected("MalwareBazaar rejected the API key")
    return status, body


def malwarebazaar_hash(sha256: str, key: str, transport: Transport = http_transport) -> dict:
    status, body = _mb({"query": "get_info", "hash": sha256}, key, transport)
    if status != 200 or not body:
        return {"error": f"HTTP {status}"}
    if body.get("query_status") != "ok" or not body.get("data"):
        return {"found": False}
    s = body["data"][0]
    return {"found": True, "signature": s.get("signature"), "tags": s.get("tags") or [],
            "first_seen": s.get("first_seen"), "file_name": s.get("file_name"),
            "link": f"https://bazaar.abuse.ch/sample/{sha256}/"}


def malwarebazaar_imphash(imphash: str, key: str, transport: Transport = http_transport,
                          limit: int = 100) -> dict:
    status, body = _mb({"query": "get_imphash", "imphash": imphash, "limit": str(limit)},
                       key, transport)
    if status != 200 or not body:
        return {"error": f"HTTP {status}"}
    samples = body.get("data") or [] if body.get("query_status") == "ok" else []
    if not samples:
        return {"found": False}
    sigs = Counter(s.get("signature") for s in samples if s.get("signature"))
    return {"found": True, "samples": len(samples),
            "signatures": dict(sigs.most_common(5)),
            "examples": [s.get("sha256_hash") for s in samples[:3]],
            "link": f"https://bazaar.abuse.ch/browse.php?search=imphash%3A{imphash}"}


@dataclass
class LookupRun:
    queried: int = 0
    files: int = 0
    errors: list[str] = field(default_factory=list)
    stopped: dict[str, str] = field(default_factory=dict)  # provider -> why it stopped
    cancelled: bool = False


def keys_from_env() -> dict[str, str]:
    keys = {}
    if os.environ.get("VT_API_KEY"):
        keys["virustotal"] = os.environ["VT_API_KEY"]
    mb = os.environ.get("MALWAREBAZAAR_API_KEY") or os.environ.get("ABUSECH_API_KEY")
    if mb:
        keys["malwarebazaar"] = mb
    return keys


def lookup_case(case_root: Path, snapshot, keys: dict[str, str], pids=None,
                transport: Transport | None = None, vt_delay: float = VT_FREE_DELAY_S,
                cancel: threading.Event | None = None,
                on_progress: Callable[[int, int, str], None] | None = None) -> LookupRun:
    """Look up the extracted files of ``pids`` (default: all) and store the results in each
    file's analysis JSON under ``"lookups"``. Each distinct fingerprint is sent once."""
    from memtriage.fileinfo import analysis_path

    transport = transport or http_transport  # looked up at call time (tests replace it)
    run = LookupRun()
    files = [f for f in snapshot.files if pids is None or f.pid in pids]
    run.files = len(files)
    cache: dict[tuple[str, str], dict] = {}
    plan = []
    for f in files:
        if "virustotal" in keys:
            plan.append((f, "virustotal", f.sha256))
        if "malwarebazaar" in keys:
            plan.append((f, "malwarebazaar", f.sha256))
            if f.imphash:
                plan.append((f, "malwarebazaar_imphash", f.imphash))
    distinct = len({(p, v) for _, p, v in plan})
    done, last_vt = 0, 0.0
    results: dict[str, dict] = {f.file: {} for f in files}
    for f, provider, value in plan:
        if cancel is not None and cancel.is_set():
            run.cancelled = True
            break
        base = provider.split("_")[0]
        if base in run.stopped:
            continue
        if not _HEX.match(value):
            continue
        key_ = (provider, value.lower())
        if key_ not in cache:
            done += 1
            if on_progress:
                on_progress(done, distinct, f"{provider} {value[:16]}...")
            try:
                if provider == "virustotal":
                    wait = vt_delay - (time.monotonic() - last_vt)
                    if last_vt and wait > 0 and _sleep_or_cancel(wait, cancel):
                        run.cancelled = True
                        break
                    last_vt = time.monotonic()
                    cache[key_] = virustotal_file(value, keys["virustotal"], transport)
                elif provider == "malwarebazaar":
                    cache[key_] = malwarebazaar_hash(value, keys["malwarebazaar"], transport)
                else:
                    cache[key_] = malwarebazaar_imphash(value, keys["malwarebazaar"], transport)
                run.queried += 1
            except (KeyRejected, RateLimited) as exc:
                run.stopped[base] = str(exc)
                continue
            except (OSError, urllib.error.URLError) as exc:
                run.errors.append(f"{provider}: {exc}")
                cache[key_] = {"error": str(exc)[:200]}
        results[f.file][provider] = cache[key_]

    stamp = datetime.now(UTC).isoformat(timespec="seconds")
    for f in files:
        if not results[f.file]:
            continue
        path = analysis_path(case_root, f.file)
        if not path.exists():
            continue
        record = json.loads(path.read_text(encoding="utf-8"))
        record["lookups"] = {**(record.get("lookups") or {}), **results[f.file], "at": stamp}
        path.write_text(json.dumps(record), encoding="utf-8")
    return run


def _sleep_or_cancel(seconds: float, cancel: threading.Event | None) -> bool:
    if cancel is None:
        time.sleep(seconds)
        return False
    return cancel.wait(seconds)
