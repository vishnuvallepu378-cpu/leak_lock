from __future__ import annotations

import csv
import io
import ipaddress
import json
import math
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from typing import Any

MAX_FETCH_BYTES = 2 * 1024 * 1024  # 2 MB safety cap
MAX_DATASET_ROWS = 2000
ALLOWED_WEB_PORTS = {None, 80, 443, 8000, 8080, 8443}
BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
    "0.0.0.0",
    "::1",
    "169.254.169.254",
}


class WebsiteFetchError(ValueError):
    pass


def _is_forbidden_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str.split("%", 1)[0])
    except ValueError:
        return True
    if getattr(ip_obj, "ipv4_mapped", None) is not None:
        ip_obj = ip_obj.ipv4_mapped
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _resolve_host_ips(hostname: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos if info[4]]


def validate_public_website_url(raw_url: Any, resolve_dns: bool = True) -> str:
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise WebsiteFetchError("Website URL is required (e.g., https://example.org/data.json).")
    cleaned = raw_url.strip()
    if len(cleaned) > 1000 or any(ch in cleaned for ch in ("\r", "\n", "\x00", " ")):
        raise WebsiteFetchError("Website URL contains invalid characters or exceeds length limits.")

    parsed = urllib.parse.urlsplit(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise WebsiteFetchError('Website URL must start with "http://" or "https://".')
    if parsed.username is not None or parsed.password is not None:
        raise WebsiteFetchError("Credentials inside website URLs are not permitted.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise WebsiteFetchError("Website URL must include a valid domain host.")
    if (
        hostname in BLOCKED_HOSTNAMES
        or hostname.endswith(".localhost")
        or hostname.endswith(".local")
        or hostname.endswith(".internal")
    ):
        raise WebsiteFetchError("Local, loopback, and internal metadata hosts are blocked.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise WebsiteFetchError("Invalid TCP port in website URL.") from exc
    if port not in ALLOWED_WEB_PORTS:
        raise WebsiteFetchError("Only standard web ports (80, 443, 8000, 8080, 8443) are permitted.")

    # Check literal IP hostnames immediately even when DNS resolution is mocked/skipped
    try:
        ipaddress.ip_address(hostname)
        if _is_forbidden_ip(hostname):
            raise WebsiteFetchError("Private, loopback, and link-local IP addresses are blocked.")
    except ValueError:
        pass

    if resolve_dns:
        lookup_port = port or (443 if scheme == "https" else 80)
        try:
            ips = _resolve_host_ips(hostname, lookup_port)
        except OSError as exc:
            raise WebsiteFetchError(f"Unable to resolve website host ({hostname}): {exc}") from exc
        if not ips:
            raise WebsiteFetchError(f"No network address resolved for {hostname}.")
        for ip_addr in ips:
            if _is_forbidden_ip(ip_addr):
                raise WebsiteFetchError("Target host resolves to a restricted private or loopback IP address.")

    return cleaned


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        validate_public_website_url(resolved, resolve_dns=True)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _http_fetch_bytes(url: str, max_bytes: int = MAX_FETCH_BYTES) -> tuple[bytes, str, int]:
    opener = urllib.request.build_opener(
        _SafeRedirectHandler(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
    )
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "LeakLock-PrivacyAnalyzer/1.0",
            "Accept": "application/json, text/csv, text/tab-separated-values, text/html;q=0.9, */*;q=0.8",
        },
        method="GET",
    )
    with opener.open(req, timeout=10) as resp:
        status_code = int(getattr(resp, "status", 200))
        content_type = str(resp.headers.get("Content-Type") or "")
        data = resp.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise WebsiteFetchError("Website response exceeds 2 MB safety limit.")
        return data, content_type, status_code


def fetch_website_bytes(raw_url: str, max_bytes: int = MAX_FETCH_BYTES) -> tuple[str, bytes, str, int]:
    validated_url = validate_public_website_url(raw_url, resolve_dns=True)
    try:
        raw_bytes, content_type, status_code = _http_fetch_bytes(validated_url, max_bytes=max_bytes)
        return validated_url, raw_bytes, content_type, status_code
    except WebsiteFetchError:
        raise
    except urllib.error.HTTPError as exc:
        raise WebsiteFetchError(f"Website returned HTTP {exc.code}.") from exc
    except Exception as exc:
        raise WebsiteFetchError(f"Failed to fetch website data: {exc}") from exc


class _HtmlTableExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tables: list[list[list[str]]] = []
        self._in_table = False
        self._current_table: list[list[str]] = []
        self._in_row = False
        self._current_row: list[str] = []
        self._in_cell = False
        self._cell_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t == "table" and not self._in_table:
            self._in_table = True
            self._current_table = []
        elif t == "tr" and self._in_table:
            self._in_row = True
            self._current_row = []
        elif t in ("td", "th") and self._in_row:
            self._in_cell = True
            self._cell_parts = []

    def handle_data(self, data: str) -> None:
        if self._in_cell:
            self._cell_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in ("td", "th") and self._in_cell:
            text = re.sub(r"\s+", " ", "".join(self._cell_parts)).strip()
            self._current_row.append(text)
            self._in_cell = False
        elif t == "tr" and self._in_row:
            if any(cell for cell in self._current_row):
                self._current_table.append(self._current_row)
            self._in_row = False
        elif t == "table" and self._in_table:
            if len(self._current_table) >= 2:
                self.tables.append(self._current_table)
            self._in_table = False


def _flatten_json_record(obj: dict[str, Any]) -> dict[str, Any]:
    flat: dict[str, Any] = {}
    for k, v in obj.items():
        if isinstance(v, dict):
            for sk, sv in v.items():
                if not isinstance(sv, (dict, list)):
                    flat[f"{k}_{sk}"] = sv
        elif not isinstance(v, list):
            flat[str(k)] = v
    return flat


def _extract_json_records(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        dicts = [_flatten_json_record(item) for item in data if isinstance(item, dict)]
        return dicts
    if isinstance(data, dict):
        preferred_keys = ("data", "results", "items", "records", "rows", "entries", "values", "employees")
        for key in preferred_keys:
            val = data.get(key)
            if isinstance(val, list):
                dicts = [_flatten_json_record(item) for item in val if isinstance(item, dict)]
                if dicts:
                    return dicts
        for val in data.values():
            if isinstance(val, list):
                dicts = [_flatten_json_record(item) for item in val if isinstance(item, dict)]
                if dicts:
                    return dicts
    return []


def _parse_html_tables(text: str) -> list[dict[str, Any]]:
    parser = _HtmlTableExtractor()
    parser.feed(text)
    best_table: list[list[str]] | None = None
    best_score = 0
    for tbl in parser.tables:
        max_cols = max((len(r) for r in tbl), default=0)
        if max_cols < 2 or len(tbl) < 3:
            continue
        score = len(tbl) * max_cols
        if score > best_score:
            best_score = score
            best_table = tbl
    if not best_table:
        return []
    headers = [h or f"col_{idx + 1}" for idx, h in enumerate(best_table[0])]
    records: list[dict[str, Any]] = []
    for row in best_table[1:]:
        if len(row) < 2:
            continue
        rec: dict[str, Any] = {}
        for idx, header in enumerate(headers):
            rec[header] = row[idx] if idx < len(row) else ""
        records.append(rec)
    return records


def _parse_csv_records(text: str) -> list[dict[str, Any]]:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if len(lines) < 2:
        return []
    sample = "\n".join(lines[:10])
    delimiter = ","
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",\t;|")
        delimiter = dialect.delimiter
    except csv.Error:
        if "\t" in lines[0] and "," not in lines[0]:
            delimiter = "\t"
        elif ";" in lines[0] and "," not in lines[0]:
            delimiter = ";"

    reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
    if not reader.fieldnames:
        return []
    records: list[dict[str, Any]] = []
    for row in reader:
        cleaned = {str(k): v for k, v in row.items() if k is not None}
        if any(str(v or "").strip() for v in cleaned.values()):
            records.append(cleaned)
    return records


def parse_structured_records(
    raw_bytes: bytes, content_type: str = "", url: str = "", format_hint: str = "auto"
) -> tuple[str, list[dict[str, Any]]]:
    text = raw_bytes.decode("utf-8", errors="replace").lstrip("\ufeff").strip()
    if not text:
        raise WebsiteFetchError("Source returned empty content.")

    ct = content_type.lower()
    lower_url = url.lower()
    hint = (format_hint or "auto").lower()

    if hint == "json" or "json" in ct or lower_url.endswith(".json") or text.startswith(("[", "{")):
        try:
            parsed_json = json.loads(text)
            records = _extract_json_records(parsed_json)
            if records:
                return "json", records[:MAX_DATASET_ROWS]
        except json.JSONDecodeError:
            if hint == "json":
                raise WebsiteFetchError("Invalid JSON dataset format.")

    if hint == "html-table" or "html" in ct or "<table" in text.lower():
        records = _parse_html_tables(text)
        if records:
            return "html-table", records[:MAX_DATASET_ROWS]
        if "html" in ct or text.lower().startswith("<!doctype html") or "<html" in text.lower():
            raise WebsiteFetchError(
                "No structured HTML data table (with >= 2 columns and >= 2 data rows) was found on this webpage."
            )

    csv_records = _parse_csv_records(text)
    if csv_records:
        return "csv", csv_records[:MAX_DATASET_ROWS]

    raise WebsiteFetchError(
        "Unable to parse structured records from this source. Provide a JSON array/object, CSV/TSV file, or HTML page with a data table."
    )


def sanitize_identifier(raw: str, prefix: str = "") -> str:
    cleaned = re.sub(r"[^a-z0-9_]+", "_", raw.lower()).strip("_")
    cleaned = re.sub(r"_+", "_", cleaned)
    if not cleaned:
        cleaned = "dataset"
    if prefix:
        full = cleaned if cleaned.startswith(prefix) else f"{prefix}{cleaned}"
    else:
        full = cleaned if cleaned[0].isalpha() else f"col_{cleaned}"
    return full[:44].rstrip("_")


def _parse_numeric_value(raw: Any) -> float | None:
    if isinstance(raw, bool) or raw is None:
        return None
    if isinstance(raw, (int, float)):
        val = float(raw)
        return val if math.isfinite(val) else None
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s:
        return None
    # Strip common currency/formatting symbols cleanly
    s = re.sub(r"[,$₹€£%\s]", "", s)
    if not re.fullmatch(r"[-+]?(?:\d+\.?\d*|\.\d+)", s):
        return None
    try:
        val = float(s)
        return val if math.isfinite(val) else None
    except ValueError:
        return None


def _infer_unit(col_name: str, sample_raw_values: list[Any]) -> str:
    lower = col_name.lower()
    for rv in sample_raw_values[:20]:
        if isinstance(rv, str):
            if "₹" in rv or "inr" in lower:
                return "INR"
            if "$" in rv or "usd" in lower:
                return "USD"
            if "%" in rv or "pct" in lower or "rate" in lower:
                return "%"
    if any(tok in lower for tok in ("salary", "bonus", "price", "revenue", "cost", "amount", "income")):
        return "units"
    if "year" in lower or "tenure" in lower or "age" in lower:
        return "years"
    if "score" in lower or "rating" in lower:
        return "points"
    return ""


def profile_records(raw_records: list[dict[str, Any]]) -> dict[str, Any]:
    if not raw_records:
        raise WebsiteFetchError("Dataset does not contain any records.")

    # Collect and sanitize columns in discovery order
    raw_keys: list[str] = []
    seen_raw: set[str] = set()
    for rec in raw_records[:200]:
        for k in rec.keys():
            ks = str(k)
            if ks not in seen_raw:
                seen_raw.add(ks)
                raw_keys.append(ks)

    if not raw_keys:
        raise WebsiteFetchError("Dataset does not contain valid columns.")

    key_map: dict[str, str] = {}
    used_cols: set[str] = set()
    for rk in raw_keys[:30]:
        base = sanitize_identifier(rk)
        candidate = base
        idx = 2
        while candidate in used_cols:
            candidate = f"{base[:38]}_{idx}"
            idx += 1
        used_cols.add(candidate)
        key_map[rk] = candidate

    normalized_records: list[dict[str, Any]] = []
    for rec in raw_records[:MAX_DATASET_ROWS]:
        norm_rec: dict[str, Any] = {}
        for rk, clean_k in key_map.items():
            norm_rec[clean_k] = rec.get(rk)
        normalized_records.append(norm_rec)

    attributes: list[dict[str, Any]] = []
    filters: dict[str, list[str]] = {}
    columns_meta: list[dict[str, str]] = []

    for rk, clean_k in key_map.items():
        non_empty = [
            rec[clean_k]
            for rec in normalized_records
            if rec.get(clean_k) is not None and str(rec.get(clean_k)).strip() != ""
        ]
        if not non_empty:
            continue

        numeric_vals: list[float] = []
        for v in non_empty:
            num = _parse_numeric_value(v)
            if num is not None:
                numeric_vals.append(num)

        if len(numeric_vals) >= max(2, int(len(non_empty) * 0.7)):
            min_v = min(numeric_vals)
            max_v = max(numeric_vals)
            if math.isclose(min_v, max_v):
                if math.isclose(min_v, 0.0):
                    bounds = [0.0, 100.0]
                else:
                    bounds = [round(min_v * 0.8, 4), round(max_v * 1.2, 4)]
            else:
                bounds = [round(min_v, 4), round(max_v, 4)]

            for rec in normalized_records:
                parsed_num = _parse_numeric_value(rec.get(clean_k))
                if parsed_num is not None:
                    rec[clean_k] = parsed_num

            label = re.sub(r"[_\-]+", " ", rk).strip().title() or clean_k
            unit = _infer_unit(clean_k, non_empty)
            attributes.append(
                {
                    "name": clean_k,
                    "label": label,
                    "unit": unit,
                    "bounds": bounds,
                }
            )
            columns_meta.append({"name": clean_k, "type": "numeric"})
        else:
            distinct_vals: list[str] = []
            seen_vals: set[str] = set()
            for v in non_empty:
                sv = re.sub(r"\s+", " ", str(v)).strip()
                if sv and "'" not in sv and len(sv) <= 80 and sv.lower() not in seen_vals:
                    seen_vals.add(sv.lower())
                    distinct_vals.append(sv)
            if 2 <= len(distinct_vals) <= 30 and len(filters) < 6:
                filters[clean_k] = sorted(distinct_vals, key=str.lower)
                for rec in normalized_records:
                    if rec.get(clean_k) is not None:
                        rec[clean_k] = re.sub(r"\s+", " ", str(rec[clean_k])).strip()
            columns_meta.append({"name": clean_k, "type": "text"})

    if len(normalized_records) < 5:
        raise WebsiteFetchError(
            f"Privacy k-anonymity requires at least 5 records for analysis (found {len(normalized_records)})."
        )

    return {
        "records": normalized_records,
        "schema": {
            "rowCount": len(normalized_records),
            "attributes": attributes,
            "filters": filters,
            "columns": columns_meta,
        },
    }


def fetch_and_profile_website(raw_url: str, format_hint: str = "auto") -> dict[str, Any]:
    started = time.perf_counter()
    validated_url, raw_bytes, content_type, status_code = fetch_website_bytes(raw_url)
    fmt, raw_records = parse_structured_records(
        raw_bytes, content_type=content_type, url=validated_url, format_hint=format_hint
    )
    profiled = profile_records(raw_records)
    latency_ms = round((time.perf_counter() - started) * 1000, 2)
    return {
        "url": validated_url,
        "httpStatus": status_code,
        "format": fmt,
        "latencyMs": latency_ms,
        "records": profiled["records"],
        "schema": profiled["schema"],
    }


def probe_website_target(raw_url: Any) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        validated_url, raw_bytes, content_type, status_code = fetch_website_bytes(str(raw_url or ""))
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        try:
            fmt, records = parse_structured_records(raw_bytes, content_type=content_type, url=validated_url)
            profiled = profile_records(records)
            schema = profiled["schema"]
            msg = (
                f"Website HTTP {status_code} reachable ({latency_ms} ms) · "
                f"Detected {fmt.upper()} dataset ({schema['rowCount']} rows, "
                f"{len(schema['attributes'])} numeric attributes)."
            )
            return {
                "ok": True,
                "engine": "website",
                "target": validated_url,
                "latencyMs": latency_ms,
                "format": fmt,
                "rowCount": schema["rowCount"],
                "message": msg,
            }
        except WebsiteFetchError as parse_exc:
            return {
                "ok": True,
                "engine": "website",
                "target": validated_url,
                "latencyMs": latency_ms,
                "message": f"Website HTTP {status_code} reachable ({latency_ms} ms). {parse_exc}",
            }
    except WebsiteFetchError as exc:
        return {"ok": False, "error": str(exc)}
