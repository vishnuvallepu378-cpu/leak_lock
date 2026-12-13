# Leak Lock (Python Edition)
A Privacy-Preserving Framework for Cumulative Information Leakage Detection and Control in Repeated Query Systems.

## Architecture
- **Backend & Privacy Engine (Python 3.11+)**: `server.py` and `leaklock_py/` implement the `ThreadingHTTPServer` REST API, SQLite persistence (`sqlite3`), SQL structural firewall (`query_parser.py`), multi-factor similarity & complementary partition differencing detector (`query_similarity.py`, `leakage_detection.py`), Laplace differential privacy engine (`differential_privacy.py`), scrypt password hashing + OpenSSL AES-256-GCM audit envelopes (`crypto.py`), and SHA-256 hash-chained audit ledger (`audit_logger.py`) using Python standard library modules (`libcrypto.so.3` via `ctypes`) with zero third-party Python dependencies.
- **Frontend UI**: Static React + Tailwind + Chart.js bundle built into `dist/` via `npm run build` and served directly by `python3 server.py`.

## Running
```bash
npm run build
python3 server.py
```

## Testing
```bash
python3 -m unittest discover -s tests -v
```
