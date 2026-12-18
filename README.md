# SQL Injection Detector Tool

A SQL injection scanner for learning and testing, plus an intentionally vulnerable Flask app to test it against. For authorized testing and study only — do not run the scanner against systems you do not own or do not have permission to test.

## What is in this repo

- `sql_injection_detector/scanner.py` — the main tool. It crawls a target URL, finds forms and query parameters, and tests them with common SQL injection payloads.
- `sql_injection_detector/vulnerable_app.py` — a Flask web app intentionally vulnerable to SQL injection (SQLite), for testing the scanner locally.
- `sql_injection_detector/secure_app.py` — the same app with parameterized queries (port 5001). The scanner must find vulnerabilities in the vulnerable app and none here: the before/after proof.
- `sql_injection_detector/inspect_db.py` — prints the tables and rows of the test database created by the vulnerable app.
- `sql_injection_detector/requirements.txt` — dependencies (`requests`, `beautifulsoup4`, `flask`).

## Features

- Form detection: automatically finds forms on a page.
- Parameter fuzzing: tests URL query parameters (for example, `?id=1`).
- Form fuzzing: tests form input fields (GET and POST).
- Error detection: identifies SQL errors from MySQL, PostgreSQL, MSSQL, Oracle, SQLite and more.
- Boolean differential detection: true/false condition pairs catch blind injection even when no database error is shown.
- Baseline check: error signatures already present on the untouched page are ignored, cutting false positives.
- Polite scanning: per-request timeout and a configurable delay between requests.
- JSON report: `--json report.json` saves structured findings; exit code 2 when something is found, 0 when clean (CI-friendly).
- Tests: `python -m pytest tests -q`

## Setup

```bash
pip install -r sql_injection_detector/requirements.txt
```

## Use

### 1. Scan a URL

```bash
python sql_injection_detector/scanner.py http://127.0.0.1:5000 --json report.json
```

### 2. Test against the vulnerable app (local only)

Start the vulnerable app in one terminal:

```bash
python sql_injection_detector/vulnerable_app.py
```

It runs on `http://127.0.0.1:5000` and creates a local `test.db` with demo users on startup. The database file is not committed to this repo.

Then, in another terminal, run the scanner against it:

```bash
python sql_injection_detector/scanner.py http://127.0.0.1:5000
```

Example output:

```text
[*] Detected 2 forms on http://127.0.0.1:5000
[+] SQL Injection vulnerability detected (Form)!
    Target: http://127.0.0.1:5000/search
    Database: SQLite
```

### 3. Compare with the secure version

```bash
python sql_injection_detector/secure_app.py
python sql_injection_detector/scanner.py http://127.0.0.1:5001 --json report-secure.json
```

Expected: `No SQL injection vulnerability detected`, exit code 0, empty findings. Parameterized queries keep user input out of the SQL command, so neither error-based nor boolean detection fires.

### 4. Inspect the test database

```bash
python sql_injection_detector/inspect_db.py
```

## Warning

The vulnerable app is intentionally insecure and must only run locally, for study. Never expose it to the internet, and never scan a website without the owner's permission.
