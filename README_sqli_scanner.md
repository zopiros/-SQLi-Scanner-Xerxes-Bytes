# 💉 SQLi Scanner — Xerxes Bytes

> A Python-based SQL Injection vulnerability scanner supporting Error-based, UNION-based, and Time-based Blind detection. Built for testing on authorized targets like DVWA, HackTheBox, and TryHackMe.

Built and developed by **[Xerxes Bytes](https://github.com/zopiros)** — a student-driven cybersecurity group focused on scripting, vulnerability analysis, and hands-on security research.

---

## ⚡ Features

- **3 detection techniques** — Error-based, UNION-based, Time-based Blind
- **3 scan levels** — from fast error detection to deep blind injection
- **Form scanning** — automatically finds and tests HTML `<form>` inputs
- **Web crawler** — crawls a website to discover injectable URLs
- **Database fingerprinting** — identifies MySQL, PostgreSQL, MSSQL, Oracle, SQLite
- **Cookie support** — for authenticated scanning (e.g. DVWA with PHPSESSID)
- **Smart baseline** — avoids false positives by comparing against normal responses
- **Delay option** — slow down requests to avoid WAF detection

---

## 🛠️ Requirements

```bash
pip install requests beautifulsoup4
```

---

## 🚀 Usage

### Interactive menu
```bash
python3 sqli_scanner.py
```

### Scan URL parameters
```bash
python3 sqli_scanner.py -u "http://dvwa.local/vulnerabilities/sqli/?id=1&Submit=Submit"
```

### Scan with cookie (authenticated)
```bash
python3 sqli_scanner.py \
  -u "http://dvwa.local/vulnerabilities/sqli/?id=1&Submit=Submit" \
  --cookie "PHPSESSID=abc123; security=low"
```

### Scan level 2 (+ UNION-based)
```bash
python3 sqli_scanner.py -u "http://target.com/page.php?id=1" --level 2
```

### Scan level 3 (+ Time-based Blind)
```bash
python3 sqli_scanner.py -u "http://target.com/page.php?id=1" --level 3
```

### Scan HTML forms
```bash
python3 sqli_scanner.py -u "http://dvwa.local/vulnerabilities/sqli/" --forms
```

### Crawl and scan entire site
```bash
python3 sqli_scanner.py --crawl "http://testphp.vulnweb.com" --depth 2
```

---

## 📋 Arguments

| Argument | Description | Default |
|----------|-------------|---------|
| `-u`, `--url` | Target URL with parameters | — |
| `--level` | Scan depth: 1=error, 2=+union, 3=+time | `1` |
| `--forms` | Scan HTML form inputs | — |
| `--crawl` | Crawl site and find injectable URLs | — |
| `--depth` | Crawl depth | `1` |
| `--cookie` | Auth cookie string | — |
| `--timeout` | Request timeout (seconds) | `10` |
| `--delay` | Delay between requests | `0` |
| `-v`, `--verbose` | Show each payload being tested | — |

---

## 📸 Example Output

```
  [*] Found 1 parameter(s): id

  [*] Baseline: status=200, size=1247B

  [>>] Testing parameter: [id]

  [VULNERABLE!]
  ───────────────────────────────────────────────────────
  Type    : Error-based
  Param   : id
  Method  : GET
  Payload : '
  Database: MySQL
  Pattern : you have an error in your sql syntax
  ───────────────────────────────────────────────────────

  ════════════════════════════════════════════════════════
  SCAN SUMMARY
  ════════════════════════════════════════════════════════

  Target   : http://dvwa.local/vulnerabilities/sqli/?id=1
  Level    : 1
  Tested   : 19 payloads
  Duration : 2.3s
  Found    : 1 vulnerability(ies)

  ⚠ VULNERABILITIES FOUND:
  [Error-based] param=[id] payload='

  [*] Recommended fix: Use prepared statements / parameterized queries
  [*] Never concatenate user input directly into SQL queries!
```

---

## 🧠 How It Works

### What is SQL Injection?
When a web application builds SQL queries by concatenating user input directly, an attacker can inject SQL code:

```php
// VULNERABLE code
$query = "SELECT * FROM users WHERE id = " . $_GET['id'];

// Normal request: id=1
SELECT * FROM users WHERE id = 1

// Injected request: id=1' OR '1'='1
SELECT * FROM users WHERE id = 1' OR '1'='1
// This returns ALL users!
```

### The 3 Detection Types

#### 1. Error-based
Send a payload that breaks the SQL syntax. If the server returns a database error message, the parameter is injectable.
```
Payload: '
Response: "You have an error in your SQL syntax near '''"
Result: VULNERABLE (MySQL)
```

#### 2. UNION-based
Append a UNION SELECT to read data from other tables:
```sql
-- Original query
SELECT name FROM products WHERE id = 1

-- After injection with: 1 UNION SELECT @@version--
SELECT name FROM products WHERE id = 1
UNION SELECT @@version--
-- Returns: 8.0.32-MySQL Community Server
```

#### 3. Time-based Blind
When no error or data is visible, use SLEEP() to detect vulnerability:
```sql
-- If vulnerable, this takes 3+ seconds to respond
id=1' AND SLEEP(3)--

-- Normal response: ~0.1s
-- Injected response: ~3.1s → VULNERABLE!
```

### Database Fingerprinting
Each database has unique error messages and functions:

| Database | Error Pattern | Sleep Function |
|----------|--------------|----------------|
| MySQL | `You have an error in your SQL syntax` | `SLEEP(3)` |
| PostgreSQL | `pg_query(): Query failed` | `pg_sleep(3)` |
| MSSQL | `Microsoft SQL Server` | `WAITFOR DELAY '0:0:3'` |
| Oracle | `ORA-00907` | `dbms_pipe.receive_message` |
| SQLite | `SQLite3::query` | — |

### The Fix — Prepared Statements
```php
// VULNERABLE
$query = "SELECT * FROM users WHERE id = " . $_GET['id'];

// SAFE — parameterized query
$stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
$stmt->execute([$_GET['id']]);
```

---

## 🎯 Recommended Practice Environments

### DVWA (Damn Vulnerable Web Application)
```bash
docker run -p 80:80 vulnerables/web-dvwa
# Set security level to "Low" in DVWA
# URL: http://localhost/vulnerabilities/sqli/?id=1&Submit=Submit
# Cookie: PHPSESSID=<your_session>; security=low
```

### Public Legal Test Targets
- **testphp.vulnweb.com** — legally scannable test site by Acunetix
- **TryHackMe** — SQL injection rooms
- **HackTheBox** — web challenge machines
- **WebGoat** — `docker run -p 8080:8080 webgoat/webgoat`

---

## ⚠️ Legal Disclaimer

SQL injection scanning without permission is **illegal** and constitutes unauthorized computer access in most countries.

**ONLY use this tool on:**
- Systems you own
- DVWA, WebGoat, or other intentionally vulnerable applications
- TryHackMe / HackTheBox lab environments
- Systems where you have explicit written permission

The Xerxes Bytes team takes **no responsibility** for misuse of this software.

---

## 👥 About Xerxes Bytes

**Xerxes Bytes** is a student cybersecurity group exploring offensive and defensive security through hands-on projects. We build open-source tools to learn scripting, penetration testing techniques, and vulnerability research in controlled environments.

🔗 GitHub: [github.com/zopiros](https://github.com/zopiros)

---

## 📄 License

MIT License — free to use, modify, and distribute with attribution.
