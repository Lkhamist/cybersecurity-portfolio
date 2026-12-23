# Synthetic SQL Authentication Log Investigation

- **Program:** Google Cybersecurity Professional Certificate (Coursera & Bermuda College — Course 4: *Tools of the Trade: Linux and SQL*) · CompTIA Security+ Domain 4.0
- **Date:** `2026-12-23`
- **Dataset:** 100% Synthetic SQLite Dataset (RFC 5737 documentation IPs `198.51.100.44` and `203.0.113.77`; RFC 1918 private IPs `10.20.x.x`)

---

## 1. Security Context & Objective

During a routine authentication review, the security operations team needed to answer four high-priority questions from employee directory records (`employees`) and authentication logs (`auth_logs`):

1. Did any **inactive/offboarded account** authenticate successfully?
2. Which accounts and source IPs generated **repeated failed login bursts**?
3. Did any failed login burst **transition into a successful login** from the same source IP (indicating credential compromise)?
4. Were there login attempts targeting **unrecognized usernames** not present in the employee directory?

---

## 2. Reproducible Synthetic Schema & Dataset (SQLite)

Anyone can reproduce this exact investigation locally with `sqlite3` or Python's built-in `sqlite3` module:

```sql
CREATE TABLE employees (
    emp_id INTEGER PRIMARY KEY,
    username TEXT NOT NULL,
    department TEXT NOT NULL,
    role TEXT NOT NULL,
    active INTEGER NOT NULL
);

CREATE TABLE auth_logs (
    log_id INTEGER PRIMARY KEY,
    event_time TEXT NOT NULL,
    username TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    event_type TEXT NOT NULL,
    success INTEGER NOT NULL
);

INSERT INTO employees VALUES
(101, 'j.smith',    'Finance',     'Analyst',         1),
(102, 'm.patel',    'Engineering', 'SysAdmin',        1),
(103, 'a.chen',     'HR',          'Coordinator',     1),
(104, 'r.gomez',    'Operations',  'Contractor',      0),
(105, 'svc_backup', 'IT',          'Service Account', 1);

INSERT INTO auth_logs VALUES
(1,  '2026-12-20 08:15:10', 'j.smith',     '10.20.1.14',    'SSH_LOGIN', 1),
(2,  '2026-12-20 08:30:02', 'm.patel',     '10.20.1.22',    'SSH_LOGIN', 1),
(3,  '2026-12-20 22:01:11', 'r.gomez',     '198.51.100.44', 'SSH_LOGIN', 0),
(4,  '2026-12-20 22:01:18', 'r.gomez',     '198.51.100.44', 'SSH_LOGIN', 0),
(5,  '2026-12-20 22:01:25', 'r.gomez',     '198.51.100.44', 'SSH_LOGIN', 0),
(6,  '2026-12-20 22:02:04', 'r.gomez',     '198.51.100.44', 'SSH_LOGIN', 1),
(7,  '2026-12-20 22:10:00', 'svc_backup',  '10.20.0.5',     'SFTP_SYNC', 1),
(8,  '2026-12-21 02:14:09', 'j.smith',     '203.0.113.77',  'VPN_LOGIN', 0),
(9,  '2026-12-21 02:14:15', 'j.smith',     '203.0.113.77',  'VPN_LOGIN', 0),
(10, '2026-12-21 02:14:21', 'j.smith',     '203.0.113.77',  'VPN_LOGIN', 0),
(11, '2026-12-21 02:14:28', 'j.smith',     '203.0.113.77',  'VPN_LOGIN', 0),
(12, '2026-12-21 02:15:02', 'j.smith',     '203.0.113.77',  'VPN_LOGIN', 1),
(13, '2026-12-21 09:00:45', 'a.chen',      '10.20.1.31',    'VPN_LOGIN', 1),
(14, '2026-12-21 11:05:19', 'unknown_usr', '198.51.100.44', 'SSH_LOGIN', 0),
(15, '2026-12-21 11:05:24', 'unknown_usr', '198.51.100.44', 'SSH_LOGIN', 0);
```

---

## 3. Investigative SQL Queries & Verified Results

### Query 1 — Successful Logins by Inactive Accounts

```sql
SELECT a.event_time, a.username, e.department, e.role, a.source_ip, a.event_type
FROM auth_logs a
JOIN employees e ON a.username = e.username
WHERE e.active = 0 AND a.success = 1
ORDER BY a.event_time;
```

| event_time | username | department | role | source_ip | event_type |
| --- | --- | --- | --- | --- | --- |
| `2026-12-20 22:02:04` | `r.gomez` | Operations | Contractor | `198.51.100.44` | `SSH_LOGIN` |

**Finding:** Offboarded contractor `r.gomez` (`active = 0`) authenticated over SSH from external IP `198.51.100.44` outside business hours, confirming an **incomplete deprovisioning failure**.

---

### Query 2 — Repeated Failed Login Bursts (`>= 2` Failures)

```sql
SELECT username, source_ip, COUNT(*) AS failed_attempts,
       MIN(event_time) AS first_seen, MAX(event_time) AS last_seen
FROM auth_logs
WHERE success = 0
GROUP BY username, source_ip
HAVING COUNT(*) >= 2
ORDER BY failed_attempts DESC;
```

| username | source_ip | failed_attempts | first_seen | last_seen |
| --- | --- | --- | --- | --- |
| `j.smith` | `203.0.113.77` | 4 | `2026-12-21 02:14:09` | `2026-12-21 02:14:28` |
| `r.gomez` | `198.51.100.44` | 3 | `2026-12-20 22:01:11` | `2026-12-20 22:01:25` |
| `unknown_usr` | `198.51.100.44` | 2 | `2026-12-21 11:05:19` | `2026-12-21 11:05:24` |

---

### Query 3 — Brute-Force Bursts Followed by a Successful Login

```sql
SELECT f.username, f.source_ip, f.failed_attempts, s.event_time AS success_time
FROM (
    SELECT username, source_ip, COUNT(*) AS failed_attempts, MAX(event_time) AS last_fail
    FROM auth_logs
    WHERE success = 0
    GROUP BY username, source_ip
    HAVING COUNT(*) >= 3
) f
JOIN auth_logs s
  ON f.username = s.username
 AND f.source_ip = s.source_ip
 AND s.success = 1
 AND s.event_time >= f.last_fail;
```

| username | source_ip | failed_attempts | success_time |
| --- | --- | --- | --- |
| `r.gomez` | `198.51.100.44` | 3 | `2026-12-20 22:02:04` |
| `j.smith` | `203.0.113.77` | 4 | `2026-12-21 02:15:02` |

**Finding:** Both `r.gomez` (SSH) and Finance analyst `j.smith` (VPN at 02:15 AM from external IP `203.0.113.77`) experienced rapid failed attempts followed within 40 seconds by a successful login — a high-severity indicator of credential stuffing or brute-force compromise.

---

### Query 4 — Unrecognized Usernames (`LEFT JOIN` Anti-Join)

```sql
SELECT a.username, a.source_ip, COUNT(*) AS attempts
FROM auth_logs a
LEFT JOIN employees e ON a.username = e.username
WHERE e.username IS NULL
GROUP BY a.username, a.source_ip;
```

| username | source_ip | attempts |
| --- | --- | --- |
| `unknown_usr` | `198.51.100.44` | 2 |

**Finding:** The same external IP (`198.51.100.44`) that accessed the inactive contractor account also probed SSH with an unrecognized username the next morning.

---

## 4. Independent Verification (Hand Tally vs. SQL Totals)

| Check | SQL Result | Hand Tally | Match? |
| --- | --- | --- | --- |
| Total records in `auth_logs` | `15` | 15 rows (`log_id` 1–15) | Yes |
| Successful logins (`success = 1`) | `6` | IDs 1, 2, 6, 7, 12, 13 | Yes |
| Failed logins (`success = 0`) | `9` | IDs 3, 4, 5, 8, 9, 10, 11, 14, 15 (4 + 3 + 2 = 9) | Yes |

---

## 5. Prioritized Remediation Recommendations

1. **Immediate Containment (P1):** Revoke active sessions and disable SSH/VPN credentials for `r.gomez` and `j.smith`; require verified password reset + MFA re-enrollment for `j.smith`.
2. **Identity Lifecycle Hardening (P1):** Automate account deprovisioning so HR/contractor offboarding (`active = 0`) immediately revokes SSH keys, VPN certificates, and directory tokens.
3. **Authentication Controls (P2):** Enforce phishing-resistant MFA on VPN, disable password-based SSH authentication in favor of key-only access, and configure rate limiting / lockout alerts for `>= 3` failures within 60 seconds.
4. **Network & Detection (P2):** Restrict external SSH exposure behind a VPN/bastion host and add SIEM correlation alerts for `inactive_user_success` and `fail_burst_then_success`.
