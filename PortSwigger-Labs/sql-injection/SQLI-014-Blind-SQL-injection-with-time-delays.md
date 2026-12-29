# SQLI-014: Blind SQL injection with time delays

**Author:** Badal Singh
**Date:** 24/12/2026
**Environment:** PortSwigger Web Security Academy (intentionally vulnerable training environment)
**Lab:** Blind SQL injection with time delays

| Field | Value |
| ----- | ----- |
| Ref ID | SQLI-014 |
| Risk | Medium (based on demonstrated impact; see Impact) |
| Likelihood / exploitability | High. Unauthenticated, no special access, single-request payload, no filtering observed |
| CVSS 3.1 | 5.3, `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| Affected asset | `GET /` on the shop application (`TrackingId` cookie) |
| WSTG | WSTG-INPV-05, Testing for SQL Injection (v4.2, section 4.7.5) |
| Other references | CWE-89, OWASP Top 10 A05:2025 (Injection) |

## Description

The `TrackingId` cookie is concatenated directly into a SQL query without parameterization. This is a third blind injection point on the same cookie (compare SQLI-011, SQLI-012), using a third kind of oracle: rather than a visible UI element or an HTTP error status, the injected payload forces the database itself to pause for a fixed duration, which is observable purely from response timing. This technique is useful when an application gives no visible or distinguishable signal at all between true and false conditions, since timing is observable regardless of response content.

The underlying query is most likely of this form:

```sql
SELECT TrackingId FROM tracking WHERE TrackingId = '<cookie>'
```

## Steps to reproduce

1. Intercept a request to the front page and modify the `TrackingId` cookie to `TrackingId=x'||pg_sleep(10)--`, which unconditionally invokes PostgreSQL's `pg_sleep()` function for 10 seconds.
2. Submit the request and observe that the application takes approximately 10 seconds to respond, confirming the injected `pg_sleep()` call executes server-side. The lab was marked solved on this basis. See Figure 1.

## Impact

An unauthenticated attacker can inject arbitrary SQL through the `TrackingId` cookie and cause the database to delay its response by a controlled, attacker-chosen duration. This confirms the injection point with no need for visible content, distinguishable errors, or any other application-level signal, since timing alone is a reliable oracle. The demonstrated impact here is limited to confirming the injection; data extraction was not performed. However, this is the same injection point already shown (SQLI-011 through SQLI-013) to expose cleartext usernames and passwords, including the `administrator` account's credentials, via other techniques on this same application, so the practical risk is very likely as severe as those findings. If a time-based conditional payload (e.g. `CASE WHEN (condition) THEN pg_sleep(N) ELSE pg_sleep(0) END`) were used to extract data character by character in the same way as SQLI-011 and SQLI-012, this finding would be re-rated High to match. The Medium rating here reflects only what this specific proof-of-concept demonstrated.

Time-based blind injection is also typically the slowest of the techniques seen in this application to extract data at scale (each character requiring a multi-second round trip), but it is also the hardest to defend against with error suppression or UI normalization alone, since it needs neither.

## Evidence

![Figure 1: Request with an unconditional pg_sleep(10) payload appended to TrackingId, response returned after a 10-second delay with the lab marked Solved (session cookie redacted)](evidence/sqli-lab14-exploit.png)

*Figure 1: Request with `TrackingId=h0Ex1ZCBEdGk0PJO'||pg_sleep(10)--`, confirming the time-based blind injection with an observed ~10-second response delay. The lab is marked Solved. Session cookie redacted.*

## Remediation

- **Primary fix:** use parameterized queries (prepared statements) for all database access, so user input cannot alter the query's logical structure or invoke database functions such as `pg_sleep()`.
- **Defense in depth:**
  - Apply least-privilege database accounts, and where supported, restrict or revoke execute privileges on functions that are not required by the application (such as `pg_sleep` and other delay- or system-level functions).
  - Monitor and alert on abnormally slow database queries or requests, which can indicate active time-based blind SQLi extraction in progress.
  - Store passwords using a modern salted hash (e.g. bcrypt, scrypt, or Argon2), never in cleartext, as a defense-in-depth measure independent of this injection point.

## Additional resources

- OWASP WSTG: Testing for SQL Injection (WSTG-INPV-05)
- CWE-89: Improper Neutralization of Special Elements used in an SQL Command
- PortSwigger Web Security Academy: SQL injection

## Raw request

Session cookie redacted.

```http
GET /filter?category=Lifestyle HTTP/2
Host: 0a45003a04f18b14819711d0001e006c.web-security-academy.net
Cookie: TrackingId=h0Ex1ZCBEdGk0PJO'||pg_sleep(10)--; session=[REDACTED]
Referer: https://0a45003a04f18b14819711d0001e006c.web-security-academy.net/filter?category=Lifestyle
```
