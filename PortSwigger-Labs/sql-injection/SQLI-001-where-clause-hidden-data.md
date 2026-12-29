# SQLI-001: SQL injection in product category filter

**Author:** Badal Singh
**Date:** 19/12/2026
**Environment:** PortSwigger Web Security Academy (intentionally vulnerable training environment)
**Lab:** SQL injection vulnerability in WHERE clause allowing retrieval of hidden data

| Field | Value |
| ----- | ----- |
| Ref ID | SQLI-001 |
| Risk | Medium (based on demonstrated impact; see Impact) |
| Likelihood / exploitability | High. Unauthenticated, no special access, single-request payload, no filtering observed |
| CVSS 3.1 | 5.3, `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| Affected asset | `GET /filter?category=` on the shop application |
| WSTG | WSTG-INPV-05, Testing for SQL Injection (v4.2, section 4.7.5) |
| Other references | CWE-89, OWASP Top 10 A05:2025 (Injection) |

## Description

The `category` parameter is concatenated directly into a SQL query without parameterization. The query is most likely of this form:

```sql
SELECT * FROM products WHERE category = '<input>' AND released = 1
```

Supplying `Gifts' OR '1'='1'-- -` closes the string literal, adds a condition that is always true, and comments out the rest of the query, including the `released = 1` restriction:

```sql
SELECT * FROM products WHERE category = 'Gifts' OR '1'='1'-- -' AND released = 1
```

The application then returns every product row regardless of category or release status.

## Steps to reproduce

1. Request `/filter?category=Gifts`. The response lists only products in the Gifts category.
2. Request `/filter?category=Gifts'+OR+'1'='1'--+-` (the `+` characters are URL-encoded spaces).
3. The response now lists products from multiple categories, including unreleased products the application does not normally display. See Figure 1.

## Impact

An unauthenticated attacker can bypass the application's filtering logic and read product records the business has chosen not to display, such as unreleased items. This finding is rated on that demonstrated impact only. Because user input reaches the SQL parser unmodified, the same injection point very likely allows UNION-based extraction of other tables, such as user credentials. If confirmed, confidentiality impact would rise to High (CVSS 7.5) and the finding would be re-rated High.

## Evidence

![Figure 1: Burp Repeater request with the payload and the rendered response showing the expanded product listing (session cookie redacted)](evidence/sqli-lab1-exploit.png)

*Figure 1: Burp Repeater request with the payload and the rendered response showing the expanded product listing. Session cookie redacted.*

## Remediation

- **Primary fix:** use parameterized queries (prepared statements) for all database access. Never build SQL by string concatenation.
- **Defense in depth:** validate `category` against an allowlist of known category names, run the application's database account with least privilege, and return generic error messages.

## Additional resources

- OWASP WSTG: Testing for SQL Injection (WSTG-INPV-05)
- CWE-89: Improper Neutralization of Special Elements used in an SQL Command
- PortSwigger Web Security Academy: SQL injection

## Raw request

Session cookie redacted.

```http
GET /filter?category=Gifts'+OR+'1'='1'--+- HTTP/2
Host: 0af100a1048ec69b83dcc9e500380086.web-security-academy.net
Cookie: session=[REDACTED]
Accept-Language: en-US,en;q=0.9
Upgrade-Insecure-Requests: 1
Referer: https://0af100a1048ec69b83dcc9e500380086.web-security-academy.net/filter?category=Food+%26+Drink
```
