# SQLI-007: SQL injection UNION attack — determining the number of columns returned by the query

**Author:** Badal Singh
**Date:** 20/12/2026
**Environment:** PortSwigger Web Security Academy (intentionally vulnerable training environment)
**Lab:** SQL injection UNION attack, determining the number of columns returned by the query

| Field | Value |
| ----- | ----- |
| Ref ID | SQLI-007 |
| Risk | Medium (based on demonstrated impact; see Impact) |
| Likelihood / exploitability | High. Unauthenticated, no special access, a handful of sequential requests, no filtering observed |
| CVSS 3.1 | 5.3, `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| Affected asset | `GET /filter?category=` on the shop application |
| WSTG | WSTG-INPV-05, Testing for SQL Injection (v4.2, section 4.7.5) |
| Other references | CWE-89, OWASP Top 10 A05:2025 (Injection) |

## Description

The `category` parameter is vulnerable to SQL injection. Before a UNION-based attack can retrieve data, the attacker must first determine how many columns the original query selects, since a `UNION SELECT` must supply the same number of columns as the query it is appended to. A mismatched column count causes the database to reject the query with an error, while a matching count causes it to execute and return results, confirming the number.

The underlying query is most likely of this form:

```sql
SELECT name, description, price FROM products WHERE category = '<input>' AND released = 1
```

## Steps to reproduce

1. Request `/filter?category=Gifts'+UNION+SELECT+NULL,NULL--+-` (two `NULL` columns). The server returns `500 Internal Server Error`, indicating the query does not have two columns. See Figure 1.
2. Request `/filter?category=Gifts'+UNION+SELECT+NULL,NULL,NULL--+-` (three `NULL` columns). The response renders normally and lists real products, confirming the query selects exactly three columns. See Figure 2.

## Impact

On its own, this step only discloses that the query uses three columns and does not directly expose data. However, it is a necessary precondition for every UNION-based attack against this injection point, including the data extraction already demonstrated in SQLI-005 and SQLI-006 against other category-filter endpoints in this application. The risk is rated on the demonstrated impact here (information disclosure of query structure), while noting its role in enabling higher-impact attacks elsewhere.

## Evidence

![Figure 1: UNION SELECT with two NULL columns, returning a 500 Internal Server Error (session cookie redacted)](evidence/sqli-lab7-errors.png)

*Figure 1: Request with two `NULL` columns causes the application to return an Internal Server Error, indicating the column count is incorrect. Session cookie redacted.*

![Figure 2: UNION SELECT with three NULL columns, rendering normally with real product data and the lab's "Solved" confirmation (session cookie redacted)](evidence/sqli-lab7-columns.png)

*Figure 2: Request with three `NULL` columns executes successfully and renders the product listing normally, confirming the query selects three columns. Session cookie redacted.*

## Remediation

- **Primary fix:** use parameterized queries (prepared statements) for all database access, so that the query structure cannot be probed or altered by user input.
- **Defense in depth:** return generic error messages instead of raw database errors (such as `Internal Server Error` pages that reveal query failure), and apply least-privilege database accounts to limit what a successful injection can access even after the column count is known.

## Additional resources

- OWASP WSTG: Testing for SQL Injection (WSTG-INPV-05)
- CWE-89: Improper Neutralization of Special Elements used in an SQL Command
- PortSwigger Web Security Academy: SQL injection

## Raw requests

Session cookie redacted.

```http
GET /filter?category=Gifts'+UNION+SELECT+NULL,NULL--+- HTTP/2
Host: 0a40003b03c030df810725e900c20069.web-security-academy.net
Cookie: session=[REDACTED]
```

```http
GET /filter?category=Gifts'+UNION+SELECT+NULL,NULL,NULL--+- HTTP/2
Host: 0a40003b03c030df810725e900c20069.web-security-academy.net
Cookie: session=[REDACTED]
```
