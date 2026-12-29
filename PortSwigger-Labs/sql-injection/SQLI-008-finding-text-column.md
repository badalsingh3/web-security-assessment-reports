# SQLI-008: SQL injection UNION attack — finding a column containing text

**Author:** Badal Singh
**Date:** 20/12/2026
**Environment:** PortSwigger Web Security Academy (intentionally vulnerable training environment)
**Lab:** SQL injection UNION attack, finding a column containing text

| Field | Value |
| ----- | ----- |
| Ref ID | SQLI-008 |
| Risk | Medium (based on demonstrated impact; see Impact) |
| Likelihood / exploitability | High. Unauthenticated, no special access, a handful of sequential requests, no filtering observed |
| CVSS 3.1 | 5.3, `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |
| Affected asset | `GET /filter?category=` on the shop application |
| WSTG | WSTG-INPV-05, Testing for SQL Injection (v4.2, section 4.7.5) |
| Other references | CWE-89, OWASP Top 10 A05:2025 (Injection) |

## Description

The `category` parameter is vulnerable to SQL injection and supports UNION-based attacks. With the column count already established at three, the next step toward extracting arbitrary data is finding which column position(s) accept string (text) data, since numeric or other typed columns will reject a string value and cause a database error. The underlying query is most likely of this form:

```sql
SELECT name, description, price FROM products WHERE category = '<input>' AND released = 1
```

Placing a string literal in each column position in turn identifies which columns can hold arbitrary text, and are therefore usable for extracting string data such as usernames, passwords, or schema information in later steps.

## Steps to reproduce

1. With the column count confirmed at three (`UNION SELECT NULL,NULL,NULL` succeeds), test each position for string support:
   - Placing a string literal in position 1 causes a database error (the column is not a text type).
   - Request `/filter?category=Gifts'+UNION+SELECT+NULL,'G0e3Vr',NULL--+-`, placing a string literal in position 2. The response renders normally, with `G0e3Vr` appearing in the product listing in place of a real value. See Figure 1.
2. This confirms position 2 of the query accepts string data and can be used to extract text-based results in later UNION-based attacks.

## Evidence

![Figure 1: UNION SELECT with a string literal in the second column position, rendering the literal value G0e3Vr in the product listing, confirming the column accepts text (session cookie redacted)](evidence/sqli-lab8-result.png)

*Figure 1: Request placing the string literal `G0e3Vr` in the second column position. The value renders in the product listing exactly as supplied, confirming that column accepts text. Session cookie redacted.*

An earlier exploratory request arrived at the same conclusion indirectly: `UNION SELECT NULL,COLUMN_NAME,NULL FROM INFORMATION_SCHEMA.COLUMNS` executed without error and returned real schema column names (e.g. `aggcombinefn`, `relreplident`) in that position. This worked because `COLUMN_NAME` is itself a text column in that metadata view, so its success also demonstrates that position 2 accepts text, though less directly than a literal string test. See Figure 2.

![Figure 2: Exploratory UNION SELECT reading COLUMN_NAME from INFORMATION_SCHEMA.COLUMNS, which also confirms the second column accepts text, via metadata rather than a literal string (session cookie redacted)](evidence/sqli-lab8-column-enum.png)

*Figure 2: An earlier, indirect confirmation: selecting the real `COLUMN_NAME` metadata column into position 2 also succeeds, since that column holds text values. Session cookie redacted.*

## Impact

On its own, this step discloses only which column position holds text data and does not directly expose sensitive information. It is, however, a necessary precondition for extracting arbitrary string data via UNION-based attacks, including the database content extraction already demonstrated in SQLI-005 and SQLI-006. The risk is rated on the demonstrated impact here, while noting its role in enabling higher-impact attacks elsewhere.

## Remediation

- **Primary fix:** use parameterized queries (prepared statements) for all database access, so that user input cannot be used to probe or alter the structure of the underlying query.
- **Defense in depth:** return generic error messages instead of raw database errors that reveal type mismatches, and apply least-privilege database accounts so that even a successful injection has limited read access to schema metadata and application tables.

## Additional resources

- OWASP WSTG: Testing for SQL Injection (WSTG-INPV-05)
- CWE-89: Improper Neutralization of Special Elements used in an SQL Command
- PortSwigger Web Security Academy: SQL injection

## Raw requests

Session cookie redacted.

```http
GET /filter?category=Gifts'+UNION+SELECT+NULL,'G0e3Vr',NULL--+- HTTP/2
Host: 0a0c001903d6c9fd816c9423000400de.web-security-academy.net
Cookie: session=[REDACTED]
```

```http
GET /filter?category=Gifts'+UNION+SELECT+NULL,COLUMN_NAME,NULL+FROM+INFORMATION_SCHEMA.COLUMNS--+- HTTP/2
Host: 0a0c001903d6c9fd816c9423000400de.web-security-academy.net
Cookie: session=[REDACTED]
```
