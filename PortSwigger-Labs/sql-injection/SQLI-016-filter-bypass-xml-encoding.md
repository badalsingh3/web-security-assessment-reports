# SQLI-016: SQL injection with filter bypass via XML encoding

**Author:** Badal Singh
**Date:** 28/12/2026
**Environment:** PortSwigger Web Security Academy (intentionally vulnerable training environment)
**Lab:** SQL injection with filter bypass via XML encoding

| Field | Value |
| ----- | ----- |
| Ref ID | SQLI-016 |
| Risk | Critical |
| Likelihood / exploitability | High. Unauthenticated, no special access, single encoded payload reliably bypasses the filter, fully automatable |
| CVSS 3.1 | 9.8, `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| Affected asset | `POST /product/stock` on the shop application (`storeId` XML element) |
| WSTG | WSTG-INPV-05, Testing for SQL Injection (v4.2, section 4.7.5) |
| Other references | CWE-89, CWE-693 (Protection Mechanism Failure), OWASP Top 10 A05:2025 (Injection) |

## Description

The stock-check endpoint accepts `productId` and `storeId` values inside an XML request body and passes the `storeId` value into a backend SQL query without parameterization. A Web Application Firewall (WAF) positioned in front of the application blocks SQL injection payloads submitted as plain text, but this control can be bypassed by encoding the payload as XML numeric character references. The backend XML parser decodes these references into the literal SQL payload only after the WAF's signature-based inspection has already passed the request, allowing the filter to be evaded entirely while the payload remains fully functional once parsed.

The underlying query is most likely of this form:

```sql
SELECT stock FROM stock_table WHERE productId = ? AND storeId = <storeId>
```

## Steps to reproduce

1. Intercepted the `POST /product/stock` request and observed that `productId` and `storeId` are submitted as XML elements in the request body.
2. Replaced the `storeId` value with an arithmetic expression, `1+1`, and observed stock data for a different store, confirming the value is evaluated server-side rather than treated as a literal.
3. Attempted to determine the number of columns returned by the underlying query using `1 UNION SELECT NULL` in place of the `storeId` value. The request was blocked and flagged as a potential attack by the WAF.
4. Re-submitted the same payload with each character encoded as an XML numeric character reference (e.g. `1` as `&#49;`) within the `storeId` element. The encoded request passed WAF inspection and was evaluated normally by the application, confirming the filter had been bypassed by encoding the payload past the WAF's signature-based inspection, which runs before the backend XML parser decodes the entities. See Figure 1.
5. Continued column enumeration using the same encoding technique and confirmed the query returns exactly one column; requests specifying additional columns produced an error response (`0 units`).
6. Within the single-column constraint, concatenated the `username` and `password` columns from the `users` table using a `~` delimiter, with the payload again submitted as XML-encoded characters:
   `1 UNION SELECT username || '~' || password FROM users`
7. Sent the request and received the full set of usernames and passwords from the `users` table, delimited by `~`, in the response body. See Figure 2.
8. Used the recovered administrator credentials to authenticate to the application, confirming a complete authentication bypass. The lab was marked solved.

## Impact

Full compromise of the application's user credential store was achieved, including the administrator account. The recovered credentials were used to log in as administrator, demonstrating complete authentication bypass and full compromise of data confidentiality for all user accounts. Because the extracted credentials grant administrator-level access, the realistic impact extends beyond read access to the ability to modify or disrupt application data and functionality as the highest-privilege user, which is reflected in the CVSS impact sub-scores above. The risk is rated Critical, exceeding the equivalent credential-disclosure findings in SQLI-009 through SQLI-012, since this finding additionally demonstrates a successful bypass of an active protection control (the WAF), not just the underlying injection.

This finding also illustrates that a WAF relying on signature matching against the raw request is not a reliable control when the backend performs its own decoding/normalization (here, XML entity decoding) after the WAF's inspection point — the same class of bypass would apply to any filter that inspects input before it is fully normalized.

## Evidence

![Figure 1: Request with the encoded UNION SELECT NULL payload in the storeId element, response showing a single null column and confirming the WAF has been bypassed (session cookie redacted)](evidence/sqli-lab16-columns.png)

*Figure 1: Request with the WAF-bypassing, XML-encoded `1 UNION SELECT NULL` payload, confirming the query returns a single column. Session cookie redacted.*

![Figure 2: Request with the encoded UNION SELECT payload concatenating username and password, response listing all usernames and passwords including administrator (session cookie redacted)](evidence/sqli-lab16-exploit.png)

*Figure 2: Request with the encoded `1 UNION SELECT username || '~' || password FROM users` payload, returning the full set of usernames and passwords, including `administrator`. Session cookie redacted.*

## Remediation

- **Primary fix:** use parameterized queries (prepared statements) for all database access, so user input cannot alter the query's logical structure, regardless of the data format (XML, JSON, form data) in which it arrives.
- **Defense in depth:**
  - Do not rely on a WAF as the primary control against injection — it should be a supplementary layer, not a substitute for secure query construction.
  - If WAF filtering is retained, ensure inspection occurs after normalization/decoding of the payload (XML entities, URL encoding, etc.), not before.
  - Apply strict server-side input validation on `storeId` (e.g., enforce numeric type) before it reaches any query logic.
  - Apply least-privilege database accounts: the application's database user should not have read access to tables it does not need at runtime.
  - Store passwords using a modern salted hash (e.g. bcrypt, scrypt, or Argon2), never in cleartext — this limits the damage of extraction even if an injection point is later found.

## Additional resources

- OWASP WSTG: Testing for SQL Injection (WSTG-INPV-05)
- CWE-89: Improper Neutralization of Special Elements used in an SQL Command
- CWE-693: Protection Mechanism Failure
- PortSwigger Web Security Academy: SQL injection

## Raw request

Session cookie redacted.

```http
POST /product/stock HTTP/2
Host: 0af900ff030035a18bdf503c00e500a8.web-security-academy.net
Cookie: session=[REDACTED]
Content-Type: application/xml
Content-Length: 194

<?xml version="1.0" encoding="UTF-8"?>
<stockCheck>
    <productId>4</productId>
    <storeId>[XML numeric character references decoding to: 1 UNION SELECT username || '~' || password FROM users]</storeId>
</stockCheck>
```
