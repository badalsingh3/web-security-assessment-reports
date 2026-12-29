# SQLI-016: SQL Injection with Filter Bypass via XML Encoding

| Field | Value |
| --- | --- |
| **Risk Level** | Critical |
| **CWE** | CWE-89 (SQL Injection), CWE-693 (Protection Mechanism Failure) |
| **WSTG Reference** | WSTG-INPV-05 (Testing for SQL Injection) |
| **OWASP Top 10 Category** | Injection |
| **Affected Endpoint** | `POST /product/stock` |
| **Affected Parameter** | `storeId` (nested XML element) |
| **Evidence** | `evidence/sqli-016-exploit.png`, `evidence/sqli-016-columns.png` |

## Summary

The stock-check endpoint accepts `productId` and `storeId` values inside an XML request body and passes the `storeId` value into a backend SQL query without adequate sanitization. A Web Application Firewall (WAF) positioned in front of the application blocks SQL injection payloads submitted as plain text, but this control can be bypassed by encoding the payload using XML character entities. The backend XML parser decodes these entities into the literal SQL payload after the WAF's signature-based inspection has already passed the request, allowing the filter to be evaded entirely. Exploitation led to full extraction of the application's user credential store, including the administrator account, and a subsequent authentication bypass.

## Steps to Reproduce

1. Intercepted the `POST /product/stock` request and observed that `productId` and `storeId` are submitted as XML elements in the request body.
2. Substituted the `storeId` value with an arithmetic expression (`1+1`). The response returned stock data for a different store, confirming the value is evaluated server-side rather than treated as a literal.
3. Attempted to determine the number of columns returned by the underlying query using `1 UNION SELECT NULL` in place of the `storeId` value. The request was blocked and flagged as a potential attack by the WAF.
4. Re-submitted the same payload with its characters encoded as XML character entities within the `storeId` element. The encoded request passed WAF inspection and was evaluated normally by the application, confirming the filter had been bypassed.
5. Continued column enumeration using the encoded technique and confirmed the query returns exactly one column; requests specifying additional columns produced an error response (`0 units`).
6. Within the single-column constraint, concatenated the `username` and `password` columns from the `users` table using a `~` delimiter, encoding the payload as in step 4:

   ```xml
   <stockCheck>
       <productId>4</productId>
       <storeId>
           [XML-entity-encoded: 1 UNION SELECT username || '~' || password FROM users]
       </storeId>
   </stockCheck>
   ```

7. Sent the request and received the full set of usernames and passwords from the `users` table, delimited by `~`, in the response body.
8. Used the recovered administrator credentials to authenticate to the application, confirming a complete authentication bypass.

## Evidence

- `evidence/sqli-016-exploit.png` — request/response showing the encoded UNION payload returning concatenated `username~password` pairs for all users, including `administrator`.
- `evidence/sqli-016-columns.png` — request/response confirming the query returns a single column (`UNION SELECT NULL` succeeds; additional columns do not).

## Impact

Full compromise of the application's user credential store was achieved, including the administrator account. The recovered credentials were used to log in as administrator, demonstrating complete authentication bypass and full compromise of data confidentiality for all user accounts.

## Root Cause

- User-supplied XML content is deserialized and its values are passed directly into a SQL query without parameterization.
- The WAF inspects requests prior to XML entity decoding, allowing encoded payloads to evade signature-based detection while remaining fully functional once parsed by the application.

## Remediation

1. Use parameterized queries / prepared statements for all database access; never concatenate user-controlled input into SQL statements regardless of the data format (XML, JSON, form data) in which it arrives.
2. Do not rely on a WAF as the primary control against injection — it should be a supplementary layer, not a substitute for secure query construction.
3. If WAF filtering is retained, ensure inspection occurs after normalization/decoding of the payload (XML entities, URL encoding, etc.), not before.
4. Apply strict server-side input validation on `storeId` (e.g., enforce numeric type) before it reaches any query logic.
