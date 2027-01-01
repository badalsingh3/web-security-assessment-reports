# SQL Injection Assessment

**Author:** Badal Singh <br>
**Environment:** PortSwigger Web Security Academy (intentionally vulnerable training environment) <br>
**Methodology:** OWASP Web Security Testing Guide (WSTG) v4.2. Findings are mapped to WSTG, CWE, and the OWASP Top 10 (2025). <br>

Each lab is documented as one finding in its own file, named `SQLI-NNN-short-description.md`, with its screenshots in `evidence/`.

## Scope and limitations

- Scope: the SQL injection labs in the PortSwigger Web Security Academy. Testing is black-box from the perspective of an unauthenticated user unless a lab provides credentials. Each lab is treated as a separate client application.
- Lab environments reset between sessions, so evidence is captured at the time of testing.
- Out-of-band labs that require Burp Collaborator are out of scope for the Community Edition of Burp Suite used here.

## Disclaimer

This is a point-in-time assessment of an intentionally vulnerable training environment. It is not a warranty that all security issues were identified, and it is produced for learning and portfolio purposes only. All testing was performed on systems provided for security training.

## Findings summary

| Ref. ID | Title | Risk Level | File |
| ------- | ----- | ---------- | ---- |
| SQLI-001 | SQL injection in product category filter | Medium | [SQLI-001-where-clause-hidden-data.md](SQLI-001-where-clause-hidden-data.md) |
| SQLI-002 | SQL injection authentication bypass via login form | High | [SQLI-002-login-auth-bypass.md](SQLI-002-login-auth-bypass.md) |
| SQLI-003 | SQL injection UNION attack retrieving database version (Oracle) | Medium | [SQLI-003-database-fingerprinting-oracle.md](SQLI-003-database-fingerprinting-oracle.md) |
| SQLI-004 | SQL injection UNION attack retrieving database version (MySQL) | Medium | [SQLI-004-database-fingerprinting-mysql.md](SQLI-004-database-fingerprinting-mysql.md) |
| SQLI-005 | SQL injection — listing database contents on non-Oracle databases | High | [SQLI-005-listing-database-contents-nonoracle.md](SQLI-005-listing-database-contents-nonoracle.md) |
| SQLI-006 | SQL injection — listing database contents on Oracle | High | [SQLI-006-listing-database-contents-oracle.md](SQLI-006-listing-database-contents-oracle.md) |
| SQLI-007 | SQL injection UNION attack — determining the number of columns returned by the query | Medium | [SQLI-007-determining-column-count.md](SQLI-007-determining-column-count.md) |
| SQLI-008 | SQL injection UNION attack — finding a column containing text | Medium | [SQLI-008-finding-text-column.md](SQLI-008-finding-text-column.md) |
| SQLI-009 | SQL injection UNION attack — retrieving data from other tables | High | [SQLI-009-retrieving-data-from-other-tables.md](SQLI-009-retrieving-data-from-other-tables.md) |
| SQLI-010 | SQL injection UNION attack — retrieving multiple values in a single column | High | [SQLI-010-multiple-values-single-column.md](SQLI-010-multiple-values-single-column.md) |
| SQLI-011 | Blind SQL injection with conditional responses | High | [SQLI-011-Blind-SQL-injection-with-conditional-responses.md](SQLI-011-Blind-SQL-injection-with-conditional-responses.md) |
| SQLI-012 | Blind SQL injection with conditional errors | High | [SQLI-012-Blind-SQL-injection-with-conditional-errors.md](SQLI-012-Blind-SQL-injection-with-conditional-errors.md) |
| SQLI-013 | Visible error-based SQL injection | High | [SQLI-013-visible-error-based-SQL-injection.md](SQLI-013-visible-error-based-SQL-injection.md) |
| SQLI-014 | Blind SQL injection with time delays | Medium | [SQLI-014-Blind-SQL-injection-with-time-delays.md](SQLI-014-Blind-SQL-injection-with-time-delays.md) |
| SQLI-015 | Blind SQL injection with time delays and information retrieval | High | [SQLI-015-Blind-SQL-injection-with-time-delays-and-information-retrieval.md](SQLI-015-Blind-SQL-injection-with-time-delays-and-information-retrieval.md) |
| SQLI-016 | SQL injection with filter bypass via XML encoding | Critical | [SQLI-016-filter-bypass-xml-encoding.md](SQLI-016-filter-bypass-xml-encoding.md) |

| Risk level | Count |
| ---------- | ----- |
| Critical | 1 |
| High | 9 |
| Medium | 6 |
| Low | 0 |
| Informational | 0 |

## Risk rating definitions

Ratings combine likelihood (ease of exploitation, access required, availability of exploit code) with the impact actually demonstrated during testing. CVSS 3.1 base scores are a supporting input and not the only factor.

| Rating | Definition |
| ------ | ---------- |
| Critical | Easily exploited and leads to full compromise of the application, its data, or its users. Fix immediately. |
| High | Exploitable with limited effort and gives access to sensitive data or privileged functionality. Fix urgently. |
| Medium | Exploitable and gives access to limited or low-sensitivity data, or requires specific conditions. Fix in the normal remediation cycle. |
| Low | Difficult to exploit or has minor impact. Fix as part of routine hardening. |
| Informational | No direct risk, but a weakness or missing best practice worth noting. |

A finding is rated on what was demonstrated. If further testing shows a larger impact, the finding is re-rated.

## WSTG coverage

"Status" tracks the WSTG test category, not the individual lab — it stays "In progress" until every lab you plan to run against that category is done, and moves to "Complete" once it is.

| WSTG ID (v4.2) | Test | Status | Findings |
| -------------- | ---- | ------ | -------- |
| WSTG-INPV-05 | Testing for SQL Injection | Complete | SQLI-001, SQLI-003, SQLI-004, SQLI-005, SQLI-006, SQLI-007, SQLI-008, SQLI-009, SQLI-010, SQLI-011, SQLI-012, SQLI-013, SQLI-014, SQLI-015, SQLI-016 |
| WSTG-ATHN-04 | Testing for Bypassing Authentication Schema | Complete | SQLI-002 |
