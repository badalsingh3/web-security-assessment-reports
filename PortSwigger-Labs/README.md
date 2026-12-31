# Web Application Security Assessment Portfolio

**Author:** Badal Singh <br>
**Environment:** PortSwigger Web Security Academy (intentionally vulnerable training environments) <br>
**Methodology:** OWASP Web Security Testing Guide (WSTG) v4.2. Findings are mapped to WSTG, CWE, and the OWASP Top 10 (2025).

## About this project

This repository documents a series of web application penetration testing engagements carried out against PortSwigger Web Security Academy labs, written up as if for a client assessment rather than as lab walkthroughs. Each vulnerability class is treated as its own module, with its own scope, findings, and README, following a consistent reporting structure throughout.

The goal is to build a structured, methodology-driven portfolio of web application security findings — one module per vulnerability class — suitable for demonstrating VAPT (Vulnerability Assessment and Penetration Testing) assessment and reporting skills.

## Repository structure

```
.
└── sql-injection/
    ├── sql-injection.md                  # Module summary, findings table, WSTG coverage
    ├── SQLI-NNN-short-description.md
    ├── evidence/
    │   └── sqli-labNN-*.png
    └── ...
```

Additional modules (access control, authentication, JWT) will be added as sibling directories alongside `sql-injection/`, each self-contained with its own README, findings, and evidence folder, following the same conventions.

## Reporting conventions (applies across all modules)

- Each distinct lab/vulnerability is documented as one finding file, named `<PREFIX>-NNN-short-description.md`, where `<PREFIX>` identifies the vulnerability class (e.g. `SQLI`, and later `AC`, `AUTH`, `JWT`).
- Screenshots supporting a finding are stored in that module's `evidence/` folder and referenced from the finding file.
- Each finding file includes: a metadata table (risk, CVSS, affected asset, WSTG/CWE/OWASP references), a description of the vulnerability and root cause, numbered steps to reproduce with full payloads (not abbreviated), evidence references, impact analysis, and remediation guidance.
- Risk ratings combine likelihood (ease of exploitation, access required, automatability) with the impact actually demonstrated during testing, with CVSS 3.1 base scores as a supporting input rather than the sole determinant.
- Reports are black-box from the perspective of an unauthenticated user unless a lab provides credentials, and each lab/environment is treated as a separate client application.
- Lab environments reset between sessions, so evidence is captured at the time of testing.
- Write-ups describe the testing methodology and findings themselves; they do not reference specific third-party tool extensions or click-by-click UI navigation used to produce a payload.

## Module status

| Module | Status | Labs completed | Findings | Summary |
| ------ | ------ | --------------- | -------- | ------- |
| [SQL Injection](sql-injection/sql-injection.md) | Complete | 16 / 18 (2 skipped — require Burp Collaborator, a paid feature, and are out of scope) | 16 | Critical: 1, High: 9, Medium: 6 |

More modules (covering other vulnerability classes) will be added here as they are completed.

## Disclaimer

This is a point-in-time assessment of intentionally vulnerable training environments. It is not a warranty that all security issues were identified, and it is produced for learning and portfolio purposes only. All testing was performed on systems provided for security training.
