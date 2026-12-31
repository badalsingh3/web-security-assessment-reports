# Security Assessment Reports

**Author:** Badal Singh <br>
**Type:** Personal VAPT / web and cloud security assessment portfolio

## About this repository

This repository is a collection of security assessments written up in a professional, client-report style rather than as informal lab notes. Each target environment is organized into its own top-level directory, with findings documented using a consistent reporting structure: a metadata table (risk, CVSS, affected asset, standards references), a description of the vulnerability and its root cause, numbered steps to reproduce with full payloads, supporting evidence, impact analysis, and remediation guidance.

The goal is to demonstrate applied vulnerability assessment and penetration testing (VAPT) skills — methodology, reproducibility, and clear reporting.

## Repository structure

```
.
└── PortSwigger-Labs/            # Web application findings — PortSwigger Web Security Academy
    ├── README.md                #   module index, by vulnerability class
    └── sql-injection/
        ├── sql-injection.md            #   findings table, WSTG coverage
        ├── SQLI-NNN-short-description.md
        └── evidence/
```

More target environments will be added as additional top-level directories over time, each self-contained with its own README, findings, and evidence, and following the same reporting conventions.

## Methodology

- Web application testing follows the OWASP Web Security Testing Guide (WSTG) v4.2, with findings mapped to WSTG, CWE, and the OWASP Top 10.
- Each finding is black-box from the perspective of an unauthenticated or minimally-privileged user unless the environment provides credentials, and each lab/scenario is treated as a separate engagement.
- Environments reset between sessions, so evidence is captured at the time of testing.
- Write-ups describe testing methodology and findings; they do not reference specific third-party tool extensions or click-by-click UI navigation used to produce a payload.

## Disclaimer

This repository documents point-in-time assessments of intentionally vulnerable training environments. It is not a warranty that all security issues were identified, and it is produced for learning and portfolio purposes only. All testing was performed on systems provided for security training.
