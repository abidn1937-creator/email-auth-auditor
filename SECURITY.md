# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 1.x | Yes |

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub Security Advisories for this repository. Do not open a public issue containing exploit details, credentials or private keys.

Include the affected version, impact, reproduction steps and any suggested mitigation.

## Security notes

- The auditor reads public DNS records and the public MTA-STS HTTPS policy.
- It does not require mailbox passwords or DNS provider credentials.
- Self-hosted deployments should run behind HTTPS and a reverse proxy when exposed publicly.
- Keep Node.js and the base Docker image updated.
