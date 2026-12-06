# Self-Hosting Guide

## Docker Compose

```bash
git clone https://github.com/abidn1937-creator/email-auth-auditor.git
cd email-auth-auditor
docker compose up --build -d
```

Open <http://localhost:3000>.

## Node.js

```bash
npm start
```

Environment variables:

| Variable | Default | Purpose |
|---|---:|---|
| `PORT` | `3000` | HTTP port |
| `HOST` | `0.0.0.0` | Bind address |
| `RATE_LIMIT_MAX` | `60` | Audits per IP per 10 minutes |
| `DNS_SERVERS` | `1.1.1.1,8.8.8.8,9.9.9.9` | Fallback DNS resolvers if the system resolver fails |
| `DOH_URL` | `https://cloudflare-dns.com/dns-query` | DNS-over-HTTPS fallback; set empty to disable |

## Production notes

- Put the service behind HTTPS with a reverse proxy such as Caddy, Nginx or Traefik.
- The app sends security headers and limits audit request size and rate.
- No database is required. Recent audit history in the web UI is stored only in the visitor's browser.
- Outbound DNS and HTTPS access are required for audits and MTA-STS policy checks.
- Monitor `/api/health` for uptime checks.
