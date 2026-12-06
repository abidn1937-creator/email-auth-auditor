# MailAuth Auditor

Open-source email authentication and deliverability auditor for **SPF, DKIM, DMARC, MX, MTA-STS, TLS-RPT, BIMI and CAA**.

Enter a domain and get a scored report with plain-English findings and exact DNS fixes. Use it as a web app, CLI, self-hosted Docker service, or GitHub Action.

![MailAuth Auditor demo](docs/assets/demo.svg)

## Why

Small businesses, agencies and SaaS teams often discover broken email authentication only after invoices, password resets or customer replies land in spam — or after someone spoofs their domain.

MailAuth Auditor checks the public configuration that receiving servers use to decide whether mail is trustworthy:

- **SPF** — authorized senders, duplicate records, lookup limit, unsafe `+all`
- **DKIM** — published keys for common/custom selectors, revoked keys, testing mode, weak keys
- **DMARC** — policy strength, reporting, rollout percentage, alignment
- **MX** — receiving servers, duplicates, null MX, CNAME hosts, missing addresses
- **MTA-STS** — TLS policy discovery, enforcement mode, MX coverage
- **TLS-RPT** — SMTP TLS failure reporting
- **BIMI** — brand logo record and DMARC readiness
- **CAA** — certificate authority restrictions

## Quick start

Requires Node.js 20 or newer. There are no runtime dependencies.

```bash
git clone https://github.com/abidn1937-creator/email-auth-auditor.git
cd email-auth-auditor
npm start
```

Open <http://localhost:3000>.

## CLI

```bash
node src/cli.js example.com
node src/cli.js example.com --selector google,selector1
node src/cli.js example.com --json
node src/cli.js example.com --min-score 85
```

Exit codes:

- `0` — score meets the minimum and there are no critical findings
- `1` — score is below the minimum or a critical finding exists
- `2` — usage or audit error

## Docker

```bash
docker compose up --build
```

Then open <http://localhost:3000>.

Or run the published image build directly:

```bash
docker build -t email-auth-auditor .
docker run --rm -p 3000:3000 email-auth-auditor
```

## GitHub Action

```yaml
name: Email authentication audit

on:
  schedule:
    - cron: "0 6 * * 1"
  workflow_dispatch:

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: abidn1937-creator/email-auth-auditor@v1.0.0
        with:
          domain: example.com
          selectors: google,selector1
          min-score: "85"
```

## API

```bash
curl -X POST http://localhost:3000/api/audit \
  -H 'content-type: application/json' \
  -d '{"domain":"example.com","selectors":["google"]}'
```

Health check:

```bash
curl http://localhost:3000/api/health
```

See [docs/API.md](docs/API.md).

## Configuration

| Variable | Default | Purpose |
|---|---:|---|
| `PORT` | `3000` | HTTP port |
| `HOST` | `0.0.0.0` | Bind address |
| `RATE_LIMIT_MAX` | `60` | Audits per IP per 10 minutes |
| `DNS_SERVERS` | `1.1.1.1,8.8.8.8,9.9.9.9` | Fallback DNS resolvers if the system resolver fails |
| `DOH_URL` | `https://cloudflare-dns.com/dns-query` | DNS-over-HTTPS fallback; set empty to disable |

## Important limitations

- DKIM selectors cannot be enumerated from DNS. The auditor checks common selectors plus any custom selectors you provide. A missing result is not proof that DKIM is absent.
- The auditor checks public DNS and policy configuration. It does not send test mail and cannot guarantee inbox placement.
- Deliverability also depends on sender reputation, content, engagement, list quality and receiving-provider policies.
- Suggested DNS records are starting points. Always confirm sender mechanisms and reporting mailboxes before publishing changes.

## Development

```bash
npm test
npm run check
npm start
```

Project structure:

```text
src/audit.js      Core DNS checks, parsers and scoring
src/server.js     HTTP server and JSON API
src/cli.js        Command-line interface
public/           Web interface
test/             Node test suite
docs/             API, checks and self-hosting guides
action.yml        GitHub Action definition
```

## Documentation

- [Checks explained](docs/CHECKS.md)
- [API reference](docs/API.md)
- [Self-hosting guide](docs/SELF_HOSTING.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- [Changelog](CHANGELOG.md)

## Roadmap

- DMARC aggregate report viewer
- Scheduled multi-domain monitoring
- Agency client reports
- Additional DKIM selector discovery helpers
- Historical score tracking for self-hosted installs

Roadmap items are not implemented until they appear in a release.

## License

MIT. See [LICENSE](LICENSE).
