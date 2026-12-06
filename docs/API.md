# API Reference

## Health

```http
GET /api/health
```

Response:

```json
{
  "ok": true,
  "tool": "MailAuth Auditor",
  "version": "1.0.0"
}
```

## Audit

```http
POST /api/audit
Content-Type: application/json

{
  "domain": "example.com",
  "selectors": ["google", "selector1"]
}
```

`selectors` may also be a comma-separated string. A GET request is supported for simple integrations:

```http
GET /api/audit?domain=example.com&selectors=google,selector1
```

The response contains:

- `domain`, `auditedAt`, `score`, `grade`
- `counts` by severity
- `sections` with per-check scores and public records
- `findings` with severity, detail, recommendation and optional DNS fix record
- `limitations` that must be shown or considered by API consumers

## Errors

Invalid domains return HTTP 400. Rate-limited clients receive HTTP 429. Unexpected audit failures return HTTP 500 without internal stack traces.
