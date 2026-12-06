# Contributing

Thanks for helping improve MailAuth Auditor.

## Development setup

Requires Node.js 20 or newer.

```bash
git clone https://github.com/abidn1937-creator/email-auth-auditor.git
cd email-auth-auditor
npm test
npm start
```

## Pull requests

- Keep changes focused and explain the user problem being solved.
- Add or update tests for parser, scoring and API changes.
- Do not add fake checks, placeholder buttons or findings that cannot be verified from public data.
- Be explicit about DNS limitations, especially DKIM selector discovery.
- Run `npm test` and `npm run check` before opening a pull request.

## Reporting bugs

Include the domain or a redacted DNS record, expected result, actual result, and whether you used the web app, CLI, Docker or GitHub Action. Never post passwords, private keys or API credentials.
