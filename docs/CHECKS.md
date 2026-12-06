# Checks Explained

## SPF — 20 points

Checks for one valid SPF record, DNS lookup mechanisms, deprecated `ptr`, redirect conflicts and the final `all` policy. `+all` is treated as critical because it authorizes any sender.

## DKIM — 20 points

Checks common selectors and custom selectors supplied by the user. DKIM selectors cannot be enumerated from DNS, so a missing result is a warning rather than proof of absence. Revoked, testing-mode and weak keys are flagged.

## DMARC — 25 points

Checks policy existence and strength, duplicate records, `pct`, aggregate reporting and alignment tags. `p=none` is monitoring only; `quarantine` and `reject` are enforcement policies.

## MX — 15 points

Checks receiving hosts, duplicates, priorities, null MX, CNAME MX hosts and missing A/AAAA records.

## MTA-STS — 8 points

Checks the `_mta-sts` TXT record and fetches the HTTPS policy from `mta-sts.<domain>`. Testing and enforce modes are distinguished, and MX coverage is verified.

## TLS-RPT — 5 points

Checks SMTP TLS reporting configuration and reporting destination.

## BIMI — 3 points

Checks the default BIMI selector, HTTPS logo URL and DMARC enforcement readiness. BIMI is optional.

## CAA — 4 points

Checks whether certificate authority restrictions are published. CAA is optional but useful for domain security.
