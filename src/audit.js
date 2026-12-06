import { Resolver } from 'node:dns/promises';
import { domainToASCII } from 'node:url';

export const VERSION = '1.0.0';

export const COMMON_DKIM_SELECTORS = [
  'google', 'selector1', 'selector2', 'default', 'dkim', 'mail',
  's1', 's2', 'k1', 'k2', 'mandrill', 'sendgrid', 'mailjet',
  'amazonses', 'protonmail', 'zoho', 'fastmail', 'apple'
];

const SECTION_MAX = {
  spf: 20,
  dkim: 20,
  dmarc: 25,
  mx: 15,
  mtaSts: 8,
  tlsRpt: 5,
  bimi: 3,
  caa: 4
};

export function normalizeDomain(input) {
  if (typeof input !== 'string') throw new TypeError('Domain must be a string.');
  let value = input.trim().toLowerCase();
  if (!value) throw new Error('Enter a domain name.');
  value = value.replace(/^https?:\/\//, '').split('/')[0].split('?')[0].split('#')[0];
  value = value.replace(/^www\./, '').replace(/\.$/, '');
  if (value.includes('@')) value = value.split('@').pop();
  if (value.includes(':')) value = value.split(':')[0];
  const ascii = domainToASCII(value);
  if (!ascii || ascii.length > 253 || !ascii.includes('.')) {
    throw new Error('Enter a valid domain such as example.com.');
  }
  const labels = ascii.split('.');
  const valid = labels.every((label) =>
    label.length >= 1 && label.length <= 63 &&
    /^[a-z0-9-]+$/.test(label) &&
    !label.startsWith('-') && !label.endsWith('-')
  );
  if (!valid || /^[0-9.]+$/.test(ascii)) {
    throw new Error('Enter a valid domain such as example.com.');
  }
  return ascii;
}

export function normalizeSelectors(selectors = []) {
  const values = Array.isArray(selectors) ? selectors : String(selectors).split(',');
  const clean = values
    .map((value) => String(value).trim().toLowerCase())
    .filter(Boolean)
    .filter((value) => /^[a-z0-9][a-z0-9_-]{0,62}$/.test(value));
  return [...new Set(clean)].slice(0, 20);
}

export function parseTagRecord(record) {
  const tags = {};
  for (const part of String(record).split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const index = trimmed.indexOf('=');
    if (index === -1) {
      tags[trimmed.toLowerCase()] = '';
    } else {
      tags[trimmed.slice(0, index).trim().toLowerCase()] = trimmed.slice(index + 1).trim();
    }
  }
  return tags;
}

function finding(section, severity, title, detail, recommendation, pointsLost = 0, record = undefined) {
  return {
    id: `${section}-${title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')}`,
    section,
    severity,
    title,
    detail,
    recommendation,
    pointsLost,
    ...(record ? { record } : {})
  };
}

function dnsErrorIsEmpty(error) {
  return ['ENOTFOUND', 'ENODATA', 'NXDOMAIN'].includes(error?.code);
}

async function safeLookup(fn) {
  try {
    return { records: await fn(), error: null };
  } catch (error) {
    if (dnsErrorIsEmpty(error)) return { records: [], error: null };
    return { records: [], error };
  }
}

export function parseDnsOverHttpsAnswer(type, data) {
  if (type === 'TXT') {
    return [...String(data).matchAll(/"([^"]*)"/g)].map((match) => match[1]).join('') || String(data);
  }
  if (type === 'MX') {
    const [priority, exchange] = String(data).trim().split(/\s+/, 2);
    return { priority: Number(priority), exchange };
  }
  if (type === 'CAA') {
    const match = String(data).match(/^(\d+)\s+(\S+)\s+"?([^"]*)"?$/);
    if (!match) return { critical: 0, value: String(data) };
    return { critical: Number(match[1]), [match[2]]: match[3] };
  }
  return String(data).replace(/\.$/, '');
}

function createDefaultResolver() {
  const primary = new Resolver({ timeout: 2000, tries: 1 });
  const fallback = new Resolver({ timeout: 2000, tries: 1 });
  const fallbackServers = (process.env.DNS_SERVERS || '1.1.1.1,8.8.8.8,9.9.9.9')
    .split(',').map((server) => server.trim()).filter(Boolean);
  if (fallbackServers.length > 0) fallback.setServers(fallbackServers);
  const dohUrl = process.env.DOH_URL === undefined
    ? 'https://cloudflare-dns.com/dns-query'
    : process.env.DOH_URL.trim();

  const methodTypes = {
    resolveTxt: 'TXT',
    resolveMx: 'MX',
    resolveCaa: 'CAA',
    resolveCname: 'CNAME',
    resolve4: 'A',
    resolve6: 'AAAA'
  };

  async function queryDnsOverHttps(method, name) {
    if (!dohUrl) throw new Error('DNS-over-HTTPS fallback is disabled.');
    const type = methodTypes[method];
    const url = new URL(dohUrl);
    url.searchParams.set('name', name);
    url.searchParams.set('type', type);
    const response = await fetch(url, {
      headers: { accept: 'application/dns-json' },
      signal: AbortSignal.timeout(5000)
    });
    if (!response.ok) throw new Error(`DNS-over-HTTPS returned HTTP ${response.status}.`);
    const payload = await response.json();
    if (payload.Status === 3) {
      const error = new Error(`query${type} ENOTFOUND ${name}`);
      error.code = 'ENOTFOUND';
      throw error;
    }
    const answers = (payload.Answer || []).filter((answer) => answer.type === ({ A: 1, CNAME: 5, MX: 15, TXT: 16, AAAA: 28, CAA: 257 }[type]));
    if (answers.length === 0) {
      const error = new Error(`query${type} ENODATA ${name}`);
      error.code = 'ENODATA';
      throw error;
    }
    if (method === 'resolveTxt') return answers.map((answer) => [parseDnsOverHttpsAnswer(type, answer.data)]);
    return answers.map((answer) => parseDnsOverHttpsAnswer(type, answer.data));
  }

  let primaryUnavailable = false;
  let fallbackUnavailable = false;
  async function query(method, name) {
    if (!primaryUnavailable) {
      try {
        return await primary[method](name);
      } catch (primaryError) {
        if (dnsErrorIsEmpty(primaryError)) throw primaryError;
        primaryUnavailable = true;
      }
    }
    if (fallbackServers.length > 0 && !fallbackUnavailable) {
      try {
        return await fallback[method](name);
      } catch (fallbackError) {
        if (dnsErrorIsEmpty(fallbackError)) throw fallbackError;
        fallbackUnavailable = true;
      }
    }
    return queryDnsOverHttps(method, name);
  }

  return {
    async txt(name) {
      const rows = await query('resolveTxt', name);
      return rows.map((chunks) => chunks.join(''));
    },
    async mx(name) {
      return query('resolveMx', name);
    },
    async caa(name) {
      return query('resolveCaa', name);
    },
    async cname(name) {
      return query('resolveCname', name);
    },
    async addresses(name) {
      const [v4, v6] = await Promise.all([
        safeLookup(() => query('resolve4', name)),
        safeLookup(() => query('resolve6', name))
      ]);
      return [...v4.records, ...v6.records];
    }
  };
}

function replaceMissingWithUnverified(findings, section, label, error) {
  if (!error) return findings;
  const filtered = findings.filter((item) => !/missing|not configured|No .* found/i.test(item.title));
  filtered.push(finding(section, 'warning', `${label} lookup could not be verified`,
    error.message,
    'Retry the audit or check DNS resolver availability. This result does not prove the record is missing.', 5));
  return filtered;
}

export function analyzeSpf(records, domain) {
  const findings = [];
  const spfRecords = records.filter((record) => /^v=spf1(?:\s|$)/i.test(record.trim()));
  if (spfRecords.length === 0) {
    findings.push(finding('spf', 'critical', 'SPF record missing',
      'No SPF record was found. Receiving servers cannot verify which services may send mail for this domain.',
      'Add one SPF TXT record containing every legitimate sending service, then end it with -all after testing.',
      20, { host: domain, type: 'TXT', value: 'v=spf1 include:_spf.google.com -all' }));
    return { records: spfRecords, findings };
  }
  if (spfRecords.length > 1) {
    findings.push(finding('spf', 'critical', 'Multiple SPF records found',
      `${spfRecords.length} SPF records were found. SPF allows only one record per domain; multiple records can cause a permanent error.`,
      'Merge all legitimate mechanisms into one SPF record and remove the others.', 15));
  }

  const record = spfRecords[0].trim();
  const terms = record.split(/\s+/).slice(1);
  const lookupTerms = terms.filter((term) => /^(include:|a(?:[:/]|$)|mx(?:[:/]|$)|ptr(?:[:]|$)|exists:|redirect=)/i.test(term.replace(/^[+\-~?]/, '')));
  if (lookupTerms.length > 10) {
    findings.push(finding('spf', 'critical', 'SPF DNS lookup limit exceeded',
      `The record contains ${lookupTerms.length} DNS-lookup mechanisms. SPF permits at most 10.`,
      'Remove unused senders or use provider-recommended subdomains. Do not blindly flatten SPF without a maintenance process.', 12));
  } else if (lookupTerms.length >= 8) {
    findings.push(finding('spf', 'warning', 'SPF lookup count is close to the limit',
      `The record contains ${lookupTerms.length} DNS-lookup mechanisms; the SPF limit is 10.`,
      'Audit every include and remove services that no longer send mail.', 3));
  } else {
    findings.push(finding('spf', 'pass', 'SPF lookup count is within the limit',
      `${lookupTerms.length} DNS-lookup mechanism(s) found.`, 'Keep the sender list current.', 0));
  }

  const allTerm = terms.find((term) => /^[+\-~?]?all$/i.test(term));
  const redirect = terms.find((term) => /^redirect=/i.test(term));
  if (!allTerm && !redirect) {
    findings.push(finding('spf', 'warning', 'SPF has no final all mechanism',
      'The record does not state what receivers should do with unauthorized senders.',
      'After confirming every sender is listed, end the record with -all.', 5));
  } else if (/^\+?all$/i.test(allTerm || '')) {
    findings.push(finding('spf', 'critical', 'SPF allows any sender',
      'The +all mechanism authorizes the whole internet to send as this domain.',
      'Replace +all with -all after listing every legitimate sender.', 15));
  } else if (/^\?all$/i.test(allTerm || '')) {
    findings.push(finding('spf', 'warning', 'SPF neutral policy is weak',
      '?all gives receivers no useful authorization signal.',
      'Move to ~all during testing and -all when the sender list is complete.', 5));
  } else if (/^~all$/i.test(allTerm || '')) {
    findings.push(finding('spf', 'info', 'SPF uses softfail',
      '~all is useful during rollout but weaker than -all.',
      'Move to -all once DMARC reports confirm every legitimate sender is covered.', 1));
  } else if (/^-all$/i.test(allTerm || '')) {
    findings.push(finding('spf', 'pass', 'SPF uses hard fail',
      '-all clearly rejects unauthorized senders at the SPF layer.', 'Keep sender mechanisms current.', 0));
  }
  if (allTerm && redirect) {
    findings.push(finding('spf', 'warning', 'SPF redirect and all are both present',
      'A redirect modifier is ignored when an all mechanism is present.',
      'Use either a complete local SPF policy or redirect, not both.', 3));
  }
  if (terms.some((term) => /ptr(?:[:]|$)/i.test(term))) {
    findings.push(finding('spf', 'warning', 'Deprecated SPF ptr mechanism found',
      'The ptr mechanism is slow, unreliable and discouraged.',
      'Replace ptr with explicit ip4, ip6, a, mx or include mechanisms.', 3));
  }
  return { records: spfRecords, findings, lookupCount: lookupTerms.length };
}

export function estimateDkimKeyBits(publicKey) {
  if (!publicKey) return 0;
  try {
    const bytes = Buffer.from(publicKey.replace(/\s+/g, ''), 'base64').length;
    if (bytes < 100) return 512;
    if (bytes < 220) return 1024;
    if (bytes < 420) return 2048;
    return 4096;
  } catch {
    return 0;
  }
}

export function analyzeDkim(results) {
  const findings = [];
  const found = results.filter((result) => result.records.length > 0);
  if (found.length === 0) {
    findings.push(finding('dkim', 'warning', 'No DKIM key found for checked selectors',
      'DKIM selectors cannot be listed from DNS, so a custom selector may still exist. None of the checked selectors returned a key.',
      'Enter the selector from your mail provider, or enable DKIM signing in every sending service and publish its DNS record.',
      12));
    return { findings, found };
  }

  for (const result of found) {
    for (const record of result.records) {
      const tags = parseTagRecord(record);
      if (!tags.p) {
        findings.push(finding('dkim', 'critical', `DKIM key revoked or empty (${result.selector})`,
          'The DKIM record has no public key. Mail signed with this selector cannot be verified.',
          'Publish a valid DKIM public key or stop signing with this selector.', 12));
        continue;
      }
      const bits = estimateDkimKeyBits(tags.p);
      if (bits < 1024) {
        findings.push(finding('dkim', 'critical', `DKIM key is too weak (${result.selector})`,
          `The published key appears to be about ${bits} bits.`,
          'Rotate to a 2048-bit DKIM key.', 10));
      } else if (bits === 1024) {
        findings.push(finding('dkim', 'warning', `DKIM key should be upgraded (${result.selector})`,
          'A 1024-bit DKIM key was found. 2048-bit keys are the safer current baseline.',
          'Rotate this selector to a 2048-bit DKIM key.', 4));
      } else {
        findings.push(finding('dkim', 'pass', `DKIM key found (${result.selector})`,
          `A DKIM public key was found and appears to be about ${bits} bits.`,
          'Keep DKIM enabled for every sending service.', 0));
      }
      if (String(tags.t || '').split(':').includes('y')) {
        findings.push(finding('dkim', 'warning', `DKIM is in testing mode (${result.selector})`,
          'The t=y flag tells receivers the domain is testing DKIM.',
          'Remove t=y after signing is verified.', 3));
      }
    }
  }
  return { findings, found };
}

export function analyzeDmarc(records, domain) {
  const findings = [];
  const dmarcRecords = records.filter((record) => /^v=DMARC1(?:;|\s|$)/i.test(record.trim()));
  if (dmarcRecords.length === 0) {
    findings.push(finding('dmarc', 'critical', 'DMARC record missing',
      'No DMARC policy was found. Receivers have no domain-owner instruction for mail that fails SPF/DKIM alignment.',
      'Start with a monitoring policy, review aggregate reports, then move to quarantine and reject.',
      25, { host: `_dmarc.${domain}`, type: 'TXT', value: `v=DMARC1; p=none; rua=mailto:dmarc@${domain}; adkim=s; aspf=s` }));
    return { records: dmarcRecords, findings, policy: null };
  }
  if (dmarcRecords.length > 1) {
    findings.push(finding('dmarc', 'critical', 'Multiple DMARC records found',
      `${dmarcRecords.length} DMARC records were found. Only one DMARC record is valid.`,
      'Keep one DMARC record and remove the duplicates.', 15));
  }
  const tags = parseTagRecord(dmarcRecords[0]);
  const policy = String(tags.p || '').toLowerCase();
  if (!['none', 'quarantine', 'reject'].includes(policy)) {
    findings.push(finding('dmarc', 'critical', 'DMARC policy is invalid',
      'The required p tag must be none, quarantine or reject.',
      'Set p=none for monitoring, then progress to p=quarantine and p=reject.', 18));
  } else if (policy === 'none') {
    findings.push(finding('dmarc', 'warning', 'DMARC is monitoring only',
      'p=none collects reports but does not ask receivers to quarantine or reject failing mail.',
      'Review reports, fix legitimate senders, then move to p=quarantine and p=reject.', 8));
  } else {
    findings.push(finding('dmarc', 'pass', `DMARC enforcement is enabled (${policy})`,
      `The domain policy is p=${policy}.`, 'Keep reviewing aggregate reports for new senders.', 0));
  }

  const pct = tags.pct === undefined ? 100 : Number(tags.pct);
  if (!Number.isFinite(pct) || pct < 0 || pct > 100) {
    findings.push(finding('dmarc', 'warning', 'DMARC pct value is invalid',
      'pct must be a number from 0 to 100.', 'Remove pct or set it to 100 for full enforcement.', 3));
  } else if (pct < 100 && policy !== 'none') {
    findings.push(finding('dmarc', 'warning', 'DMARC applies to only part of mail',
      `pct=${pct} means enforcement applies to only ${pct}% of failing mail.`,
      'Increase pct gradually to 100 after monitoring.', 4));
  }
  if (!tags.rua) {
    findings.push(finding('dmarc', 'warning', 'DMARC aggregate reports are not configured',
      'Without rua, you cannot see which services send mail as the domain.',
      'Add a monitored rua mailbox or a DMARC reporting service.', 4,
      { host: `_dmarc.${domain}`, type: 'TXT', value: `v=DMARC1; p=${policy || 'none'}; rua=mailto:dmarc@${domain}` }));
  } else if (!String(tags.rua).split(',').every((uri) => /^mailto:[^@\s]+@[^@\s]+$/i.test(uri.trim().split('!')[0]))) {
    findings.push(finding('dmarc', 'warning', 'DMARC rua address may be invalid',
      'Aggregate report URIs should normally use mailto: addresses.',
      'Check every rua URI and confirm the mailbox accepts DMARC reports.', 3));
  }
  for (const key of ['adkim', 'aspf']) {
    if (tags[key] && !['r', 's'].includes(String(tags[key]).toLowerCase())) {
      findings.push(finding('dmarc', 'warning', `DMARC ${key} value is invalid`,
        `${key} must be r for relaxed alignment or s for strict alignment.`,
        `Set ${key}=r or ${key}=s.`, 2));
    }
  }
  return { records: dmarcRecords, findings, policy, tags };
}

export function analyzeMx(records) {
  const findings = [];
  if (records.length === 0) {
    findings.push(finding('mx', 'warning', 'No MX records found',
      'The domain does not advertise a mail server for receiving email. This may be intentional for a sending-only or parked domain.',
      'Add MX records from your mail provider, or publish a null MX record if the domain must never receive mail.', 10));
    return { findings };
  }
  const nullMx = records.length === 1 && records[0].priority === 0 && records[0].exchange === '.';
  if (nullMx) {
    findings.push(finding('mx', 'info', 'Null MX record found',
      'The domain explicitly states that it does not accept email.',
      'Keep SPF and DMARC strict if the domain should also never send mail.', 2));
    return { findings, nullMx: true };
  }
  const exchanges = records.map((record) => String(record.exchange).toLowerCase().replace(/\.$/, ''));
  if (new Set(exchanges).size !== exchanges.length) {
    findings.push(finding('mx', 'warning', 'Duplicate MX hosts found',
      'The same mail host appears more than once.',
      'Remove duplicate MX records and keep the provider-recommended priorities.', 3));
  }
  if (records.some((record) => !Number.isInteger(record.priority) || record.priority < 0 || record.priority > 65535)) {
    findings.push(finding('mx', 'warning', 'Invalid MX priority found',
      'MX priorities must be integers from 0 to 65535.',
      'Correct the MX priorities using your mail provider instructions.', 3));
  }
  findings.push(finding('mx', 'pass', 'MX records found',
    `${records.length} MX record(s) found: ${records.map((r) => `${r.priority} ${r.exchange}`).join(', ')}.`,
    'Keep MX records aligned with your mail provider.', 0));
  return { findings };
}

function parsePolicy(text) {
  const policy = {};
  const mx = [];
  for (const line of String(text).split(/\r?\n/)) {
    const [key, ...rest] = line.split(':');
    if (!key || rest.length === 0) continue;
    const value = rest.join(':').trim();
    if (key.trim().toLowerCase() === 'mx') mx.push(value.toLowerCase());
    else policy[key.trim().toLowerCase()] = value;
  }
  return { ...policy, mx };
}

async function defaultFetchPolicy(domain) {
  const url = `https://mta-sts.${domain}/.well-known/mta-sts.txt`;
  const response = await fetch(url, {
    redirect: 'manual',
    signal: AbortSignal.timeout(5000),
    headers: { accept: 'text/plain' }
  });
  if (!response.ok) throw new Error(`Policy request returned HTTP ${response.status}.`);
  const text = await response.text();
  if (text.length > 65536) throw new Error('MTA-STS policy is unexpectedly large.');
  return text;
}

function mxMatchesPolicy(exchange, patterns) {
  const host = exchange.toLowerCase().replace(/\.$/, '');
  return patterns.some((pattern) => {
    const clean = pattern.replace(/\.$/, '');
    if (clean.startsWith('*.')) return host.endsWith(clean.slice(1)) && host !== clean.slice(2);
    return host === clean;
  });
}

export async function auditDomain(input, options = {}) {
  const domain = normalizeDomain(input);
  const resolver = options.resolver || createDefaultResolver();
  const fetchPolicy = options.fetchPolicy || defaultFetchPolicy;
  const customSelectors = normalizeSelectors(options.selectors || []);
  const selectors = [...new Set([...customSelectors, ...COMMON_DKIM_SELECTORS])].slice(0, 30);
  const startedAt = new Date();

  const [txt, dmarcTxt, mx, mtaStsTxt, tlsRptTxt, bimiTxt, caa, dkimResults] = await Promise.all([
    safeLookup(() => resolver.txt(domain)),
    safeLookup(() => resolver.txt(`_dmarc.${domain}`)),
    safeLookup(() => resolver.mx(domain)),
    safeLookup(() => resolver.txt(`_mta-sts.${domain}`)),
    safeLookup(() => resolver.txt(`_smtp._tls.${domain}`)),
    safeLookup(() => resolver.txt(`default._bimi.${domain}`)),
    safeLookup(() => resolver.caa(domain)),
    Promise.all(selectors.map(async (selector) => {
      const result = await safeLookup(() => resolver.txt(`${selector}._domainkey.${domain}`));
      return { selector, records: result.records, error: result.error?.message || null };
    }))
  ]);

  if (txt.error && dmarcTxt.error && mx.error) {
    throw new Error('DNS lookup failed for this domain. Check network/DNS availability and try again.');
  }

  const sections = {};
  const allFindings = [];
  const addSection = (key, label, records, findings, extra = {}) => {
    const lost = Math.min(SECTION_MAX[key], findings.reduce((sum, item) => sum + item.pointsLost, 0));
    sections[key] = { label, maxScore: SECTION_MAX[key], score: SECTION_MAX[key] - lost, records, ...extra };
    allFindings.push(...findings);
  };

  const spf = analyzeSpf(txt.records, domain);
  spf.findings = replaceMissingWithUnverified(spf.findings, 'spf', 'SPF', txt.error);
  addSection('spf', 'SPF', spf.records, spf.findings, { lookupCount: spf.lookupCount ?? null });

  const dkim = analyzeDkim(dkimResults);
  if (dkim.found.length === 0 && dkimResults.every((result) => result.error)) {
    dkim.findings = replaceMissingWithUnverified(dkim.findings, 'dkim', 'DKIM', new Error(dkimResults[0].error));
  }
  addSection('dkim', 'DKIM', dkim.found.flatMap((item) => item.records.map((record) => ({ selector: item.selector, record }))), dkim.findings, { checkedSelectors: selectors });

  const dmarc = analyzeDmarc(dmarcTxt.records, domain);
  dmarc.findings = replaceMissingWithUnverified(dmarc.findings, 'dmarc', 'DMARC', dmarcTxt.error);
  addSection('dmarc', 'DMARC', dmarc.records, dmarc.findings, { policy: dmarc.policy });

  mx.records = mx.records.map((record) => ({
    ...record,
    exchange: record.exchange === '.' ? '.' : String(record.exchange).replace(/\.$/, '')
  }));
  const mxAnalysis = analyzeMx(mx.records);
  mxAnalysis.findings = replaceMissingWithUnverified(mxAnalysis.findings, 'mx', 'MX', mx.error);
  if (mx.records.length > 0 && !mxAnalysis.nullMx && resolver.addresses) {
    for (const record of mx.records.slice(0, 10)) {
      const host = String(record.exchange).replace(/\.$/, '');
      const [addresses, cnames] = await Promise.all([
        safeLookup(() => resolver.addresses(host)),
        resolver.cname ? safeLookup(() => resolver.cname(host)) : Promise.resolve({ records: [] })
      ]);
      if (cnames.records.length > 0) {
        mxAnalysis.findings.push(finding('mx', 'warning', `MX host is a CNAME (${host})`,
          'MX hosts should resolve directly to A/AAAA records, not through a CNAME.',
          'Replace the MX host with the provider hostname that has direct address records.', 3));
      } else if (addresses.records.length === 0 && !addresses.error) {
        mxAnalysis.findings.push(finding('mx', 'warning', `MX host has no address records (${host})`,
          'The MX hostname did not return A or AAAA records.',
          'Check the MX hostname with your mail provider.', 4));
      }
    }
  }
  addSection('mx', 'MX', mx.records, mxAnalysis.findings);

  const mtaFindings = [];
  const mtaRecords = mtaStsTxt.records.filter((record) => /^v=STSv1(?:;|\s|$)/i.test(record.trim()));
  let mtaPolicy = null;
  if (mtaRecords.length === 0) {
    mtaFindings.push(finding('mtaSts', 'info', 'MTA-STS is not configured',
      'MTA-STS helps sending servers require TLS and validate MX hosts.',
      'Publish an MTA-STS TXT record and HTTPS policy after confirming TLS on every MX host.', 4,
      { host: `_mta-sts.${domain}`, type: 'TXT', value: 'v=STSv1; id=20260101000000' }));
  } else {
    try {
      const policyText = await fetchPolicy(domain);
      mtaPolicy = parsePolicy(policyText);
      if (mtaPolicy.version !== 'STSv1') {
        mtaFindings.push(finding('mtaSts', 'warning', 'MTA-STS policy version is invalid', 'The policy must contain version: STSv1.', 'Correct the HTTPS MTA-STS policy file.', 4));
      } else if (mtaPolicy.mode === 'enforce') {
        mtaFindings.push(finding('mtaSts', 'pass', 'MTA-STS enforcement is enabled', 'The HTTPS policy uses mode: enforce.', 'Keep the policy MX list synchronized with DNS.', 0));
      } else if (mtaPolicy.mode === 'testing') {
        mtaFindings.push(finding('mtaSts', 'info', 'MTA-STS is in testing mode', 'Testing mode reports problems without enforcing TLS delivery rules.', 'Move to enforce after TLS reports are clean.', 2));
      } else {
        mtaFindings.push(finding('mtaSts', 'warning', 'MTA-STS mode is not enforcing', `Policy mode is ${mtaPolicy.mode || 'missing'}.`, 'Use testing first, then enforce.', 4));
      }
      const unmatched = mx.records.filter((record) => record.exchange !== '.' && !mxMatchesPolicy(record.exchange, mtaPolicy.mx || []));
      if (unmatched.length > 0) {
        mtaFindings.push(finding('mtaSts', 'warning', 'MTA-STS policy does not list every MX host',
          `Unmatched MX host(s): ${unmatched.map((record) => record.exchange).join(', ')}.`,
          'Add every legitimate MX host or wildcard pattern to the MTA-STS policy.', 3));
      }
    } catch (error) {
      mtaFindings.push(finding('mtaSts', 'warning', 'MTA-STS policy could not be fetched',
        error.message,
        `Serve the policy at https://mta-sts.${domain}/.well-known/mta-sts.txt with a valid TLS certificate.`, 5));
    }
  }
  addSection('mtaSts', 'MTA-STS', mtaRecords, replaceMissingWithUnverified(mtaFindings, 'mtaSts', 'MTA-STS', mtaStsTxt.error), { policy: mtaPolicy });

  const tlsFindings = [];
  const tlsRecords = tlsRptTxt.records.filter((record) => /^v=TLSRPTv1(?:;|\s|$)/i.test(record.trim()));
  if (tlsRecords.length === 0) {
    tlsFindings.push(finding('tlsRpt', 'info', 'SMTP TLS reporting is not configured',
      'TLS-RPT reports TLS delivery failures from supporting senders.',
      'Publish a TLS-RPT record with a monitored reporting address.', 2,
      { host: `_smtp._tls.${domain}`, type: 'TXT', value: `v=TLSRPTv1; rua=mailto:tls-reports@${domain}` }));
  } else {
    const tags = parseTagRecord(tlsRecords[0]);
    if (!tags.rua) {
      tlsFindings.push(finding('tlsRpt', 'warning', 'TLS-RPT rua is missing', 'The record has no reporting destination.', 'Add rua=mailto: or an HTTPS reporting URI.', 3));
    } else {
      tlsFindings.push(finding('tlsRpt', 'pass', 'SMTP TLS reporting is configured', `Reports are sent to ${tags.rua}.`, 'Review TLS failure reports.', 0));
    }
  }
  addSection('tlsRpt', 'TLS-RPT', tlsRecords, replaceMissingWithUnverified(tlsFindings, 'tlsRpt', 'TLS-RPT', tlsRptTxt.error));

  const bimiFindings = [];
  const bimiRecords = bimiTxt.records.filter((record) => /^v=BIMI1(?:;|\s|$)/i.test(record.trim()));
  if (bimiRecords.length === 0) {
    bimiFindings.push(finding('bimi', 'info', 'BIMI is not configured',
      'BIMI can display a verified brand logo in supporting inboxes. It is optional.',
      'Consider BIMI after DMARC reaches quarantine or reject.', 1));
  } else {
    const tags = parseTagRecord(bimiRecords[0]);
    if (!/^https:\/\//i.test(tags.l || '')) {
      bimiFindings.push(finding('bimi', 'warning', 'BIMI logo URL is missing or not HTTPS', 'The l tag should point to an HTTPS SVG logo.', 'Publish a compliant BIMI SVG over HTTPS.', 2));
    } else if (!['quarantine', 'reject'].includes(dmarc.policy)) {
      bimiFindings.push(finding('bimi', 'warning', 'BIMI needs DMARC enforcement', 'BIMI generally requires DMARC quarantine or reject.', 'Move DMARC to enforcement before relying on BIMI.', 2));
    } else {
      bimiFindings.push(finding('bimi', 'pass', 'BIMI record found', 'A BIMI record and HTTPS logo URL were found.', 'Keep the logo and certificate current.', 0));
    }
  }
  addSection('bimi', 'BIMI', bimiRecords, replaceMissingWithUnverified(bimiFindings, 'bimi', 'BIMI', bimiTxt.error));

  const caaFindings = [];
  if (caa.records.length === 0) {
    caaFindings.push(finding('caa', 'info', 'CAA records are not configured',
      'CAA records restrict which certificate authorities may issue certificates for the domain.',
      'Add CAA records for your certificate authority if you manage certificates for this domain.', 1));
  } else {
    caaFindings.push(finding('caa', 'pass', 'CAA records found',
      `${caa.records.length} CAA record(s) found.`, 'Keep CAA aligned with your certificate authority.', 0));
  }
  addSection('caa', 'CAA', caa.records, replaceMissingWithUnverified(caaFindings, 'caa', 'CAA', caa.error));

  const score = Object.values(sections).reduce((sum, section) => sum + section.score, 0);
  const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 55 ? 'D' : 'F';
  const counts = allFindings.reduce((acc, item) => {
    acc[item.severity] = (acc[item.severity] || 0) + 1;
    return acc;
  }, { critical: 0, warning: 0, info: 0, pass: 0 });

  return {
    tool: 'MailAuth Auditor',
    version: VERSION,
    domain,
    auditedAt: startedAt.toISOString(),
    score,
    grade,
    counts,
    sections,
    findings: allFindings,
    limitations: [
      'DKIM selectors cannot be enumerated from DNS; custom selectors may exist beyond the checked list.',
      'This audit checks public DNS and policy configuration. It does not send test mail or guarantee inbox placement.'
    ]
  };
}
