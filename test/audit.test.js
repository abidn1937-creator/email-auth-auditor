import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeDmarc,
  analyzeSpf,
  auditDomain,
  normalizeDomain,
  normalizeSelectors,
  parseDnsOverHttpsAnswer,
  parseTagRecord
} from '../src/audit.js';

test('normalizeDomain accepts URLs and email addresses', () => {
  assert.equal(normalizeDomain('https://www.Example.com/path'), 'example.com');
  assert.equal(normalizeDomain('person@Example.com'), 'example.com');
  assert.throws(() => normalizeDomain('not a domain'), /valid domain/);
});

test('normalizeSelectors removes invalid and duplicate selectors', () => {
  assert.deepEqual(normalizeSelectors('google, selector1, google, bad selector'), ['google', 'selector1']);
});

test('parseTagRecord parses DMARC-style tags', () => {
  assert.deepEqual(parseTagRecord('v=DMARC1; p=reject; pct=100'), {
    v: 'DMARC1', p: 'reject', pct: '100'
  });
});

test('analyzeSpf flags +all as critical', () => {
  const result = analyzeSpf(['v=spf1 +all'], 'example.com');
  assert.ok(result.findings.some((finding) => finding.severity === 'critical'));
});

test('analyzeSpf flags lookup limit', () => {
  const includes = Array.from({ length: 11 }, (_, index) => `include:_spf${index}.example.net`).join(' ');
  const result = analyzeSpf([`v=spf1 ${includes} -all`], 'example.com');
  assert.ok(result.findings.some((finding) => finding.title.includes('lookup limit')));
});

test('analyzeDmarc flags monitoring-only policy', () => {
  const result = analyzeDmarc(['v=DMARC1; p=none; rua=mailto:dmarc@example.com'], 'example.com');
  assert.equal(result.policy, 'none');
  assert.ok(result.findings.some((finding) => finding.title.includes('monitoring only')));
});

function fakeResolver() {
  const txt = new Map([
    ['example.com', ['v=spf1 include:_spf.google.com -all']],
    ['_dmarc.example.com', ['v=DMARC1; p=reject; rua=mailto:dmarc@example.com; adkim=s; aspf=s']],
    ['google._domainkey.example.com', [`v=DKIM1; k=rsa; p=${Buffer.alloc(294, 1).toString('base64')}`]],
    ['_mta-sts.example.com', ['v=STSv1; id=20260101000000']],
    ['_smtp._tls.example.com', ['v=TLSRPTv1; rua=mailto:tls@example.com']],
    ['default._bimi.example.com', ['v=BIMI1; l=https://example.com/logo.svg']]
  ]);
  return {
    async txt(name) {
      if (!txt.has(name)) {
        const error = new Error('not found');
        error.code = 'ENODATA';
        throw error;
      }
      return txt.get(name);
    },
    async mx() { return [{ priority: 1, exchange: 'aspmx.l.google.com' }]; },
    async caa() { return [{ critical: 0, issue: 'letsencrypt.org' }]; },
    async cname() {
      const error = new Error('not found');
      error.code = 'ENODATA';
      throw error;
    },
    async addresses() { return ['192.0.2.10']; }
  };
}

test('auditDomain produces a high score for a complete configuration', async () => {
  const result = await auditDomain('example.com', {
    resolver: fakeResolver(),
    fetchPolicy: async () => 'version: STSv1\nmode: enforce\nmx: aspmx.l.google.com\nmax_age: 604800\n'
  });
  assert.equal(result.domain, 'example.com');
  assert.ok(result.score >= 95, `expected high score, got ${result.score}`);
  assert.equal(result.counts.critical, 0);
});

test('auditDomain reports missing SPF and DMARC', async () => {
  const resolver = {
    async txt() {
      const error = new Error('not found');
      error.code = 'ENODATA';
      throw error;
    },
    async mx() { return []; },
    async caa() { return []; },
    async addresses() { return []; }
  };
  const result = await auditDomain('missing.example', { resolver });
  assert.ok(result.findings.some((finding) => finding.title === 'SPF record missing'));
  assert.ok(result.findings.some((finding) => finding.title === 'DMARC record missing'));
  assert.ok(result.score < 55);
});


test('parseDnsOverHttpsAnswer parses TXT, MX and CAA records', () => {
  assert.equal(parseDnsOverHttpsAnswer('TXT', '"v=spf1 " "include:_spf.google.com -all"'), 'v=spf1 include:_spf.google.com -all');
  assert.deepEqual(parseDnsOverHttpsAnswer('MX', '10 mail.example.com.'), { priority: 10, exchange: 'mail.example.com.' });
  assert.deepEqual(parseDnsOverHttpsAnswer('CAA', '0 issue "letsencrypt.org"'), { critical: 0, issue: 'letsencrypt.org' });
});
