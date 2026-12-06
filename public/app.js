const form = document.querySelector('#audit-form');
const domainInput = document.querySelector('#domain');
const selectorsInput = document.querySelector('#selectors');
const button = document.querySelector('#audit-button');
const status = document.querySelector('#status');
const results = document.querySelector('#results');
let currentReport = null;
let activeFilter = 'all';

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (char) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;'
  }[char]));
}

function setStatus(message, isError = false) {
  status.textContent = message;
  status.classList.toggle('error', isError);
}

function saveRecent(report) {
  try {
    const key = 'mailauth-recent-audits';
    const existing = JSON.parse(localStorage.getItem(key) || '[]');
    const next = [
      { domain: report.domain, score: report.score, grade: report.grade, auditedAt: report.auditedAt },
      ...existing.filter((item) => item.domain !== report.domain)
    ].slice(0, 6);
    localStorage.setItem(key, JSON.stringify(next));
    renderRecent();
  } catch {
    // Recent history is optional; the audit itself must still work.
  }
}

function renderRecent() {
  const section = document.querySelector('#recent');
  const list = document.querySelector('#recent-list');
  let items = [];
  try { items = JSON.parse(localStorage.getItem('mailauth-recent-audits') || '[]'); } catch { items = []; }
  section.hidden = items.length === 0;
  list.innerHTML = items.map((item) => `
    <button type="button" data-recent="${escapeHtml(item.domain)}">
      ${escapeHtml(item.domain)} · ${item.score}/100 (${escapeHtml(item.grade)})
    </button>`).join('');
  list.querySelectorAll('[data-recent]').forEach((item) => {
    item.addEventListener('click', () => {
      domainInput.value = item.dataset.recent;
      form.requestSubmit();
    });
  });
}

function renderSections(report) {
  const grid = document.querySelector('#section-grid');
  grid.innerHTML = Object.values(report.sections).map((section) => {
    const percent = Math.round((section.score / section.maxScore) * 100);
    return `<article class="section-card">
      <h3>${escapeHtml(section.label)}</h3>
      <div class="section-score">${section.score}<small>/${section.maxScore}</small></div>
      <div class="meter" aria-hidden="true"><span style="width:${percent}%"></span></div>
    </article>`;
  }).join('');
}

function renderFindings() {
  const container = document.querySelector('#findings');
  const findings = currentReport.findings.filter((finding) =>
    activeFilter === 'all' || finding.severity === activeFilter
  );
  if (findings.length === 0) {
    container.innerHTML = '<p class="muted">No findings in this category.</p>';
    return;
  }
  container.innerHTML = findings.map((finding) => `
    <article class="finding ${escapeHtml(finding.severity)}">
      <div class="finding-top">
        <h3>${escapeHtml(finding.title)}</h3>
        <span class="badge ${escapeHtml(finding.severity)}">${escapeHtml(finding.severity)}</span>
      </div>
      <p>${escapeHtml(finding.detail)}</p>
      <p><strong>Fix:</strong> ${escapeHtml(finding.recommendation)}</p>
      ${finding.record ? `<div class="record">
        <code>${escapeHtml(finding.record.host)} ${escapeHtml(finding.record.type)} ${escapeHtml(finding.record.value)}</code>
        <button type="button" data-copy-record="${escapeHtml(finding.record.value)}">Copy value</button>
      </div>` : ''}
    </article>`).join('');
  container.querySelectorAll('[data-copy-record]').forEach((copyButton) => {
    copyButton.addEventListener('click', async () => {
      await navigator.clipboard.writeText(copyButton.dataset.copyRecord);
      copyButton.textContent = 'Copied';
      setTimeout(() => { copyButton.textContent = 'Copy value'; }, 1600);
    });
  });
}

function renderReport(report) {
  currentReport = report;
  results.hidden = false;
  document.querySelector('#results-title').textContent = report.domain;
  document.querySelector('#results-meta').textContent =
    `Audited ${new Date(report.auditedAt).toLocaleString()} · MailAuth Auditor ${report.version}`;
  document.querySelector('#score-value').textContent = report.score;
  document.querySelector('#score-ring').style.setProperty('--score', report.score);
  document.querySelector('#score-grade').textContent = `Grade ${report.grade}`;
  document.querySelector('#score-counts').textContent =
    `${report.counts.critical} critical · ${report.counts.warning} warnings · ${report.counts.info} info · ${report.counts.pass} pass`;
  document.querySelector('#limitations').innerHTML =
    `<strong>Important limits</strong><ul>${report.limitations.map((item) => `<li>${escapeHtml(item)}</li>`).join('')}</ul>`;
  renderSections(report);
  renderFindings();
  saveRecent(report);
  results.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

async function runAudit() {
  const domain = domainInput.value.trim();
  const selectors = selectorsInput.value.trim();
  if (!domain) return;
  button.disabled = true;
  button.textContent = 'Auditing…';
  setStatus('Checking public DNS records…');
  try {
    const response = await fetch('/api/audit', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ domain, selectors })
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || 'Audit failed.');
    const url = new URL(window.location.href);
    url.searchParams.set('domain', payload.domain);
    if (selectors) url.searchParams.set('selectors', selectors);
    else url.searchParams.delete('selectors');
    window.history.replaceState({}, '', url);
    setStatus(`Audit complete for ${payload.domain}.`);
    renderReport(payload);
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    button.disabled = false;
    button.textContent = 'Audit domain';
  }
}

form.addEventListener('submit', (event) => {
  event.preventDefault();
  runAudit();
});

document.querySelectorAll('[data-example]').forEach((example) => {
  example.addEventListener('click', () => {
    domainInput.value = example.dataset.example;
    form.requestSubmit();
  });
});

document.querySelectorAll('[data-filter]').forEach((filterButton) => {
  filterButton.addEventListener('click', () => {
    activeFilter = filterButton.dataset.filter;
    document.querySelectorAll('[data-filter]').forEach((item) =>
      item.classList.toggle('active', item === filterButton)
    );
    if (currentReport) renderFindings();
  });
});

document.querySelector('#download-json').addEventListener('click', () => {
  if (!currentReport) return;
  const blob = new Blob([JSON.stringify(currentReport, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `${currentReport.domain}-mailauth-audit.json`;
  link.click();
  URL.revokeObjectURL(url);
});

document.querySelector('#copy-summary').addEventListener('click', async (event) => {
  if (!currentReport) return;
  const summary = `${currentReport.domain}: ${currentReport.score}/100 (${currentReport.grade}) — ` +
    `${currentReport.counts.critical} critical, ${currentReport.counts.warning} warnings, ` +
    `${currentReport.counts.info} info, ${currentReport.counts.pass} pass.`;
  await navigator.clipboard.writeText(summary);
  event.currentTarget.textContent = 'Copied';
  setTimeout(() => { event.currentTarget.textContent = 'Copy summary'; }, 1600);
});

document.querySelector('#copy-share').addEventListener('click', async (event) => {
  await navigator.clipboard.writeText(window.location.href);
  event.currentTarget.textContent = 'Copied';
  setTimeout(() => { event.currentTarget.textContent = 'Copy share link'; }, 1600);
});

document.querySelector('#print-report').addEventListener('click', () => window.print());

renderRecent();
const params = new URLSearchParams(window.location.search);
if (params.get('domain')) {
  domainInput.value = params.get('domain');
  selectorsInput.value = params.get('selectors') || '';
  runAudit();
}
