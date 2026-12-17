import { lintSpec, formatMarkdownReport, formatJsonReport } from './engine/linter.mjs';
import { diffSpecs } from './engine/differ.mjs';
import { generateContracts } from './engine/codegen.mjs';
import { SAMPLES } from './engine/samples.mjs';

const state = {
  activeTab: 'linter',
  sevFilter: 'all',
  searchQuery: '',
  codegenTarget: 'typescript',
  lastLint: null,
  lastDiff: null,
  lastCodegen: null,
};

const el = {
  primaryInput: document.getElementById('spec-input-primary'),
  v2Input: document.getElementById('spec-input-v2'),
  diffDrawer: document.getElementById('diff-secondary-drawer'),
  metaPill: document.getElementById('spec-meta-pill'),
  scoreValue: document.getElementById('score-value'),
  scoreGrade: document.getElementById('score-grade'),
  gaugeArc: document.getElementById('gauge-arc'),
  countCritical: document.getElementById('count-critical'),
  countHigh: document.getElementById('count-high'),
  countMedium: document.getElementById('count-medium'),
  countLow: document.getElementById('count-low'),
  findingsList: document.getElementById('findings-list'),
  findingSearch: document.getElementById('finding-search'),
  diffSummaryRow: document.getElementById('diff-summary-row'),
  diffResults: document.getElementById('diff-results'),
  codegenOutput: document.querySelector('#codegen-output code'),
};

function init() {
  loadSample('fintech-v1');
  el.v2Input.value = JSON.stringify(SAMPLES['fintech-v2'].spec, null, 2);

  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  document.querySelectorAll('[data-sample]').forEach((btn) => {
    btn.addEventListener('click', () => loadSample(btn.dataset.sample));
  });

  document.querySelectorAll('#severity-filters .filter-chip').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.sevFilter = btn.dataset.sev;
      document.querySelectorAll('#severity-filters .filter-chip').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      renderFindings();
    });
  });

  document.querySelectorAll('.stat-box[data-sev-filter]').forEach((box) => {
    box.addEventListener('click', () => {
      const sev = box.dataset.sevFilter;
      state.sevFilter = state.sevFilter === sev ? 'all' : sev;
      document.querySelectorAll('#severity-filters .filter-chip').forEach((b) => {
        b.classList.toggle('active', b.dataset.sev === state.sevFilter);
      });
      renderFindings();
    });
  });

  el.findingSearch.addEventListener('input', (e) => {
    state.searchQuery = e.target.value.trim().toLowerCase();
    renderFindings();
  });

  document.querySelectorAll('#codegen-targets .filter-chip').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.codegenTarget = btn.dataset.gen;
      document.querySelectorAll('#codegen-targets .filter-chip').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      renderCodegen();
    });
  });

  document.getElementById('btn-run-all').addEventListener('click', analyzeAll);
  document.getElementById('btn-run-diff').addEventListener('click', runDiff);
  document.getElementById('btn-load-diff-pair').addEventListener('click', () => {
    el.primaryInput.value = JSON.stringify(SAMPLES['fintech-v1'].spec, null, 2);
    el.v2Input.value = JSON.stringify(SAMPLES['fintech-v2'].spec, null, 2);
    analyzeAll();
  });

  document.getElementById('btn-format-spec').addEventListener('click', () => {
    try {
      const parsed = JSON.parse(el.primaryInput.value);
      el.primaryInput.value = JSON.stringify(parsed, null, 2);
    } catch {
      // Keep YAML or invalid text untouched
    }
  });

  document.getElementById('file-input-primary').addEventListener('change', (e) => readUploadedFile(e, el.primaryInput, true));
  document.getElementById('file-input-v2').addEventListener('change', (e) => readUploadedFile(e, el.v2Input, false));

  document.getElementById('btn-export-json').addEventListener('click', () => {
    if (!state.lastLint) return;
    downloadFile('specpulse-report.json', formatJsonReport(state.lastLint), 'application/json');
  });

  document.getElementById('btn-export-md').addEventListener('click', () => {
    if (!state.lastLint) return;
    downloadFile('specpulse-report.md', formatMarkdownReport(state.lastLint), 'text/markdown');
  });

  document.getElementById('btn-copy-codegen').addEventListener('click', async (e) => {
    const text = el.codegenOutput.textContent || '';
    try {
      await navigator.clipboard.writeText(text);
      const btn = e.currentTarget;
      const orig = btn.textContent;
      btn.textContent = 'Copied!';
      setTimeout(() => { btn.textContent = orig; }, 1200);
    } catch {
      // Ignore clipboard failure in restricted contexts
    }
  });

  let debounceTimer;
  el.primaryInput.addEventListener('input', () => {
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(analyzeAll, 250);
  });

  analyzeAll();
}

function loadSample(key) {
  const sample = SAMPLES[key];
  if (!sample) return;
  el.primaryInput.value = JSON.stringify(sample.spec, null, 2);
  document.querySelectorAll('[data-sample]').forEach((b) => {
    b.classList.toggle('active', b.dataset.sample === key);
  });
  analyzeAll();
}

function switchTab(tab) {
  state.activeTab = tab;
  document.querySelectorAll('.tab-btn').forEach((b) => {
    const active = b.dataset.tab === tab;
    b.classList.toggle('active', active);
    b.setAttribute('aria-selected', String(active));
  });
  document.querySelectorAll('.tab-panel').forEach((p) => {
    p.classList.toggle('active', p.id === `tab-${tab}`);
  });
  el.diffDrawer.classList.toggle('hidden', tab !== 'diff');
  if (tab === 'diff') runDiff();
  if (tab === 'codegen') renderCodegen();
}

function analyzeAll() {
  try {
    const lint = lintSpec(el.primaryInput.value);
    state.lastLint = lint;
    state.lastCodegen = generateContracts(el.primaryInput.value);

    el.metaPill.classList.remove('error');
    const unitLabel = lint.specType === 'mcp' ? `${lint.stats.tools} tools` : `${lint.stats.endpoints} ops`;
    el.metaPill.textContent = `${lint.specType.toUpperCase()} · ${unitLabel} · ${lint.stats.rulesEvaluated} rules`;

    renderScore(lint);
    renderFindings();
    renderCodegen();
    if (state.activeTab === 'diff') runDiff();
  } catch (err) {
    el.metaPill.classList.add('error');
    el.metaPill.textContent = `Parse Error: ${err.message}`;
  }
}

function renderScore(lint) {
  el.scoreValue.textContent = String(lint.healthScore);
  el.scoreGrade.textContent = lint.grade;
  el.countCritical.textContent = String(lint.summary.critical);
  el.countHigh.textContent = String(lint.summary.high);
  el.countMedium.textContent = String(lint.summary.medium);
  el.countLow.textContent = String(lint.summary.low);

  const circumference = 263.89;
  const offset = circumference - (lint.healthScore / 100) * circumference;
  el.gaugeArc.style.strokeDashoffset = String(offset);
  el.gaugeArc.style.stroke =
    lint.healthScore >= 85 ? '#34d399' : lint.healthScore >= 65 ? '#facc15' : '#f43f5e';
}

function renderFindings() {
  const lint = state.lastLint;
  if (!lint) return;

  const filtered = lint.findings.filter((f) => {
    if (state.sevFilter !== 'all' && f.severity !== state.sevFilter) return false;
    if (state.searchQuery) {
      const hay = `${f.ruleId} ${f.title} ${f.category} ${f.path} ${f.message}`.toLowerCase();
      if (!hay.includes(state.searchQuery)) return false;
    }
    return true;
  });

  if (filtered.length === 0) {
    el.findingsList.innerHTML = `
      <div class="finding-card sev-ok">
        <div class="finding-top">
          <div class="finding-title"><span class="sev-pill ok">PASS</span> No matching findings</div>
        </div>
        <p class="finding-msg">All evaluated rules passed for the active filter.</p>
      </div>`;
    return;
  }

  el.findingsList.innerHTML = filtered
    .map(
      (f) => `
      <article class="finding-card sev-${escapeHtml(f.severity)}">
        <div class="finding-top">
          <div class="finding-title">
            <span class="sev-pill ${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
            <span>${escapeHtml(f.ruleId)} · ${escapeHtml(f.title)}</span>
          </div>
          <span class="cat-tag">${escapeHtml(f.category)}</span>
        </div>
        <div class="finding-path">${escapeHtml(f.path)}</div>
        <p class="finding-msg">${escapeHtml(f.message)}</p>
        <div class="finding-fix">Fix: ${escapeHtml(f.remediation)}</div>
        <pre class="snippet-box">${escapeHtml(f.snippet)}</pre>
      </article>`
    )
    .join('');
}

function runDiff() {
  try {
    const diff = diffSpecs(el.primaryInput.value, el.v2Input.value);
    state.lastDiff = diff;
    el.diffSummaryRow.innerHTML = `
      <div class="stat-box critical"><span class="stat-num">${diff.summary.breakingCount}</span><span class="stat-lbl">Breaking</span></div>
      <div class="stat-box low"><span class="stat-num">${diff.summary.nonBreakingCount}</span><span class="stat-lbl">Non-Breaking</span></div>
    `;
    const cards = [
      ...diff.breaking.map((b) => ({ ...b, cls: 'critical', lbl: 'BREAKING' })),
      ...diff.nonBreaking.map((n) => ({ ...n, cls: 'ok', lbl: 'ADDITION' })),
    ];
    el.diffResults.innerHTML = cards.length
      ? cards
          .map(
            (c) => `
          <article class="finding-card sev-${c.cls}">
            <div class="finding-top">
              <div class="finding-title"><span class="sev-pill ${c.cls}">${c.lbl}</span><span>${escapeHtml(c.code)}</span></div>
            </div>
            <div class="finding-path">${escapeHtml(c.path)}</div>
            <p class="finding-msg">${escapeHtml(c.message)}</p>
          </article>`
          )
          .join('')
      : `<div class="finding-card sev-ok"><p class="finding-msg">No contract changes detected between v1 and v2.</p></div>`;
  } catch (err) {
    el.diffResults.innerHTML = `<div class="finding-card sev-critical"><p class="finding-msg">Diff error: ${escapeHtml(err.message)}</p></div>`;
  }
}

function renderCodegen() {
  if (!state.lastCodegen) return;
  el.codegenOutput.textContent = state.lastCodegen[state.codegenTarget] || '';
}

function readUploadedFile(event, targetTextarea, runAnalyze) {
  const file = event.target.files?.[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    targetTextarea.value = String(reader.result || '');
    if (runAnalyze) analyzeAll();
    else runDiff();
  };
  reader.readAsText(file);
}

function downloadFile(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

init();
