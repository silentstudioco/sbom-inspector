import { classifyLicenseExpression } from '../engines/license-utils.mjs';
import { DEFAULT_LICENSE_CONFIG, verifyProLicenseKey } from '../engines/license-client.mjs';
import {
  SAMPLE_CDX_V1,
  SAMPLE_CDX_V2,
  SAMPLE_SPDX_23,
  makeSampleFile,
  getSampleBatchFiles
} from './samples.mjs';

const state = {
  singleFile: null,
  singleSbom: null,
  diffA: null,
  diffB: null,
  diffResult: null,
  batchFiles: [],
  filter: '',
  flaggedOnly: false,
  pro: { active: false, keyId: '', edition: '' }
};

const worker = new Worker(new URL('./worker.js', import.meta.url), { type: 'module' });
let nextId = 1;
const pending = new Map();

worker.onmessage = (event) => {
  const msg = event.data || {};
  const entry = pending.get(msg.id);
  if (!entry) return;
  pending.delete(msg.id);
  if (msg.ok) entry.resolve(msg);
  else entry.reject(new Error(msg.error || 'Worker error'));
};

worker.onerror = (err) => {
  console.error('Worker error', err);
};

function callWorker(type, payload = {}) {
  return new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    worker.postMessage({ id, type, ...payload });
  });
}

function $(id) { return document.getElementById(id); }

function setStatus(id, text, kind = '') {
  const el = $(id);
  if (!el) return;
  el.textContent = text || '';
  el.className = `status ${kind}`.trim();
}

function escapeHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function pill(text, kind) {
  return `<span class="pill pill-${kind}">${escapeHtml(text)}</span>`;
}

function licensePills(flags) {
  const list = Array.isArray(flags) && flags.length ? flags : ['CLEAR'];
  return list.map((f) => {
    if (f === 'CLEAR') return pill('CLEAR', 'clear');
    if (f === 'RESTRICTIVE') return pill('RESTRICTIVE', 'restrictive');
    if (f === 'NOASSERTION' || f === 'NONE' || f === 'MISSING' || f === 'CUSTOM_REF') return pill(f, 'warn');
    return pill(f, 'muted');
  }).join(' ');
}

function setProUi() {
  const pill = $('pro-pill');
  if (pill) pill.hidden = !state.pro.active;
  const drawer = $('pro-drawer');
  if (drawer && state.pro.active) drawer.hidden = true;
  const input = $('pro-key-input');
  if (input) input.value = '';
}

function showProDrawer() {
  const drawer = $('pro-drawer');
  if (!drawer) return;
  drawer.hidden = false;
  if (!$('pro-key-input')?.value) $('pro-key-input')?.focus();
}

async function activateProKey(rawKey, { persist = true } = {}) {
  const key = String(rawKey || '').trim();
  setStatus('pro-status-text', 'Verifying license key locally...');
  try {
    const res = await verifyProLicenseKey(key);
    if (!res.valid) {
      state.pro = { active: false, keyId: '', edition: '' };
      setProUi();
      setStatus('pro-status-text', `License not accepted: ${res.reason || 'invalid key'}`, 'error');
      return false;
    }
    state.pro = { active: true, keyId: res.keyId || '', edition: res.edition || 'PRO_LIFETIME' };
    if (persist) {
      try { localStorage.setItem(DEFAULT_LICENSE_CONFIG.storageKey, key); } catch {}
    }
    setProUi();
    setStatus('pro-status-text', `PRO active (${state.pro.edition}${state.pro.keyId ? ', key ' + state.pro.keyId : ''}).`, 'ok');
    return true;
  } catch (err) {
    state.pro = { active: false, keyId: '', edition: '' };
    setProUi();
    setStatus('pro-status-text', `License verification error: ${err.message}`, 'error');
    return false;
  }
}

function requirePro(actionLabel) {
  if (state.pro.active) return true;
  setStatus('pro-status-text', `${actionLabel} requires a PRO license. Enter your SILENTP1... key above.`, 'error');
  showProDrawer();
  return false;
}

function formatCount(n) {
  return typeof n === 'number' && Number.isFinite(n) ? String(n) : '-';
}

function summarizeLicenseFlagsLocal(components) {
  const summary = { total: 0, restrictive: 0, flagged: 0 };
  for (const c of components || []) {
    summary.total += 1;
    const flags = c.licenseFlags && c.licenseFlags.length ? c.licenseFlags : classifyLicenseExpression(c.licenseExpression || '').flags;
    if (flags.includes('RESTRICTIVE')) summary.restrictive += 1;
    if (flags.some((f) => f !== 'CLEAR')) summary.flagged += 1;
  }
  return summary;
}

function renderSummary(sbom) {
  if (!sbom) {
    $('card-format').textContent = '-';
    $('card-components').textContent = '-';
    $('card-deps').textContent = '-';
    $('card-vuln').textContent = '-';
    $('card-licenses').textContent = '-';
    $('vuln-note').className = 'note-box muted';
    $('vuln-note').textContent = 'Load an SBOM to see details. Vulnerability status is reported honestly from the source file.';
    return;
  }
  const depEdges = (sbom.dependencies || []).reduce((n, d) => n + ((d.dependsOn || []).length), 0);
  const lic = summarizeLicenseFlagsLocal(sbom.components || []);
  $('card-format').textContent = `${sbom.format || '?'} ${sbom.specVersion || ''}`.trim();
  $('card-components').textContent = formatCount((sbom.components || []).length);
  $('card-deps').textContent = formatCount(depEdges);
  const vulnCount = (sbom.vulnerabilities || []).length;
  $('card-vuln').textContent = sbom.vulnerabilityStatus === 'present'
    ? `${vulnCount} present`
    : 'Not present in SBOM';
  $('card-vuln').className = 'card-value small';
  $('card-licenses').textContent = `${lic.flagged} flagged / ${lic.total}`;
  $('card-licenses').className = 'card-value small';

  const note = $('vuln-note');
  if (sbom.vulnerabilityStatus === 'present') {
    note.className = 'note-box warn';
    note.textContent = sbom.vulnerabilityNote || `Vulnerability metadata present (${vulnCount} entries). Review in exported report.`;
  } else {
    note.className = 'note-box';
    note.textContent = sbom.vulnerabilityNote || 'Vulnerability metadata not present in source SBOM. This is reported as missing data, not as zero vulnerabilities.';
  }
}

function getFilteredComponents() {
  const all = state.singleSbom?.components || [];
  const q = state.filter.trim().toLowerCase();
  return all.filter((c) => {
    const flags = c.licenseFlags && c.licenseFlags.length ? c.licenseFlags : classifyLicenseExpression(c.licenseExpression || '').flags;
    if (state.flaggedOnly && !flags.some((f) => f !== 'CLEAR')) return false;
    if (!q) return true;
    const hay = [c.name, c.group, c.version, c.purl, c.licenseExpression, c.supplier, c.sourceLocation, ...(flags || [])]
      .map((v) => String(v || '').toLowerCase()).join(' ');
    return hay.includes(q);
  });
}

function renderComponentsTable() {
  const tbody = $('components-tbody');
  const rows = getFilteredComponents();
  $('table-meta').textContent = `${rows.length} row${rows.length === 1 ? '' : 's'}`;
  if (!rows.length) {
    const msg = state.singleSbom ? 'No components match the current filter.' : 'No SBOM loaded yet.';
    tbody.innerHTML = `<tr><td colspan="8" class="empty">${escapeHtml(msg)}</td></tr>`;
    return;
  }
  const limit = 500;
  const shown = rows.slice(0, limit);
  tbody.innerHTML = shown.map((c) => {
    const flags = c.licenseFlags && c.licenseFlags.length ? c.licenseFlags : classifyLicenseExpression(c.licenseExpression || '').flags;
    return `<tr>
      <td>${escapeHtml(c.name || '')}${c.group ? `<div class="muted mono">${escapeHtml(c.group)}</div>` : ''}</td>
      <td class="mono">${escapeHtml(c.version || '')}</td>
      <td class="mono">${escapeHtml(c.purl || '')}</td>
      <td class="mono">${escapeHtml(c.licenseExpression || '')}</td>
      <td>${licensePills(flags)}</td>
      <td>${escapeHtml(c.scope || '')}</td>
      <td>${escapeHtml(c.supplier || '')}</td>
      <td class="mono">${escapeHtml(c.sourceLocation || '')}</td>
    </tr>`;
  }).join('');
  if (rows.length > limit) {
    tbody.innerHTML += `<tr><td colspan="8" class="empty">Showing first ${limit} of ${rows.length} rows. Use filter or export XLSX for full data.</td></tr>`;
  }
}

function renderDiff(diff) {
  const tbody = $('diff-tbody');
  const summary = $('diff-summary');
  if (!diff) {
    summary.className = 'note-box muted';
    summary.textContent = 'No diff run yet.';
    tbody.innerHTML = '<tr><td colspan="7" class="empty">No diff run yet.</td></tr>';
    return;
  }
  const s = diff.summary || {};
  summary.className = 'note-box';
  summary.innerHTML = `<strong>Diff:</strong> ${escapeHtml(diff.meta?.aFileName || 'A')} -> ${escapeHtml(diff.meta?.bFileName || 'B')} ` +
    `| Added: <strong>${s.added || 0}</strong> | Removed: <strong>${s.removed || 0}</strong> | Changed: <strong>${s.changed || 0}</strong> | Unchanged: ${s.unchanged || 0}`;

  const rows = [...(diff.added || []), ...(diff.removed || []), ...(diff.changed || [])];
  if (!rows.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="empty">No differences detected.</td></tr>';
    return;
  }
  tbody.innerHTML = rows.slice(0, 500).map((r) => {
    const kind = r.changeType === 'added' ? 'added' : r.changeType === 'removed' ? 'removed' : 'changed';
    return `<tr>
      <td>${pill(r.changeType || 'changed', kind)}</td>
      <td>${escapeHtml(r.name || '')}${r.group ? `<div class="muted mono">${escapeHtml(r.group)}</div>` : ''}</td>
      <td class="mono">${escapeHtml(r.oldVersion || '')}</td>
      <td class="mono">${escapeHtml(r.newVersion || '')}</td>
      <td class="mono">${escapeHtml(r.oldLicense || '')}</td>
      <td class="mono">${escapeHtml(r.newLicense || '')}</td>
      <td class="mono">${escapeHtml(r.purl || '')}</td>
    </tr>`;
  }).join('');
}

function downloadBlob(blob, fileName) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = fileName;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function downloadBytes(bytes, fileName, mimeType) {
  const blob = new Blob([bytes], { type: mimeType });
  downloadBlob(blob, fileName);
}

function downloadText(text, fileName, mimeType) {
  const blob = new Blob([text], { type: mimeType });
  downloadBlob(blob, fileName);
}

async function handleSingleFile(file) {
  if (!file) return;
  state.singleFile = file;
  state.singleSbom = null;
  renderSummary(null);
  renderComponentsTable();
  $('btn-export-xlsx').disabled = true;
  $('btn-export-csv').disabled = true;
  setStatus('single-status', `Parsing ${file.name} locally...`);
  try {
    const res = await callWorker('parse-single', { file });
    state.singleSbom = res.payload.sbom;
    renderSummary(state.singleSbom);
    renderComponentsTable();
    $('btn-export-xlsx').disabled = false;
    $('btn-export-csv').disabled = false;
    const s = res.payload.summary || {};
    setStatus('single-status', `Loaded ${file.name} (${s.format || ''} ${s.specVersion || ''}) - ${s.componentCount || 0} components.`, 'ok');
  } catch (err) {
    console.error(err);
    setStatus('single-status', `Error: ${err.message}`, 'error');
  }
}

function updateDiffButtons() {
  const ready = !!(state.diffA && state.diffB);
  $('btn-diff').disabled = !ready;
  $('btn-diff-xlsx').disabled = !ready;
}

async function runDiff() {
  if (!state.diffA || !state.diffB) return;
  setStatus('diff-status', `Comparing ${state.diffA.name} -> ${state.diffB.name} locally...`);
  $('btn-diff').disabled = true;
  try {
    const res = await callWorker('diff', { fileA: state.diffA, fileB: state.diffB });
    state.diffResult = res.payload.diff;
    renderDiff(state.diffResult);
    const s = state.diffResult.summary || {};
    setStatus('diff-status', `Diff complete: +${s.added || 0} added, -${s.removed || 0} removed, ~${s.changed || 0} changed.`, 'ok');
  } catch (err) {
    console.error(err);
    setStatus('diff-status', `Error: ${err.message}`, 'error');
  } finally {
    updateDiffButtons();
  }
}

async function exportSingleXlsx() {
  if (!state.singleFile) return;
  setStatus('single-status', 'Building XLSX locally...');
  $('btn-export-xlsx').disabled = true;
  try {
    const res = await callWorker('export-single-xlsx', { file: state.singleFile });
    downloadBytes(res.payload.bytes, res.payload.fileName, 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
    setStatus('single-status', `XLSX exported: ${res.payload.fileName}`, 'ok');
  } catch (err) {
    console.error(err);
    setStatus('single-status', `Error: ${err.message}`, 'error');
  } finally {
    $('btn-export-xlsx').disabled = !state.singleFile;
  }
}

async function exportSingleCsv() {
  if (!state.singleFile) return;
  setStatus('single-status', 'Building CSV locally...');
  $('btn-export-csv').disabled = true;
  try {
    const res = await callWorker('export-single-csv', { file: state.singleFile });
    downloadText(res.payload.csv, res.payload.fileName, 'text/csv;charset=utf-8');
    setStatus('single-status', `CSV exported: ${res.payload.fileName}`, 'ok');
  } catch (err) {
    console.error(err);
    setStatus('single-status', `Error: ${err.message}`, 'error');
  } finally {
    $('btn-export-csv').disabled = !state.singleFile;
  }
}

async function exportDiffXlsx() {
  if (!state.diffA || !state.diffB) return;
  if (!requirePro('Diff XLSX export')) return;
  setStatus('diff-status', 'Building diff XLSX locally...');
  $('btn-diff-xlsx').disabled = true;
  try {
    const res = await callWorker('diff-xlsx', { fileA: state.diffA, fileB: state.diffB });
    downloadBytes(res.payload.bytes, res.payload.fileName, 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
    setStatus('diff-status', `Diff XLSX exported: ${res.payload.fileName}`, 'ok');
  } catch (err) {
    console.error(err);
    setStatus('diff-status', `Error: ${err.message}`, 'error');
  } finally {
    updateDiffButtons();
  }
}

async function previewBatchFiles(files) {
  const list = Array.from(files || []);
  state.batchFiles = list;
  const previewEl = $('batch-preview');
  $('btn-batch-xlsx').disabled = !list.length;
  if (!list.length) {
    if (previewEl) { previewEl.hidden = true; previewEl.textContent = ''; }
    setStatus('batch-status', '');
    return;
  }
  setStatus('batch-status', `Inspecting ${list.length} selected file(s) locally...`);
  try {
    const res = await callWorker('batch-preview', { files: list });
    const p = res.payload || {};
    if (previewEl) {
      const names = (p.files || []).slice(0, 5).map((f) => `${escapeHtml(f.fileName)} (${f.components})`).join(', ');
      const extra = (p.files || []).length > 5 ? ` +${p.files.length - 5} more` : '';
      previewEl.hidden = false;
      previewEl.className = p.restrictiveCount > 0 ? 'note-box warn' : 'note-box ok';
      previewEl.innerHTML = `<strong>Batch preview ready:</strong> ${p.count || 0} SBOM files | ` +
        `<strong>${p.totalComponents || 0}</strong> total components | ` +
        `<strong>${p.restrictiveCount || 0}</strong> restrictive flags | ` +
        `<strong>${p.flaggedCount || 0}</strong> flagged licenses. Files: <span class="mono">${names}${extra}</span>.`;
    }
    setStatus('batch-status', `Ready to export 5-sheet merged workbook (Summary, Components, License Flags, Vulnerabilities, Unmapped Fields).`, 'ok');
  } catch (err) {
    console.error(err);
    if (previewEl) previewEl.hidden = true;
    setStatus('batch-status', `Error: ${err.message}`, 'error');
  }
}

async function exportBatchXlsx() {
  const files = state.batchFiles.length ? state.batchFiles : Array.from($('file-batch').files || []);
  if (!files.length) return;
  if (!requirePro('Batch XLSX export')) return;
  setStatus('batch-status', `Building batch XLSX for ${files.length} file(s)...`);
  $('btn-batch-xlsx').disabled = true;
  try {
    const res = await callWorker('batch-xlsx', { files });
    downloadBytes(res.payload.bytes, res.payload.fileName, 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
    setStatus('batch-status', `Batch XLSX exported (${res.payload.count} files): ${res.payload.fileName}`, 'ok');
  } catch (err) {
    console.error(err);
    setStatus('batch-status', `Error: ${err.message}`, 'error');
  } finally {
    $('btn-batch-xlsx').disabled = !(state.batchFiles.length || ($('file-batch').files && $('file-batch').files.length));
  }
}

function wireDropZone(dropId, inputId, onFile) {
  const drop = $(dropId);
  const input = $(inputId);
  input.addEventListener('change', () => {
    const file = input.files && input.files[0];
    if (file) onFile(file);
  });
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('dragover'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('dragover'));
  drop.addEventListener('drop', (e) => {
    e.preventDefault();
    drop.classList.remove('dragover');
    const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    if (file) {
      // also reflect in input for consistency
      try { const dt = new DataTransfer(); dt.items.add(file); input.files = dt.files; } catch {}
      onFile(file);
    }
  });
  drop.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); input.click(); }
  });
}

function init() {
  wireDropZone('drop-single', 'file-single', handleSingleFile);

  $('file-diff-a').addEventListener('change', (e) => { state.diffA = e.target.files?.[0] || null; updateDiffButtons(); });
  $('file-diff-b').addEventListener('change', (e) => { state.diffB = e.target.files?.[0] || null; updateDiffButtons(); });

  $('btn-diff').addEventListener('click', runDiff);
  $('btn-diff-xlsx').addEventListener('click', exportDiffXlsx);
  $('btn-export-xlsx').addEventListener('click', exportSingleXlsx);
  $('btn-export-csv').addEventListener('click', exportSingleCsv);
  $('btn-batch-xlsx').addEventListener('click', exportBatchXlsx);

  $('file-batch').addEventListener('change', (e) => {
    previewBatchFiles(Array.from(e.target.files || []));
  });

  $('btn-sample-cdx')?.addEventListener('click', () => {
    handleSingleFile(makeSampleFile(SAMPLE_CDX_V1));
  });
  $('btn-sample-spdx')?.addEventListener('click', () => {
    handleSingleFile(makeSampleFile(SAMPLE_SPDX_23));
  });
  $('btn-sample-diff')?.addEventListener('click', () => {
    state.diffA = makeSampleFile(SAMPLE_CDX_V1);
    state.diffB = makeSampleFile(SAMPLE_CDX_V2);
    updateDiffButtons();
    runDiff();
  });
  $('btn-sample-batch')?.addEventListener('click', () => {
    previewBatchFiles(getSampleBatchFiles());
  });

  $('btn-pro-toggle').addEventListener('click', () => {
    const drawer = $('pro-drawer');
    if (!drawer) return;
    drawer.hidden = !drawer.hidden;
  });
  $('pro-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    await activateProKey($('pro-key-input').value);
  });

  // Restore a previously verified offline PRO key (local only, no network).
  let savedKey = '';
  try { savedKey = localStorage.getItem(DEFAULT_LICENSE_CONFIG.storageKey) || ''; } catch {}
  if (savedKey) activateProKey(savedKey, { persist: false });

  $('filter-input').addEventListener('input', (e) => { state.filter = e.target.value || ''; renderComponentsTable(); });
  $('filter-flagged').addEventListener('change', (e) => { state.flaggedOnly = !!e.target.checked; renderComponentsTable(); });

  renderSummary(null);
  renderComponentsTable();
  renderDiff(null);
  setProUi();
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', init);
} else {
  init();
}
