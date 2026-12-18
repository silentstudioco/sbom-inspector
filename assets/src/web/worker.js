// Web Worker: parses SBOM files locally (no network).
import {
  detectAndParseSbom,
  summarizeSbom,
  diffSboms,
  sbomToXlsxBytes,
  diffToXlsxBytes,
  sbomToCsv,
  buildWorkbookXlsx,
  EXPORT_DISCLAIMER,
  readZipEntries
} from '../engines/index.mjs';

const MAX_FILE_BYTES = 20 * 1024 * 1024; // 20 MB per file
const MAX_TOTAL_BYTES = 80 * 1024 * 1024;
const MAX_FILES_BATCH = 50;
const SBOM_EXTENSIONS = /\.(json|xml|cdx|spdx|sbom|bom)$/i;
const utf8Decoder = new TextDecoder();

function ok(id, type, payload) {
  postMessage({ id, ok: true, type, payload });
}
function fail(id, type, error) {
  postMessage({ id, ok: false, type, error: String(error?.message || error || 'Unknown error') });
}

async function readFileText(file) {
  if (!file) throw new Error('No file provided.');
  if (typeof file.size === 'number' && file.size > MAX_FILE_BYTES) {
    throw new Error(`File "${file.name || 'input'}" exceeds ${Math.round(MAX_FILE_BYTES / 1024 / 1024)} MB limit.`);
  }
  const text = await file.text();
  if (text.length > MAX_FILE_BYTES * 2) {
    throw new Error(`File "${file.name || 'input'}" text is too large to process safely.`);
  }
  return text;
}

function lightSbom(sbom) {
  // Do not keep raw per-component payload in UI responses to save memory
  const lightComponents = (sbom.components || []).map((c) => ({
    bomRef: c.bomRef,
    type: c.type,
    group: c.group,
    name: c.name,
    version: c.version,
    purl: c.purl,
    scope: c.scope,
    supplier: c.supplier,
    licenseExpression: c.licenseExpression,
    licenseFlags: c.licenseFlags,
    hashes: c.hashes,
    externalRefs: c.externalRefs,
    cpes: c.cpes,
    dependencies: c.dependencies,
    sourceLocation: c.sourceLocation,
    sourceFormat: c.sourceFormat
  }));
  return { ...sbom, components: lightComponents };
}

async function parseOne(file) {
  const text = await readFileText(file);
  return lightSbom(detectAndParseSbom(text, file.name || 'input'));
}

async function expandBatchFiles(files) {
  const out = [];
  for (const file of files) {
    const name = file.name || 'input';
    if (/\.zip$/i.test(name)) {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const entries = await readZipEntries(bytes);
      let found = 0;
      for (const entry of entries) {
        const base = entry.name.split('/').pop() || entry.name;
        if (!SBOM_EXTENSIONS.test(base)) continue;
        found += 1;
        out.push({
          name: base,
          size: entry.size,
          text: async () => utf8Decoder.decode(entry.bytes)
        });
      }
      if (found === 0) throw new Error(`ZIP archive "${name}" contains no SBOM files (.json, .xml, .cdx, .spdx, .sbom, .bom).`);
    } else {
      out.push(file);
    }
  }
  return out;
}

self.onmessage = async (event) => {
  const msg = event.data || {};
  const { id, type } = msg;
  try {
    if (type === 'parse-single') {
      const sbom = await parseOne(msg.file);
      ok(id, type, { sbom, summary: summarizeSbom(sbom) });
      return;
    }

    if (type === 'export-single-xlsx') {
      const sbom = await parseOne(msg.file);
      const bytes = sbomToXlsxBytes(sbom);
      ok(id, type, { bytes, fileName: safeName(sbom.fileName || msg.file?.name || 'sbom') + '.sbom-inspector.xlsx' });
      return;
    }

    if (type === 'export-single-csv') {
      const sbom = await parseOne(msg.file);
      const csv = sbomToCsv(sbom);
      ok(id, type, { csv, fileName: safeName(sbom.fileName || msg.file?.name || 'sbom') + '.components.csv' });
      return;
    }

    if (type === 'diff') {
      const [aText, bText] = await Promise.all([readFileText(msg.fileA), readFileText(msg.fileB)]);
      const sbomA = detectAndParseSbom(aText, msg.fileA?.name || 'a');
      const sbomB = detectAndParseSbom(bText, msg.fileB?.name || 'b');
      const diff = diffSboms(sbomA, sbomB);
      ok(id, type, { diff, summaryA: summarizeSbom(sbomA), summaryB: summarizeSbom(sbomB) });
      return;
    }

    if (type === 'diff-xlsx') {
      const [aText, bText] = await Promise.all([readFileText(msg.fileA), readFileText(msg.fileB)]);
      const sbomA = detectAndParseSbom(aText, msg.fileA?.name || 'a');
      const sbomB = detectAndParseSbom(bText, msg.fileB?.name || 'b');
      const diff = diffSboms(sbomA, sbomB);
      const bytes = diffToXlsxBytes(diff);
      ok(id, type, { bytes, fileName: safeName(msg.fileA?.name || 'a') + '_vs_' + safeName(msg.fileB?.name || 'b') + '.sbom-diff.xlsx' });
      return;
    }

    if (type === 'batch-preview') {
      const sboms = await parseBatchSboms(msg.files);
      let totalComponents = 0;
      let restrictiveCount = 0;
      let flaggedCount = 0;
      let vulnPresentFiles = 0;
      const fileSummaries = sboms.map((s) => {
        const comps = s.components || [];
        totalComponents += comps.length;
        if (s.vulnerabilityStatus === 'present') vulnPresentFiles += 1;
        for (const c of comps) {
          const flags = Array.isArray(c.licenseFlags) ? c.licenseFlags : [];
          if (flags.includes('RESTRICTIVE')) restrictiveCount += 1;
          if (flags.some((f) => f !== 'CLEAR')) flaggedCount += 1;
        }
        return {
          fileName: s.fileName || 'sbom',
          format: s.format || '?',
          specVersion: s.specVersion || '',
          components: comps.length
        };
      });
      ok(id, type, {
        count: sboms.length,
        totalComponents,
        restrictiveCount,
        flaggedCount,
        vulnPresentFiles,
        files: fileSummaries
      });
      return;
    }

    if (type === 'batch-xlsx') {
      const sboms = await parseBatchSboms(msg.files);
      const bytes = buildBatchWorkbook(sboms);
      ok(id, type, { bytes, fileName: 'sbom-batch-review.xlsx', count: sboms.length });
      return;
    }

    fail(id, type, `Unknown worker message type: ${type}`);
  } catch (err) {
    fail(id, type, err);
  }
};

async function parseBatchSboms(rawFiles) {
  const inputFiles = Array.from(rawFiles || []);
  if (inputFiles.length === 0) throw new Error('No files selected for batch processing.');
  if (inputFiles.length > MAX_FILES_BATCH) throw new Error(`Batch limit is ${MAX_FILES_BATCH} files.`);

  const files = await expandBatchFiles(inputFiles);
  if (files.length === 0) throw new Error('No SBOM files found in the selected batch.');
  if (files.length > MAX_FILES_BATCH) throw new Error(`Batch limit is ${MAX_FILES_BATCH} SBOM files (after .zip expansion).`);

  let total = 0;
  for (const f of files) total += (f.size || 0);
  if (total > MAX_TOTAL_BYTES) throw new Error(`Total batch size exceeds ${Math.round(MAX_TOTAL_BYTES / 1024 / 1024)} MB limit.`);

  const sboms = [];
  for (const file of files) {
    const text = await readFileText(file);
    sboms.push(detectAndParseSbom(text, file.name || 'input'));
  }
  return sboms;
}

function safeName(name) {
  return String(name || 'sbom').replace(/[^A-Za-z0-9._-]+/g, '_').slice(0, 80) || 'sbom';
}

function buildBatchWorkbook(sboms) {
  const summaryRows = [
    [EXPORT_DISCLAIMER],
    [],
    ['File', 'Format', 'Spec Version', 'Components', 'Dep Edges', 'Vulnerability Status', 'Vulnerability Note']
  ];
  const compRows = [[
    'Source File', 'Name', 'Group', 'Version', 'PURL', 'Type', 'Scope', 'Supplier', 'License Expression', 'License Flags',
    'Hashes', 'CPEs', 'Direct Dependencies', 'Source Location'
  ]];
  const licRows = [['Source File', 'Component', 'Version', 'PURL', 'License Expression', 'Flags', 'Restrictive Tokens', 'Source Location']];
  const vulnRows = [['Source File', 'Vulnerability ID', 'Source', 'Ratings/Severity', 'Affects (refs)', 'Source Location', 'Note']];
  const unmappedRows = [['Source File', 'Field / Source', 'Value Preview', 'Note']];

  for (const sbom of sboms) {
    const depEdges = (sbom.dependencies || []).reduce((n, d) => n + (d.dependsOn || []).length, 0);
    summaryRows.push([
      sbom.fileName || '',
      sbom.format || '',
      sbom.specVersion || '',
      (sbom.components || []).length,
      depEdges,
      sbom.vulnerabilityStatus || 'missing',
      sbom.vulnerabilityNote || ''
    ]);

    for (const c of sbom.components || []) {
      const hashes = (c.hashes || []).map((h) => `${h.alg}:${h.content}`).join('; ');
      const flags = (c.licenseFlags || []).join('|');
      compRows.push([
        sbom.fileName || '', c.name || '', c.group || '', c.version || '', c.purl || '', c.type || '', c.scope || '',
        c.supplier || '', c.licenseExpression || '', flags, hashes, (c.cpes || []).join('; '),
        (c.dependencies || []).join('; '), c.sourceLocation || ''
      ]);
      if (flags && flags !== 'CLEAR') {
        licRows.push([sbom.fileName || '', c.name || '', c.version || '', c.purl || '', c.licenseExpression || '', flags, '', c.sourceLocation || '']);
      }
    }

    if ((sbom.vulnerabilities || []).length > 0) {
      for (const v of sbom.vulnerabilities) {
        vulnRows.push([sbom.fileName || '', v.id || '', v.source || '', (v.ratings || []).join('; '), (v.affects || []).join('; '), v.sourceLocation || '', 'Vulnerability metadata reported as present in source SBOM.']);
      }
    } else {
      vulnRows.push([sbom.fileName || '', 'N/A', 'N/A', 'N/A', 'N/A', 'N/A', sbom.vulnerabilityNote || 'Vulnerability metadata not present in source SBOM.']);
    }

    for (const u of sbom.unmappedFields || []) {
      unmappedRows.push([sbom.fileName || '', u.field || '', u.valuePreview || '', 'Preserved as metadata (not dropped silently).']);
    }
  }

  if (licRows.length === 1) licRows.push(['All files', 'No license flags detected.', '', '', '', 'CLEAR', '', '']);
  if (unmappedRows.length === 1) unmappedRows.push(['All files', 'No unmapped top-level fields detected.', '', '']);

  return buildWorkbookXlsx([
    { name: 'Summary', rows: summaryRows },
    { name: 'Components', rows: compRows },
    { name: 'License Flags', rows: licRows },
    { name: 'Vulnerabilities', rows: vulnRows },
    { name: 'Unmapped Fields', rows: unmappedRows }
  ]);
}

