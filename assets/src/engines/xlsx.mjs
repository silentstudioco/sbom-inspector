import { sanitizeForCell } from './normalize.mjs';
import { classifyLicenseExpression } from './license-utils.mjs';

const DISCLAIMER = 'SBOM Review Artifact (Source-Derived Metadata Only - Not Legal or Security Certification)';

function xmlEscape(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;')
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, '');
}

function colName(index) {
  // 0-based
  let n = index + 1;
  let s = '';
  while (n > 0) {
    const rem = (n - 1) % 26;
    s = String.fromCharCode(65 + rem) + s;
    n = Math.floor((n - 1) / 26);
  }
  return s;
}

function cellRef(row1, col0) {
  return `${colName(col0)}${row1}`;
}

function normalizeCellValue(v) {
  if (v === null || v === undefined) return { type: 'inlineStr', value: '' };
  if (typeof v === 'number' && Number.isFinite(v)) return { type: 'n', value: String(v) };
  if (typeof v === 'boolean') return { type: 'b', value: v ? '1' : '0' };
  return { type: 'inlineStr', value: sanitizeForCell(String(v)) };
}

function buildSheetXml(rows) {
  const safeRows = Array.isArray(rows) ? rows : [];
  const rowXml = [];
  let maxCols = 0;
  for (let r = 0; r < safeRows.length; r++) {
    const row = Array.isArray(safeRows[r]) ? safeRows[r] : [];
    if (row.length > maxCols) maxCols = row.length;
    const cells = [];
    for (let c = 0; c < row.length; c++) {
      const cv = normalizeCellValue(row[c]);
      const ref = cellRef(r + 1, c);
      if (cv.type === 'inlineStr') {
        cells.push(`<c r="${ref}" t="inlineStr"><is><t xml:space="preserve">${xmlEscape(cv.value)}</t></is></c>`);
      } else if (cv.type === 'n') {
        cells.push(`<c r="${ref}"><v>${xmlEscape(cv.value)}</v></c>`);
      } else if (cv.type === 'b') {
        cells.push(`<c r="${ref}" t="b"><v>${cv.value}</v></c>`);
      }
    }
    rowXml.push(`<row r="${r + 1}">${cells.join('')}</row>`);
  }
  const lastCol = colName(Math.max(0, maxCols - 1));
  const lastRow = Math.max(1, safeRows.length);
  const dim = `A1:${lastCol}${lastRow}`;
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <dimension ref="${dim}"/>
  <sheetData>
${rowXml.join('\n')}
  </sheetData>
</worksheet>`;
}

function makeContentTypes(sheetCount) {
  const overrides = [];
  for (let i = 1; i <= sheetCount; i++) {
    overrides.push(`  <Override PartName="/xl/worksheets/sheet${i}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`);
  }
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
${overrides.join('\n')}
</Types>`;
}

function makeRels() {
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>`;
}

function makeWorkbook(sheetNames) {
  const sheets = sheetNames.map((name, i) => {
    const safeName = xmlEscape(String(name).slice(0, 31));
    return `    <sheet name="${safeName}" sheetId="${i + 1}" r:id="rId${i + 1}"/>`;
  }).join('\n');
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
${sheets}
  </sheets>
</workbook>`;
}

function makeWorkbookRels(sheetCount) {
  const rels = [];
  for (let i = 1; i <= sheetCount; i++) {
    rels.push(`  <Relationship Id="rId${i}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet${i}.xml"/>`);
  }
  rels.push(`  <Relationship Id="rId${sheetCount + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>`);
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
${rels.join('\n')}
</Relationships>`;
}

function makeStyles() {
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <fonts count="1"><font><sz val="11"/><name val="Calibri"/><family val="2"/></font></fonts>
  <fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills>
  <borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>
  <cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
  <cellXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/></cellXfs>
</styleSheet>`;
}

// Minimal ZIP (store, no compression) builder for XLSX packaging.
const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xFFFFFFFF;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xFF] ^ (c >>> 8);
  }
  return (c ^ 0xFFFFFFFF) >>> 0;
}

function u16(n) { return [n & 0xFF, (n >>> 8) & 0xFF]; }
function u32(n) { return [n & 0xFF, (n >>> 8) & 0xFF, (n >>> 16) & 0xFF, (n >>> 24) & 0xFF]; }

function strBytes(s) {
  return new TextEncoder().encode(s);
}

function concat(chunks) {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.length; }
  return out;
}

export function buildZip(files) {
  // files: [{name, data: Uint8Array|string}]
  const localParts = [];
  const centralParts = [];
  let offset = 0;
  const now = new Date();
  const dosTime = ((now.getHours() << 11) | (now.getMinutes() << 5) | Math.floor(now.getSeconds() / 2)) & 0xFFFF;
  const dosDate = (((Math.max(1980, now.getFullYear()) - 1980) << 9) | ((now.getMonth() + 1) << 5) | now.getDate()) & 0xFFFF;

  for (const file of files) {
    const nameBytes = strBytes(file.name);
    const data = typeof file.data === 'string' ? strBytes(file.data) : file.data;
    const crc = crc32(data);
    const size = data.length;

    const localHeader = new Uint8Array([
      ...u32(0x04034b50),
      ...u16(20), // version needed
      ...u16(0),  // flags
      ...u16(0),  // method store
      ...u16(dosTime),
      ...u16(dosDate),
      ...u32(crc),
      ...u32(size),
      ...u32(size),
      ...u16(nameBytes.length),
      ...u16(0) // extra len
    ]);
    localParts.push(localHeader, nameBytes, data);

    const centralHeader = new Uint8Array([
      ...u32(0x02014b50),
      ...u16(20), // version made by
      ...u16(20), // version needed
      ...u16(0),
      ...u16(0),
      ...u16(dosTime),
      ...u16(dosDate),
      ...u32(crc),
      ...u32(size),
      ...u32(size),
      ...u16(nameBytes.length),
      ...u16(0), // extra
      ...u16(0), // comment
      ...u16(0), // disk start
      ...u16(0), // internal attrs
      ...u32(0), // external attrs
      ...u32(offset)
    ]);
    centralParts.push(centralHeader, nameBytes);
    offset += localHeader.length + nameBytes.length + data.length;
  }

  const centralOffset = offset;
  let centralSize = 0;
  for (const c of centralParts) centralSize += c.length;
  const eocd = new Uint8Array([
    ...u32(0x06054b50),
    ...u16(0), // disk
    ...u16(0), // disk central
    ...u16(files.length),
    ...u16(files.length),
    ...u32(centralSize),
    ...u32(centralOffset),
    ...u16(0) // comment len
  ]);

  return concat([...localParts, ...centralParts, eocd]);
}

export function buildWorkbookXlsx(sheets) {
  // sheets: [{name, rows}]
  const safeSheets = (sheets && sheets.length ? sheets : [{ name: 'Sheet1', rows: [['No data']] }])
    .map((s, i) => ({ name: String(s.name || `Sheet${i + 1}`).slice(0, 31), rows: s.rows || [] }));
  const files = [
    { name: '[Content_Types].xml', data: makeContentTypes(safeSheets.length) },
    { name: '_rels/.rels', data: makeRels() },
    { name: 'xl/workbook.xml', data: makeWorkbook(safeSheets.map((s) => s.name)) },
    { name: 'xl/_rels/workbook.xml.rels', data: makeWorkbookRels(safeSheets.length) },
    { name: 'xl/styles.xml', data: makeStyles() }
  ];
  safeSheets.forEach((s, i) => {
    files.push({ name: `xl/worksheets/sheet${i + 1}.xml`, data: buildSheetXml(s.rows) });
  });
  return buildZip(files);
}

export function sbomToSheets(sbom) {
  const summaryRows = [
    [DISCLAIMER],
    [],
    ['Field', 'Value'],
    ['File', sbom.fileName || ''],
    ['Format', sbom.format || ''],
    ['Spec Version', sbom.specVersion || ''],
    ['Source Type', sbom.sourceType || ''],
    ['Serial Number / Namespace', sbom.serialNumber || ''],
    ['Document Version', sbom.version || ''],
    ['Timestamp', sbom.metadata?.timestamp || ''],
    ['Component Count', (sbom.components || []).length],
    ['Dependency Edges', (sbom.dependencies || []).reduce((n, d) => n + (d.dependsOn || []).length, 0)],
    ['Vulnerability Status', sbom.vulnerabilityStatus || 'missing'],
    ['Vulnerability Note', sbom.vulnerabilityNote || '']
  ];

  const componentRows = [[
    'Name', 'Group', 'Version', 'PURL', 'Type', 'Scope', 'Supplier', 'License Expression', 'License Flags',
    'Hashes', 'External Refs', 'CPEs', 'Direct Dependencies', 'Source Location', 'Source Format', 'BOM Ref'
  ]];
  for (const c of sbom.components || []) {
    const flags = (c.licenseFlags && c.licenseFlags.length ? c.licenseFlags : classifyLicenseExpression(c.licenseExpression).flags).join('|');
    const hashes = (c.hashes || []).map((h) => `${h.alg}:${h.content}`).join('; ');
    const refs = (c.externalRefs || []).map((r) => `${r.type}=${r.url}`).join('; ');
    componentRows.push([
      c.name || '',
      c.group || '',
      c.version || '',
      c.purl || '',
      c.type || '',
      c.scope || '',
      c.supplier || '',
      c.licenseExpression || '',
      flags,
      hashes,
      refs,
      (c.cpes || []).join('; '),
      (c.dependencies || []).join('; '),
      c.sourceLocation || '',
      c.sourceFormat || '',
      c.bomRef || ''
    ]);
  }

  const licenseRows = [['Component', 'Version', 'PURL', 'License Expression', 'Flags', 'Restrictive Tokens', 'Source Location']];
  for (const c of sbom.components || []) {
    const info = classifyLicenseExpression(c.licenseExpression || '');
    const flags = (c.licenseFlags && c.licenseFlags.length ? c.licenseFlags : info.flags);
    if (flags.includes('RESTRICTIVE') || flags.includes('NOASSERTION') || flags.includes('NONE') || flags.includes('CUSTOM_REF') || flags.includes('MISSING')) {
      licenseRows.push([
        c.name || '',
        c.version || '',
        c.purl || '',
        c.licenseExpression || '',
        flags.join('|'),
        info.restrictive.join('; '),
        c.sourceLocation || ''
      ]);
    }
  }
  if (licenseRows.length === 1) {
    licenseRows.push(['No license flags detected (all components classified as CLEAR).', '', '', '', '', '', '']);
  }

  const depRows = [['Component Ref', 'Depends On (ref)', 'Source Format']];
  for (const d of sbom.dependencies || []) {
    for (const to of (d.dependsOn || [])) {
      depRows.push([d.ref || '', to || '', sbom.sourceFormat || sbom.format || '']);
    }
  }
  if (depRows.length === 1) depRows.push(['No dependency edges present in source SBOM.', '', '']);

  const unmappedRows = [['Field / Source', 'Value Preview', 'Note']];
  for (const u of sbom.unmappedFields || []) {
    unmappedRows.push([u.field || '', u.valuePreview || '', 'Preserved as metadata (not dropped silently).']);
  }
  if ((sbom.files || []).length > 0) {
    unmappedRows.push(['files', `[count:${sbom.files.length}]`, 'SPDX file entries present in source; see source SBOM for full file list.']);
  }
  if (unmappedRows.length === 1) {
    unmappedRows.push(['No unmapped top-level fields detected.', '', '']);
  }

  const vulnRows = [['Vulnerability ID', 'Source', 'Ratings/Severity', 'Affects (refs)', 'Source Location', 'Note']];
  if ((sbom.vulnerabilities || []).length > 0) {
    for (const v of sbom.vulnerabilities) {
      vulnRows.push([
        v.id || '',
        v.source || '',
        (v.ratings || []).join('; '),
        (v.affects || []).join('; '),
        v.sourceLocation || '',
        'Vulnerability metadata reported as present in source SBOM.'
      ]);
    }
  } else {
    vulnRows.push(['N/A', 'N/A', 'N/A', 'N/A', 'N/A', sbom.vulnerabilityNote || 'Vulnerability metadata not present in source SBOM.']);
  }

  return [
    { name: 'Summary', rows: summaryRows },
    { name: 'Components', rows: componentRows },
    { name: 'License Flags', rows: licenseRows },
    { name: 'Dependencies', rows: depRows },
    { name: 'Vulnerabilities', rows: vulnRows },
    { name: 'Unmapped Fields', rows: unmappedRows }
  ];
}

export function diffToSheets(diff) {
  const meta = diff.meta || {};
  const s = diff.summary || {};
  const summaryRows = [
    [DISCLAIMER],
    [],
    ['Field', 'Value'],
    ['A (baseline)', meta.aFileName || ''],
    ['B (target)', meta.bFileName || ''],
    ['A Format', meta.aFormat || ''],
    ['B Format', meta.bFormat || ''],
    ['A Component Count', meta.aComponentCount ?? 0],
    ['B Component Count', meta.bComponentCount ?? 0],
    ['Added', s.added ?? 0],
    ['Removed', s.removed ?? 0],
    ['Changed', s.changed ?? 0],
    ['Unchanged', s.unchanged ?? 0]
  ];

  const changesRows = [['Change Type', 'Name', 'Group', 'PURL', 'Old Version', 'New Version', 'Old License', 'New License', 'Changed Fields', 'Key']];
  const push = (item) => {
    changesRows.push([
      item.changeType || '',
      item.name || '',
      item.group || '',
      item.purl || '',
      item.oldVersion || '',
      item.newVersion || '',
      item.oldLicense || '',
      item.newLicense || '',
      Array.isArray(item.changes) ? item.changes.join('|') : '',
      item.key || ''
    ]);
  };
  for (const item of diff.added || []) push(item);
  for (const item of diff.removed || []) push(item);
  for (const item of diff.changed || []) push(item);
  if (changesRows.length === 1) changesRows.push(['No changes detected.', '', '', '', '', '', '', '', '', '']);

  const addedRows = [['Name', 'Group', 'Version', 'PURL', 'License', 'Key']];
  for (const i of diff.added || []) addedRows.push([i.name, i.group, i.newVersion, i.purl, i.newLicense, i.key]);
  if (addedRows.length === 1) addedRows.push(['None', '', '', '', '', '']);

  const removedRows = [['Name', 'Group', 'Version', 'PURL', 'License', 'Key']];
  for (const i of diff.removed || []) removedRows.push([i.name, i.group, i.oldVersion, i.purl, i.oldLicense, i.key]);
  if (removedRows.length === 1) removedRows.push(['None', '', '', '', '', '']);

  const changedRows = [['Name', 'Group', 'PURL', 'Old Version', 'New Version', 'Old License', 'New License', 'Changed Fields', 'Key']];
  for (const i of diff.changed || []) changedRows.push([i.name, i.group, i.purl, i.oldVersion, i.newVersion, i.oldLicense, i.newLicense, (i.changes || []).join('|'), i.key]);
  if (changedRows.length === 1) changedRows.push(['None', '', '', '', '', '', '', '', '']);

  return [
    { name: 'Summary', rows: summaryRows },
    { name: 'All Changes', rows: changesRows },
    { name: 'Added', rows: addedRows },
    { name: 'Removed', rows: removedRows },
    { name: 'Changed', rows: changedRows }
  ];
}

export function sbomToXlsxBytes(sbom) {
  return buildWorkbookXlsx(sbomToSheets(sbom));
}

export function diffToXlsxBytes(diff) {
  return buildWorkbookXlsx(diffToSheets(diff));
}

export function toCsv(rows) {
  const escape = (v) => {
    const s = sanitizeForCell(v == null ? '' : String(v));
    if (/[",\n]/.test(s)) return '"' + s.replace(/"/g, '""') + '"';
    return s;
  };
  return (rows || []).map((r) => (Array.isArray(r) ? r : []).map(escape).join(',')).join('\n') + '\n';
}

export function sbomToCsv(sbom) {
  const sheets = sbomToSheets(sbom);
  // free tier: components sheet as CSV
  const comp = sheets.find((s) => s.name === 'Components');
  return toCsv(comp ? comp.rows : [['No data']]);
}

export const EXPORT_DISCLAIMER = DISCLAIMER;
