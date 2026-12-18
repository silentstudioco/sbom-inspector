export function asArray(value) {
  if (Array.isArray(value)) return value;
  if (value == null) return [];
  return [value];
}

export function text(value) {
  if (value == null) return '';
  if (typeof value === 'string') return value.trim();
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') return String(value);
  return '';
}

export function pickFirst(...values) {
  for (const v of values) {
    const t = text(v);
    if (t) return t;
  }
  return '';
}

export function normalizeHashEntries(hashes) {
  const out = [];
  for (const h of asArray(hashes)) {
    if (!h || typeof h !== 'object') continue;
    const alg = pickFirst(h.alg, h.algorithm, h.content, h.Algorithm);
    const content = pickFirst(h.content, h.value, h.hash, h.Hash);
    if (alg || content) out.push({ alg, content });
  }
  return out;
}

export function normalizeExternalRefs(refs) {
  const out = [];
  for (const r of asArray(refs)) {
    if (!r || typeof r !== 'object') continue;
    const type = pickFirst(r.type, r.referenceType, r.referenceCategory);
    const url = pickFirst(r.url, r.referenceLocator, r.locator);
    const comment = pickFirst(r.comment, r.comments);
    if (type || url || comment) out.push({ type, url, comment });
  }
  return out;
}

export function sanitizeForCell(value) {
  const s = value == null ? '' : String(value);
  // Neutralize CSV/Spreadsheet formula injection and control chars that break cells.
  let out = s.replace(/\r\n/g, '\n').replace(/\r/g, '\n').replace(/\t/g, ' ');
  out = out.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, '');
  if (/^[=+\-@]/.test(out)) {
    out = "'" + out;
  }
  return out;
}

export function stableComponentKey(component) {
  const purl = text(component?.purl).toLowerCase();
  if (purl) return `purl:${purl}`;
  const bomRef = text(component?.bomRef).toLowerCase();
  const group = text(component?.group).toLowerCase();
  const name = text(component?.name).toLowerCase();
  const version = text(component?.version).toLowerCase();
  if (group || name || version) return `name:${group}|${name}|${version}`;
  if (bomRef) return `bomref:${bomRef}`;
  return `anon:${text(component?.name).toLowerCase()}`;
}

export function normalizeComponent(raw) {
  return {
    bomRef: text(raw.bomRef),
    type: text(raw.type),
    group: text(raw.group),
    name: text(raw.name),
    version: text(raw.version),
    purl: text(raw.purl),
    scope: text(raw.scope),
    supplier: text(raw.supplier),
    author: text(raw.author),
    publisher: text(raw.publisher),
    licenseExpression: text(raw.licenseExpression),
    licenseFlags: Array.isArray(raw.licenseFlags) ? raw.licenseFlags.slice() : [],
    hashes: normalizeHashEntries(raw.hashes),
    externalRefs: normalizeExternalRefs(raw.externalRefs),
    cpes: asArray(raw.cpes).map(text).filter(Boolean),
    dependencies: asArray(raw.dependencies).map(text).filter(Boolean),
    sourceFormat: text(raw.sourceFormat),
    sourceLocation: text(raw.sourceLocation),
    raw: raw.raw && typeof raw.raw === 'object' ? raw.raw : undefined
  };
}
