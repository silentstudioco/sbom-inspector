import { asArray, pickFirst, text, normalizeComponent } from './normalize.mjs';
import { classifyLicenseExpression } from './license-utils.mjs';
import { parseXmlMini } from './xml-mini.mjs';

const SUPPORTED_CYCLONEDX = new Set(['1.4', '1.5', '1.6']);
const MAX_DEPTH = 32;

function localName(nodeName) {
  const n = String(nodeName || '');
  const i = n.indexOf(':');
  return i >= 0 ? n.slice(i + 1) : n;
}

function childElements(node, name) {
  const out = [];
  if (!node || !node.childNodes) return out;
  for (const child of Array.from(node.childNodes)) {
    if (child.nodeType !== 1) continue; // ELEMENT_NODE
    if (!name || localName(child.nodeName) === name) out.push(child);
  }
  return out;
}

function firstChild(node, name) {
  const kids = childElements(node, name);
  return kids.length ? kids[0] : null;
}

function textOf(node, name) {
  const el = name ? firstChild(node, name) : node;
  if (!el) return '';
  return text(el.textContent);
}

function attr(node, name) {
  if (!node || !node.getAttribute) return '';
  return text(node.getAttribute(name));
}

function assertNoDoctype(xmlText) {
  if (/<!DOCTYPE\b/i.test(xmlText)) {
    throw new Error('CycloneDX XML contains DOCTYPE, which is blocked for security.');
  }
}

function extractLicenseExpressionFromJson(licenses) {
  const arr = asArray(licenses);
  const parts = [];
  for (const item of arr) {
    if (!item || typeof item !== 'object') continue;
    if (text(item.expression)) {
      parts.push(text(item.expression));
      continue;
    }
    if (item.license && typeof item.license === 'object') {
      const lic = item.license;
      parts.push(pickFirst(lic.id, lic.name, lic['bom-ref']));
    } else {
      parts.push(pickFirst(item.id, item.name));
    }
  }
  return parts.filter(Boolean).join(' OR ');
}

function extractLicenseExpressionFromXml(licensesNode) {
  if (!licensesNode) return '';
  const parts = [];
  for (const child of childElements(licensesNode)) {
    const ln = localName(child.nodeName);
    if (ln === 'expression') {
      const t = text(child.textContent);
      if (t) parts.push(t);
    } else if (ln === 'license') {
      const id = textOf(child, 'id');
      const name = textOf(child, 'name');
      const val = id || name || attr(child, 'bom-ref');
      if (val) parts.push(val);
    }
  }
  return parts.filter(Boolean).join(' OR ');
}

function extractHashesFromJson(hashes) {
  return asArray(hashes).map((h) => ({
    alg: pickFirst(h?.alg, h?.algorithm),
    content: pickFirst(h?.content, h?.value)
  })).filter((h) => h.alg || h.content);
}

function extractHashesFromXml(node) {
  const hashesNode = firstChild(node, 'hashes');
  if (!hashesNode) return [];
  const out = [];
  for (const h of childElements(hashesNode, 'hash')) {
    out.push({ alg: attr(h, 'alg'), content: text(h.textContent) });
  }
  return out.filter((h) => h.alg || h.content);
}

function extractRefsFromJson(refs) {
  return asArray(refs).map((r) => ({
    type: pickFirst(r?.type, r?.referenceType),
    url: pickFirst(r?.url, r?.referenceLocator),
    comment: pickFirst(r?.comment)
  })).filter((r) => r.type || r.url || r.comment);
}

function extractRefsFromXml(node) {
  const refsNode = firstChild(node, 'externalReferences');
  if (!refsNode) return [];
  const out = [];
  for (const r of childElements(refsNode, 'reference')) {
    out.push({
      type: attr(r, 'type'),
      url: textOf(r, 'url'),
      comment: textOf(r, 'comment')
    });
  }
  return out.filter((r) => r.type || r.url || r.comment);
}

function extractCpesFromJson(props) {
  const cpes = [];
  for (const p of asArray(props)) {
    if (!p || typeof p !== 'object') continue;
    const name = pickFirst(p.name).toLowerCase();
    if (name.includes('cpe')) {
      const v = pickFirst(p.value);
      if (v) cpes.push(v);
    }
  }
  return cpes;
}

function extractCpesFromXml(node) {
  const cpes = [];
  const cpeNode = firstChild(node, 'cpe');
  if (cpeNode && text(cpeNode.textContent)) cpes.push(text(cpeNode.textContent));
  const propsNode = firstChild(node, 'properties');
  if (propsNode) {
    for (const p of childElements(propsNode, 'property')) {
      const name = attr(p, 'name').toLowerCase();
      if (name.includes('cpe')) {
        const v = text(p.textContent);
        if (v) cpes.push(v);
      }
    }
  }
  return cpes;
}

function mapDependencyGraphJson(deps) {
  const map = new Map();
  for (const d of asArray(deps)) {
    if (!d || typeof d !== 'object') continue;
    const ref = pickFirst(d.ref, d.bomRef);
    if (!ref) continue;
    const dependsOn = asArray(d.dependsOn).map(text).filter(Boolean);
    map.set(ref, dependsOn);
  }
  return map;
}

function mapDependencyGraphXml(depsNode) {
  const map = new Map();
  if (!depsNode) return map;
  for (const d of childElements(depsNode, 'dependency')) {
    const ref = attr(d, 'ref');
    if (!ref) continue;
    const dependsOn = [];
    for (const dep of childElements(d, 'dependency')) {
      const r = attr(dep, 'ref');
      if (r) dependsOn.push(r);
    }
    map.set(ref, dependsOn);
  }
  return map;
}

function collectJsonComponents(json) {
  const root = [];
  const nested = [];

  function visit(list, sourceLocation, depth) {
    if (depth > MAX_DEPTH) return;
    for (let i = 0; i < list.length; i++) {
      const c = list[i];
      if (!c || typeof c !== 'object') continue;
      const loc = `${sourceLocation}[${i}]`;
      const item = { ...c, __sourceLocation: loc, __depth: depth };
      if (depth === 0) root.push(item); else nested.push(item);
      const children = asArray(c.components);
      if (children.length) visit(children, `${loc}.components`, depth + 1);
    }
  }

  visit(asArray(json?.components), 'components', 0);
  // metadata.component is a top-level component in CycloneDX
  if (json?.metadata?.component && typeof json.metadata.component === 'object') {
    root.unshift({ ...json.metadata.component, __sourceLocation: 'metadata.component', __depth: 0, __isMetadataComponent: true });
  }
  return { root, nested, all: [...root, ...nested] };
}

function normalizeCycloneDxJson(json, fileName) {
  const specVersion = pickFirst(json?.specVersion, json?.$schema?.match(/bom-(\d+\.\d+)/)?.[1]);
  if (!SUPPORTED_CYCLONEDX.has(specVersion)) {
    throw new Error(`Unsupported CycloneDX specVersion "${specVersion || 'unknown'}" (supported: 1.4, 1.5, 1.6).`);
  }
  const bomFormat = pickFirst(json?.bomFormat);
  if (bomFormat && bomFormat !== 'CycloneDX') {
    throw new Error(`Unsupported bomFormat "${bomFormat}".`);
  }

  const depMap = mapDependencyGraphJson(json?.dependencies);
  const { all } = collectJsonComponents(json);
  const components = all.map((c, index) => {
    const licenseExpression = extractLicenseExpressionFromJson(c.licenses);
    const license = classifyLicenseExpression(licenseExpression);
    const supplier = pickFirst(c.supplier?.name, c.supplier?.contact?.[0]?.name, c.manufacturer?.name);
    const bomRef = pickFirst(c['bom-ref'], c.bomRef);
    const directDeps = depMap.has(bomRef) ? depMap.get(bomRef) : asArray(c.dependencies).map(text).filter(Boolean);
    return normalizeComponent({
      bomRef,
      type: pickFirst(c.type),
      group: pickFirst(c.group),
      name: pickFirst(c.name),
      version: pickFirst(c.version),
      purl: pickFirst(c.purl),
      scope: pickFirst(c.scope),
      supplier,
      author: pickFirst(c.author),
      publisher: pickFirst(c.publisher),
      licenseExpression,
      licenseFlags: license.flags,
      hashes: extractHashesFromJson(c.hashes),
      externalRefs: extractRefsFromJson(c.externalReferences),
      cpes: [...(pickFirst(c.cpe) ? [pickFirst(c.cpe)] : []), ...extractCpesFromJson(c.properties)],
      dependencies: directDeps,
      sourceFormat: `CycloneDX JSON ${specVersion}`,
      sourceLocation: c.__sourceLocation || `components[${index}]`
    });
  });

  const vulnRaw = asArray(json?.vulnerabilities);
  const vulnerabilities = vulnRaw.map((v, i) => ({
    id: pickFirst(v?.id, v?.cve, v?.['bom-ref']),
    source: pickFirst(v?.source?.name, v?.source?.url),
    ratings: asArray(v?.ratings).map((r) => pickFirst(r?.severity, r?.score)).filter(Boolean),
    affects: asArray(v?.affects).map((a) => pickFirst(a?.ref)).filter(Boolean),
    sourceLocation: `vulnerabilities[${i}]`
  }));

  const rootDepRefs = new Set();
  for (const [ref, deps] of depMap.entries()) {
    rootDepRefs.add(ref);
    for (const d of deps) rootDepRefs.add(d);
  }

  return {
    format: 'cyclonedx',
    specVersion,
    fileName: fileName || '',
    sourceType: 'json',
    serialNumber: pickFirst(json?.serialNumber),
    version: pickFirst(json?.version),
    metadata: {
      timestamp: pickFirst(json?.metadata?.timestamp),
      componentName: pickFirst(json?.metadata?.component?.name),
      tools: asArray(json?.metadata?.tools?.components || json?.metadata?.tools).map((t) => pickFirst(t?.name, t?.vendor)).filter(Boolean)
    },
    components,
    dependencies: Array.from(depMap.entries()).map(([ref, dependsOn]) => ({ ref, dependsOn })),
    vulnerabilities,
    vulnerabilityStatus: vulnRaw.length > 0 ? 'present' : 'missing',
    vulnerabilityNote: vulnRaw.length > 0
      ? `${vulnRaw.length} vulnerability entries present in source SBOM.`
      : 'Vulnerability metadata not present in source SBOM (CycloneDX vulnerabilities field missing or empty).',
    unmappedFields: collectUnmappedTopLevel(json, ['bomFormat', 'specVersion', 'serialNumber', 'version', 'metadata', 'components', 'dependencies', 'vulnerabilities', 'services', 'compositions', 'annotations', 'formulation', 'properties', 'definitions', 'externalReferences', 'signature', '$schema'])
  };
}

function collectUnmappedTopLevel(obj, knownKeys) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return [];
  const known = new Set(knownKeys);
  const out = [];
  for (const key of Object.keys(obj)) {
    if (!known.has(key)) out.push({ field: key, valuePreview: previewValue(obj[key]) });
  }
  return out;
}

function previewValue(v) {
  if (v == null) return '';
  if (typeof v === 'string') return v.slice(0, 120);
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  if (Array.isArray(v)) return `[array:${v.length}]`;
  if (typeof v === 'object') return `{object:${Object.keys(v).slice(0, 5).join(',')}}`;
  return String(v).slice(0, 120);
}

function parseXml(xmlText, fileName) {
  assertNoDoctype(xmlText);
  let doc;
  if (typeof DOMParser !== 'undefined') {
    const parser = new DOMParser();
    doc = parser.parseFromString(xmlText, 'application/xml');
    const parseError = doc.getElementsByTagName('parsererror')[0];
    if (parseError) {
      const msg = text(parseError.textContent).slice(0, 200) || 'XML parse error';
      throw new Error(`Invalid CycloneDX XML in ${fileName || 'input'}: ${msg}`);
    }
  } else {
    // Node/test fallback parser (no external deps). Supports CycloneDX XML subset.
    doc = parseXmlMini(xmlText);
  }
  return doc;
}

function collectXmlComponents(rootEl) {
  const all = [];
  function visitComponentsContainer(container, basePath, depth) {
    if (!container || depth > MAX_DEPTH) return;
    const comps = childElements(container, 'component');
    for (let i = 0; i < comps.length; i++) {
      const c = comps[i];
      const loc = `${basePath}[${i}]`;
      all.push({ el: c, loc, depth });
      const nested = firstChild(c, 'components');
      if (nested) visitComponentsContainer(nested, `${loc}.components`, depth + 1);
    }
  }
  const metadata = firstChild(rootEl, 'metadata');
  if (metadata) {
    const metaComp = firstChild(metadata, 'component');
    if (metaComp) {
      all.push({ el: metaComp, loc: 'metadata.component', depth: 0 });
      const nested = firstChild(metaComp, 'components');
      if (nested) visitComponentsContainer(nested, 'metadata.component.components', 1);
    }
  }
  const rootComps = firstChild(rootEl, 'components');
  if (rootComps) visitComponentsContainer(rootComps, 'components', 0);
  return all;
}

function normalizeCycloneDxXml(xmlText, fileName) {
  const doc = parseXml(xmlText, fileName);
  const root = doc.documentElement;
  if (!root || localName(root.nodeName) !== 'bom') {
    throw new Error('Invalid CycloneDX XML: root element must be <bom>.');
  }
  const xmlns = attr(root, 'xmlns');
  const xmlnsMatch = xmlns.match(/schema\/bom\/(\d+\.\d+)/);
  const explicitSpec = attr(root, 'specVersion');
  const versionAttr = attr(root, 'version');
  // CycloneDX XML carries spec version in xmlns; 'version' attr is the BOM revision number (integer).
  let finalSpec = '';
  if (xmlnsMatch && SUPPORTED_CYCLONEDX.has(xmlnsMatch[1])) {
    finalSpec = xmlnsMatch[1];
  } else if (SUPPORTED_CYCLONEDX.has(explicitSpec)) {
    finalSpec = explicitSpec;
  } else if (SUPPORTED_CYCLONEDX.has(versionAttr)) {
    finalSpec = versionAttr;
  }
  if (!SUPPORTED_CYCLONEDX.has(finalSpec)) {
    throw new Error(`Unsupported or undetected CycloneDX XML specVersion "${finalSpec || xmlns || versionAttr || 'unknown'}" (supported: 1.4, 1.5, 1.6).`);
  }

  const depMap = mapDependencyGraphXml(firstChild(root, 'dependencies'));
  const all = collectXmlComponents(root);
  const components = all.map(({ el, loc }) => {
    const licenseExpression = extractLicenseExpressionFromXml(firstChild(el, 'licenses'));
    const license = classifyLicenseExpression(licenseExpression);
    const supplierNode = firstChild(el, 'supplier');
    const supplier = supplierNode ? pickFirst(textOf(supplierNode, 'name')) : '';
    const bomRef = attr(el, 'bom-ref');
    const directDeps = depMap.has(bomRef) ? depMap.get(bomRef) : [];
    return normalizeComponent({
      bomRef,
      type: attr(el, 'type'),
      group: textOf(el, 'group'),
      name: textOf(el, 'name'),
      version: textOf(el, 'version'),
      purl: textOf(el, 'purl'),
      scope: textOf(el, 'scope'),
      supplier,
      author: textOf(el, 'author'),
      publisher: textOf(el, 'publisher'),
      licenseExpression,
      licenseFlags: license.flags,
      hashes: extractHashesFromXml(el),
      externalRefs: extractRefsFromXml(el),
      cpes: extractCpesFromXml(el),
      dependencies: directDeps,
      sourceFormat: `CycloneDX XML ${finalSpec}`,
      sourceLocation: loc
    });
  });

  const vulnsNode = firstChild(root, 'vulnerabilities');
  const vulnItems = vulnsNode ? childElements(vulnsNode, 'vulnerability') : [];
  const vulnerabilities = vulnItems.map((v, i) => ({
    id: pickFirst(textOf(v, 'id'), attr(v, 'bom-ref')),
    source: pickFirst(textOf(firstChild(v, 'source'), 'name'), textOf(firstChild(v, 'source'), 'url')),
    ratings: childElements(firstChild(v, 'ratings'), 'rating').map((r) => pickFirst(textOf(r, 'severity'), textOf(r, 'score'))).filter(Boolean),
    affects: childElements(firstChild(v, 'affects'), 'target').map((t) => pickFirst(textOf(t, 'ref'))).filter(Boolean),
    sourceLocation: `vulnerabilities[${i}]`
  }));

  return {
    format: 'cyclonedx',
    specVersion: finalSpec,
    fileName: fileName || '',
    sourceType: 'xml',
    serialNumber: attr(root, 'serialNumber'),
    version: attr(root, 'version'),
    metadata: {
      timestamp: textOf(firstChild(root, 'metadata'), 'timestamp'),
      componentName: textOf(firstChild(firstChild(root, 'metadata'), 'component'), 'name'),
      tools: []
    },
    components,
    dependencies: Array.from(depMap.entries()).map(([ref, dependsOn]) => ({ ref, dependsOn })),
    vulnerabilities,
    vulnerabilityStatus: vulnItems.length > 0 ? 'present' : 'missing',
    vulnerabilityNote: vulnItems.length > 0
      ? `${vulnItems.length} vulnerability entries present in source SBOM.`
      : 'Vulnerability metadata not present in source SBOM (CycloneDX vulnerabilities field missing or empty).',
    unmappedFields: []
  };
}

export function parseCycloneDxInput(text, fileName = '') {
  const raw = String(text || '');
  const trimmed = raw.trim();
  if (!trimmed) throw new Error(`Empty CycloneDX input: ${fileName || 'input'}`);
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    let json;
    try {
      json = JSON.parse(trimmed);
    } catch (err) {
      throw new Error(`Invalid CycloneDX JSON in ${fileName || 'input'}: ${err.message}`);
    }
    return normalizeCycloneDxJson(json, fileName);
  }
  return normalizeCycloneDxXml(raw, fileName);
}

export function isCycloneDxJson(json) {
  if (!json || typeof json !== 'object') return false;
  return text(json.bomFormat) === 'CycloneDX' || (!!json.specVersion && Array.isArray(json.components));
}
