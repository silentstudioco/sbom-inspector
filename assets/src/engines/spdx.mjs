import { asArray, pickFirst, text, normalizeComponent, normalizeExternalRefs, normalizeHashEntries } from './normalize.mjs';
import { classifyLicenseExpression } from './license-utils.mjs';

const SUPPORTED_SPDX = new Set(['SPDX-2.3']);

function normalizeSpdxDoc(json, fileName) {
  const spdxVersion = pickFirst(json?.spdxVersion);
  if (!SUPPORTED_SPDX.has(spdxVersion)) {
    throw new Error(`Unsupported SPDX version "${spdxVersion || 'unknown'}" (supported: SPDX-2.3).`);
  }
  const spdxId = pickFirst(json?.SPDXID);
  if (!spdxId) {
    throw new Error('Invalid SPDX document: missing SPDXID.');
  }

  const relationships = asArray(json?.relationships).map((r, i) => ({
    spdxElementId: pickFirst(r?.spdxElementId),
    relatedSpdxElement: pickFirst(r?.relatedSpdxElement),
    relationshipType: pickFirst(r?.relationshipType),
    comment: pickFirst(r?.comment),
    sourceLocation: `relationships[${i}]`
  })).filter((r) => r.spdxElementId || r.relatedSpdxElement || r.relationshipType);

  const depMap = new Map();
  const rootDocDeps = [];
  for (const rel of relationships) {
    const type = rel.relationshipType.toUpperCase();
    // Map dependency-like relationships onto a simple dependsOn list.
    if (['DEPENDS_ON', 'CONTAINS', 'DYNAMIC_LINK', 'STATIC_LINK', 'RUNTIME_DEPENDENCY_OF', 'BUILD_DEPENDENCY_OF', 'DEV_DEPENDENCY_OF', 'OPTIONAL_DEPENDENCY_OF', 'PROVIDED_DEPENDENCY_OF', 'TEST_DEPENDENCY_OF', 'DEPENDS_ON', 'HAS_PREREQUISITE'].includes(type)) {
      const from = rel.spdxElementId;
      const to = rel.relatedSpdxElement;
      if (from && to) {
        if (!depMap.has(from)) depMap.set(from, []);
        depMap.get(from).push(to);
        if (from === spdxId) rootDocDeps.push(to);
      }
    }
  }

  const packages = asArray(json?.packages);
  const components = packages.map((p, index) => {
    const licenseExpression = pickFirst(p?.licenseConcluded, p?.licenseDeclared);
    const licenseDeclared = pickFirst(p?.licenseDeclared);
    const licenseConcluded = pickFirst(p?.licenseConcluded);
    // Prefer concluded for expression flagging, but preserve both in raw via fields; flag on the "effective" expression.
    const effective = licenseConcluded || licenseDeclared || '';
    const license = classifyLicenseExpression(effective);
    const refs = asArray(p?.externalRefs).map((r) => ({
      type: pickFirst(r?.referenceType, r?.referenceCategory),
      url: pickFirst(r?.referenceLocator),
      comment: pickFirst(r?.comment)
    })).filter((r) => r.type || r.url || r.comment);
    const purlRef = refs.find((r) => r.type.toLowerCase().includes('purl'));
    const cpeRefs = refs.filter((r) => r.type.toLowerCase().includes('cpe')).map((r) => r.url).filter(Boolean);

    const bomRef = pickFirst(p?.SPDXID);
    const directDeps = depMap.has(bomRef) ? depMap.get(bomRef) : [];

    return normalizeComponent({
      bomRef,
      type: pickFirst(p?.primaryPackagePurpose, 'package'),
      group: '',
      name: pickFirst(p?.name),
      version: pickFirst(p?.versionInfo),
      purl: purlRef ? purlRef.url : '',
      scope: '',
      supplier: pickFirst(p?.supplier).replace(/^Organization:\s*/i, '').replace(/^Person:\s*/i, ''),
      author: pickFirst(p?.originator).replace(/^Organization:\s*/i, '').replace(/^Person:\s*/i, ''),
      publisher: '',
      licenseExpression: effective,
      licenseFlags: license.flags,
      hashes: normalizeHashEntries(asArray(p?.checksums).map((c) => ({ alg: c?.algorithm, content: c?.checksumValue }))),
      externalRefs: refs,
      cpes: cpeRefs,
      dependencies: directDeps,
      sourceFormat: `SPDX ${spdxVersion} JSON`,
      sourceLocation: `packages[${index}]`,
      raw: {
        licenseDeclared,
        licenseConcluded,
        filesAnalyzed: p?.filesAnalyzed,
        downloadLocation: pickFirst(p?.downloadLocation),
        homepage: pickFirst(p?.homepage),
        summary: pickFirst(p?.summary),
        description: pickFirst(p?.description),
        copyrightText: pickFirst(p?.copyrightText)
      }
    });
  });

  // Files and snippets are preserved as unmapped/extra info counts (not dropped silently)
  const files = asArray(json?.files).map((f, i) => ({
    SPDXID: pickFirst(f?.SPDXID),
    fileName: pickFirst(f?.fileName),
    checksums: asArray(f?.checksums).map((c) => ({ alg: pickFirst(c?.algorithm), content: pickFirst(c?.checksumValue) })),
    licenseConcluded: pickFirst(f?.licenseConcluded),
    licenseInfoInFiles: asArray(f?.licenseInfoInFiles).map(text).filter(Boolean),
    copyrightText: pickFirst(f?.copyrightText),
    sourceLocation: `files[${i}]`
  }));

  const unmappedFields = [];
  const known = new Set(['spdxVersion', 'dataLicense', 'SPDXID', 'name', 'documentNamespace', 'creationInfo', 'packages', 'files', 'snippets', 'relationships', 'externalDocumentRefs', 'hasExtractedLicensingInfos', 'annotations', 'documentDescribes', 'comment']);
  for (const key of Object.keys(json || {})) {
    if (!known.has(key)) {
      unmappedFields.push({ field: key, valuePreview: previewValue(json[key]) });
    }
  }
  // Record files/snippets presence so they are not silently invisible
  if (files.length > 0) {
    unmappedFields.push({ field: 'files', valuePreview: `[array:${files.length}] preserved in report metadata` });
  }
  if (asArray(json?.snippets).length > 0) {
    unmappedFields.push({ field: 'snippets', valuePreview: `[array:${asArray(json.snippets).length}] preserved in report metadata` });
  }
  if (asArray(json?.hasExtractedLicensingInfos).length > 0) {
    unmappedFields.push({ field: 'hasExtractedLicensingInfos', valuePreview: `[array:${asArray(json.hasExtractedLicensingInfos).length}] preserved in report metadata` });
  }

  return {
    format: 'spdx',
    specVersion: spdxVersion,
    fileName: fileName || '',
    sourceType: 'json',
    serialNumber: pickFirst(json?.documentNamespace),
    version: '',
    metadata: {
      timestamp: pickFirst(json?.creationInfo?.created),
      componentName: pickFirst(json?.name),
      tools: asArray(json?.creationInfo?.creators).map(text).filter(Boolean),
      dataLicense: pickFirst(json?.dataLicense),
      documentDescribes: asArray(json?.documentDescribes).map(text).filter(Boolean)
    },
    components,
    dependencies: Array.from(depMap.entries()).map(([ref, dependsOn]) => ({ ref, dependsOn })),
    relationships,
    files,
    vulnerabilities: [],
    vulnerabilityStatus: 'missing',
    vulnerabilityNote: 'Vulnerability metadata not present in source SBOM (SPDX 2.3 document has no vulnerability field; use an external VEX/advisory source for vulnerability analysis).',
    unmappedFields
  };
}

function previewValue(v) {
  if (v == null) return '';
  if (typeof v === 'string') return v.slice(0, 120);
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  if (Array.isArray(v)) return `[array:${v.length}]`;
  if (typeof v === 'object') return `{object:${Object.keys(v).slice(0, 5).join(',')}}`;
  return String(v).slice(0, 120);
}

export function parseSpdxInput(text, fileName = '') {
  const raw = String(text || '');
  const trimmed = raw.trim();
  if (!trimmed) throw new Error(`Empty SPDX input: ${fileName || 'input'}`);
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    let json;
    try {
      json = JSON.parse(trimmed);
    } catch (err) {
      throw new Error(`Invalid SPDX JSON in ${fileName || 'input'}: ${err.message}`);
    }
    return normalizeSpdxDoc(json, fileName);
  }
  throw new Error(`Unsupported SPDX format in ${fileName || 'input'}: MVP supports SPDX 2.3 JSON only.`);
}

export function isSpdxJson(json) {
  if (!json || typeof json !== 'object') return false;
  const v = text(json.spdxVersion);
  return v.startsWith('SPDX-');
}
