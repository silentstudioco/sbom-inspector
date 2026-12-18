import { parseCycloneDxInput, isCycloneDxJson } from './cyclonedx.mjs';
import { parseSpdxInput, isSpdxJson } from './spdx.mjs';
import { text } from './normalize.mjs';

export function detectAndParseSbom(text, fileName = '') {
  const raw = String(text || '');
  const trimmed = raw.trim();
  if (!trimmed) throw new Error(`Empty SBOM input: ${fileName || 'input'}`);

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    let json;
    try {
      json = JSON.parse(trimmed);
    } catch (err) {
      throw new Error(`Invalid JSON in ${fileName || 'input'}: ${err.message}`);
    }
    if (isCycloneDxJson(json)) return parseCycloneDxInput(raw, fileName);
    if (isSpdxJson(json)) return parseSpdxInput(raw, fileName);
    // Heuristic fallback
    if (json && typeof json === 'object' && json.bomFormat) {
      return parseCycloneDxInput(raw, fileName);
    }
    if (json && typeof json === 'object' && text(json.spdxVersion)) {
      return parseSpdxInput(raw, fileName);
    }
    throw new Error(`Unrecognized SBOM JSON format in ${fileName || 'input'}: expected CycloneDX (bomFormat) or SPDX (spdxVersion).`);
  }

  // XML path: CycloneDX only for MVP
  if (trimmed.startsWith('<')) {
    if (/<\s*bom\b/i.test(trimmed) || /cyclonedx/i.test(trimmed)) {
      return parseCycloneDxInput(raw, fileName);
    }
    throw new Error(`Unrecognized SBOM XML format in ${fileName || 'input'}: only CycloneDX XML is supported.`);
  }

  throw new Error(`Unrecognized SBOM format in ${fileName || 'input'}: expected JSON or XML.`);
}

export function summarizeSbom(sbom) {
  const components = Array.isArray(sbom?.components) ? sbom.components : [];
  const deps = Array.isArray(sbom?.dependencies) ? sbom.dependencies : [];
  return {
    format: sbom?.format || '',
    specVersion: sbom?.specVersion || '',
    fileName: sbom?.fileName || '',
    componentCount: components.length,
    dependencyEdgeCount: deps.reduce((n, d) => n + (Array.isArray(d.dependsOn) ? d.dependsOn.length : 0), 0),
    vulnerabilityStatus: sbom?.vulnerabilityStatus || 'missing',
    vulnerabilityCount: Array.isArray(sbom?.vulnerabilities) ? sbom.vulnerabilities.length : 0
  };
}
