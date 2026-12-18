// Built-in 100% local sample SBOM fixtures for instant zero-upload evaluation.
// Covers CycloneDX 1.6 (v1 -> v2 diff + vulnerability metadata) and SPDX 2.3 (missing vulnerability metadata).

export const SAMPLE_CDX_V1 = Object.freeze({
  fileName: 'billing-api-v1.4.0.cdx.json',
  content: JSON.stringify({
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: 'urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79',
    version: 1,
    metadata: {
      timestamp: '2026-12-01T09:00:00Z',
      component: {
        type: 'application',
        'bom-ref': 'app:billing-api@1.4.0',
        group: 'io.silentsoftware.demo',
        name: 'billing-api',
        version: '1.4.0'
      }
    },
    components: [
      {
        type: 'library',
        'bom-ref': 'pkg:npm/fastify@4.28.1',
        name: 'fastify',
        version: '4.28.1',
        purl: 'pkg:npm/fastify@4.28.1',
        scope: 'required',
        supplier: { name: 'Fastify Project' },
        hashes: [{ alg: 'SHA-256', content: '9b4f18e4234a90d5d90a88bc31b5a07f82c12e01ab29d604109f4c3d82b0c111' }],
        licenses: [{ license: { id: 'MIT' } }]
      },
      {
        type: 'library',
        'bom-ref': 'pkg:npm/pg@8.12.0',
        name: 'pg',
        version: '8.12.0',
        purl: 'pkg:npm/pg@8.12.0',
        scope: 'required',
        supplier: { name: 'Brian Carlson' },
        licenses: [{ license: { id: 'MIT' } }]
      },
      {
        type: 'library',
        'bom-ref': 'pkg:npm/jose@5.6.3',
        name: 'jose',
        version: '5.6.3',
        purl: 'pkg:npm/jose@5.6.3',
        scope: 'required',
        supplier: { name: 'Filip Skokan' },
        licenses: [{ license: { id: 'MIT' } }]
      },
      {
        type: 'library',
        'bom-ref': 'pkg:npm/agpl-report-renderer@2.1.0',
        group: '@example-vendor',
        name: 'agpl-report-renderer',
        version: '2.1.0',
        purl: 'pkg:npm/%40example-vendor/agpl-report-renderer@2.1.0',
        scope: 'required',
        supplier: { name: 'Example Reporting Ltd' },
        licenses: [{ license: { id: 'AGPL-3.0-only' } }]
      },
      {
        type: 'library',
        'bom-ref': 'pkg:npm/tax-rules-sdk@1.2.0',
        group: '@partner',
        name: 'tax-rules-sdk',
        version: '1.2.0',
        purl: 'pkg:npm/%40partner/tax-rules-sdk@1.2.0',
        scope: 'required',
        supplier: { name: 'Partner Tax Systems' },
        licenses: [{ license: { id: 'LicenseRef-Partner-Commercial-2026' } }]
      },
      {
        type: 'library',
        'bom-ref': 'pkg:npm/legacy-xml-helper@0.9.4',
        name: 'legacy-xml-helper',
        version: '0.9.4',
        purl: 'pkg:npm/legacy-xml-helper@0.9.4',
        scope: 'optional',
        licenses: [{ license: { id: 'NOASSERTION' } }]
      }
    ],
    dependencies: [
      {
        ref: 'app:billing-api@1.4.0',
        dependsOn: [
          'pkg:npm/fastify@4.28.1',
          'pkg:npm/pg@8.12.0',
          'pkg:npm/jose@5.6.3',
          'pkg:npm/agpl-report-renderer@2.1.0',
          'pkg:npm/tax-rules-sdk@1.2.0'
        ]
      },
      {
        ref: 'pkg:npm/agpl-report-renderer@2.1.0',
        dependsOn: ['pkg:npm/legacy-xml-helper@0.9.4']
      }
    ],
    vulnerabilities: [
      {
        id: 'CVE-2024-29041',
        source: { name: 'NVD' },
        ratings: [{ severity: 'medium', method: 'CVSSv31' }],
        affects: [{ ref: 'pkg:npm/legacy-xml-helper@0.9.4' }]
      }
    ]
  }, null, 2)
});

export const SAMPLE_CDX_V2 = Object.freeze({
  fileName: 'billing-api-v1.5.0.cdx.json',
  content: JSON.stringify({
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: 'urn:uuid:7a921687-395b-41f5-a30f-a58921a69b80',
    version: 1,
    metadata: {
      timestamp: '2026-12-18T09:00:00Z',
      component: {
        type: 'application',
        'bom-ref': 'app:billing-api@1.5.0',
        group: 'io.silentsoftware.demo',
        name: 'billing-api',
        version: '1.5.0'
      }
    },
    components: [
      {
        type: 'library',
        'bom-ref': 'pkg:npm/fastify@5.1.0',
        name: 'fastify',
        version: '5.1.0',
        purl: 'pkg:npm/fastify@5.1.0',
        scope: 'required',
        supplier: { name: 'Fastify Project' },
        licenses: [{ license: { id: 'MIT' } }]
      },
      {
        type: 'library',
        'bom-ref': 'pkg:npm/pg@8.13.1',
        name: 'pg',
        version: '8.13.1',
        purl: 'pkg:npm/pg@8.13.1',
        scope: 'required',
        supplier: { name: 'Brian Carlson' },
        licenses: [{ license: { id: 'MIT' } }]
      },
      {
        type: 'library',
        'bom-ref': 'pkg:npm/jose@5.9.6',
        name: 'jose',
        version: '5.9.6',
        purl: 'pkg:npm/jose@5.9.6',
        scope: 'required',
        supplier: { name: 'Filip Skokan' },
        licenses: [{ license: { id: 'MIT' } }]
      },
      {
        type: 'library',
        'bom-ref': 'pkg:npm/pdf-lib@1.17.1',
        name: 'pdf-lib',
        version: '1.17.1',
        purl: 'pkg:npm/pdf-lib@1.17.1',
        scope: 'required',
        supplier: { name: 'Andrew Dillon' },
        licenses: [{ license: { id: 'MIT' } }]
      },
      {
        type: 'library',
        'bom-ref': 'pkg:npm/tax-rules-sdk@1.3.0',
        group: '@partner',
        name: 'tax-rules-sdk',
        version: '1.3.0',
        purl: 'pkg:npm/%40partner/tax-rules-sdk@1.3.0',
        scope: 'required',
        supplier: { name: 'Partner Tax Systems' },
        licenses: [{ license: { id: 'BUSL-1.1' } }]
      },
      {
        type: 'library',
        'bom-ref': 'pkg:npm/valibot@0.42.1',
        name: 'valibot',
        version: '0.42.1',
        purl: 'pkg:npm/valibot@0.42.1',
        scope: 'required',
        supplier: { name: 'Fabian Hiller' },
        licenses: [{ license: { id: 'MIT' } }]
      }
    ],
    dependencies: [
      {
        ref: 'app:billing-api@1.5.0',
        dependsOn: [
          'pkg:npm/fastify@5.1.0',
          'pkg:npm/pg@8.13.1',
          'pkg:npm/jose@5.9.6',
          'pkg:npm/pdf-lib@1.17.1',
          'pkg:npm/tax-rules-sdk@1.3.0',
          'pkg:npm/valibot@0.42.1'
        ]
      }
    ]
  }, null, 2)
});

export const SAMPLE_SPDX_23 = Object.freeze({
  fileName: 'edge-gateway-2.3.spdx.json',
  content: JSON.stringify({
    spdxVersion: 'SPDX-2.3',
    dataLicense: 'CC0-1.0',
    SPDXID: 'SPDXRef-DOCUMENT',
    name: 'edge-gateway-2.3',
    documentNamespace: 'https://silentstudioco.github.io/sbom-inspector/samples/edge-gateway-2.3',
    creationInfo: {
      created: '2026-12-18T08:30:00Z',
      creators: ['Tool: syft-1.16.0']
    },
    packages: [
      {
        SPDXID: 'SPDXRef-Package-tokio',
        name: 'tokio',
        versionInfo: '1.41.1',
        supplier: 'Organization: Tokio Contributors',
        downloadLocation: 'NOASSERTION',
        licenseConcluded: 'MIT',
        externalRefs: [
          { referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: 'pkg:cargo/tokio@1.41.1' }
        ]
      },
      {
        SPDXID: 'SPDXRef-Package-rustls',
        name: 'rustls',
        versionInfo: '0.23.18',
        supplier: 'Organization: Rustls Contributors',
        downloadLocation: 'NOASSERTION',
        licenseConcluded: 'Apache-2.0 AND MIT',
        externalRefs: [
          { referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: 'pkg:cargo/rustls@0.23.18' }
        ]
      },
      {
        SPDXID: 'SPDXRef-Package-gettext-sys',
        name: 'gettext-sys',
        versionInfo: '0.21.4',
        supplier: 'NOASSERTION',
        downloadLocation: 'NOASSERTION',
        licenseConcluded: 'LGPL-2.1-only',
        externalRefs: [
          { referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: 'pkg:cargo/gettext-sys@0.21.4' }
        ]
      },
      {
        SPDXID: 'SPDXRef-Package-internal-proto',
        name: 'internal-proto',
        versionInfo: '0.4.2',
        supplier: 'Organization: Internal Platform Team',
        downloadLocation: 'NOASSERTION',
        licenseConcluded: 'NOASSERTION',
        externalRefs: [
          { referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: 'pkg:cargo/internal-proto@0.4.2' }
        ]
      }
    ],
    relationships: [
      { spdxElementId: 'SPDXRef-DOCUMENT', relationshipType: 'DESCRIBES', relatedSpdxElement: 'SPDXRef-Package-tokio' },
      { spdxElementId: 'SPDXRef-Package-tokio', relationshipType: 'DEPENDS_ON', relatedSpdxElement: 'SPDXRef-Package-rustls' },
      { spdxElementId: 'SPDXRef-Package-tokio', relationshipType: 'DEPENDS_ON', relatedSpdxElement: 'SPDXRef-Package-gettext-sys' },
      { spdxElementId: 'SPDXRef-Package-rustls', relationshipType: 'DEPENDS_ON', relatedSpdxElement: 'SPDXRef-Package-internal-proto' }
    ]
  }, null, 2)
});

export function makeSampleFile(sample) {
  const bytes = new TextEncoder().encode(sample.content);
  if (typeof File === 'function') {
    return new File([bytes], sample.fileName, { type: 'application/json' });
  }
  return {
    name: sample.fileName,
    size: bytes.byteLength,
    text: async () => sample.content,
    arrayBuffer: async () => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength)
  };
}

export function getSampleBatchFiles() {
  return [
    makeSampleFile(SAMPLE_CDX_V1),
    makeSampleFile(SAMPLE_CDX_V2),
    makeSampleFile(SAMPLE_SPDX_23)
  ];
}
