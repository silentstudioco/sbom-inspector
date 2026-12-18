import { stableComponentKey, text } from './normalize.mjs';

function normName(c) {
  const group = text(c.group).toLowerCase();
  const name = text(c.name).toLowerCase();
  return group ? `${group}/${name}` : name;
}

function compareByIdentity(a, b) {
  const ka = stableComponentKey(a);
  const kb = stableComponentKey(b);
  if (ka === kb) return true;
  // secondary match: same purl-less identity but exact name+group when both missing purl
  if (!text(a.purl) && !text(b.purl)) {
    return normName(a) === normName(b) && normName(a) !== '';
  }
  return false;
}

function diffIdentityKey(component) {
  const rawPurl = text(component?.purl).toLowerCase();
  if (rawPurl) {
    const hashIdx = rawPurl.indexOf('#');
    const subpath = hashIdx !== -1 ? rawPurl.slice(hashIdx) : '';
    const noHash = hashIdx !== -1 ? rawPurl.slice(0, hashIdx) : rawPurl;
    const qIdx = noHash.indexOf('?');
    const noQuery = qIdx !== -1 ? noHash.slice(0, qIdx) : noHash;
    const slashIdx = noQuery.indexOf('/');
    const atIdx = noQuery.lastIndexOf('@');
    const basePurl = (atIdx > slashIdx && slashIdx !== -1) ? noQuery.slice(0, atIdx) : noQuery;
    return `purl:${basePurl}${subpath}`;
  }
  const group = text(component?.group).toLowerCase();
  const name = text(component?.name).toLowerCase();
  const type = text(component?.type).toLowerCase();
  if (group || name) return `name:${type}|${group}|${name}`;
  return stableComponentKey(component);
}

function indexComponents(list) {
  const map = new Map();
  for (const c of list || []) {
    const key = diffIdentityKey(c);
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(c);
  }
  return map;
}

function signature(c) {
  return JSON.stringify({
    version: text(c.version),
    licenseExpression: text(c.licenseExpression),
    purl: text(c.purl),
    supplier: text(c.supplier),
    scope: text(c.scope)
  });
}

export function diffSboms(sbomA, sbomB, options = {}) {
  const aList = Array.isArray(sbomA?.components) ? sbomA.components : [];
  const bList = Array.isArray(sbomB?.components) ? sbomB.components : [];
  const aMap = indexComponents(aList);
  const bMap = indexComponents(bList);

  const allKeys = new Set([...aMap.keys(), ...bMap.keys()]);
  const added = [];
  const removed = [];
  const changed = [];
  const unchanged = [];

  for (const key of Array.from(allKeys).sort()) {
    const aItems = aMap.get(key) || [];
    const bItems = bMap.get(key) || [];
    if (aItems.length === 0 && bItems.length > 0) {
      for (const b of bItems) {
        added.push({
          key,
          name: b.name || '',
          group: b.group || '',
          purl: b.purl || '',
          oldVersion: '',
          newVersion: b.version || '',
          oldLicense: '',
          newLicense: b.licenseExpression || '',
          changeType: 'added'
        });
      }
      continue;
    }
    if (aItems.length > 0 && bItems.length === 0) {
      for (const a of aItems) {
        removed.push({
          key,
          name: a.name || '',
          group: a.group || '',
          purl: a.purl || '',
          oldVersion: a.version || '',
          newVersion: '',
          oldLicense: a.licenseExpression || '',
          newLicense: '',
          changeType: 'removed'
        });
      }
      continue;
    }

    // Both present. Pair by index in stable order.
    const max = Math.max(aItems.length, bItems.length);
    for (let i = 0; i < max; i++) {
      const a = aItems[i];
      const b = bItems[i];
      if (a && !b) {
        removed.push({
          key,
          name: a.name || '',
          group: a.group || '',
          purl: a.purl || '',
          oldVersion: a.version || '',
          newVersion: '',
          oldLicense: a.licenseExpression || '',
          newLicense: '',
          changeType: 'removed'
        });
      } else if (!a && b) {
        added.push({
          key,
          name: b.name || '',
          group: b.group || '',
          purl: b.purl || '',
          oldVersion: '',
          newVersion: b.version || '',
          oldLicense: '',
          newLicense: b.licenseExpression || '',
          changeType: 'added'
        });
      } else {
        const same = signature(a) === signature(b);
        if (same) {
          unchanged.push({
            key,
            name: b.name || a.name || '',
            group: b.group || a.group || '',
            purl: b.purl || a.purl || '',
            version: b.version || a.version || '',
            licenseExpression: b.licenseExpression || a.licenseExpression || ''
          });
        } else {
          const changes = [];
          if (text(a.version) !== text(b.version)) changes.push('version');
          if (text(a.licenseExpression) !== text(b.licenseExpression)) changes.push('license');
          if (text(a.purl) !== text(b.purl)) changes.push('purl');
          if (text(a.supplier) !== text(b.supplier)) changes.push('supplier');
          if (text(a.scope) !== text(b.scope)) changes.push('scope');
          changed.push({
            key,
            name: b.name || a.name || '',
            group: b.group || a.group || '',
            purl: b.purl || a.purl || '',
            oldVersion: a.version || '',
            newVersion: b.version || '',
            oldLicense: a.licenseExpression || '',
            newLicense: b.licenseExpression || '',
            changes,
            changeType: 'changed'
          });
        }
      }
    }
  }

  return {
    meta: {
      aFileName: sbomA?.fileName || options.aFileName || '',
      bFileName: sbomB?.fileName || options.bFileName || '',
      aFormat: sbomA?.format ? `${sbomA.format} ${sbomA.specVersion || ''}`.trim() : '',
      bFormat: sbomB?.format ? `${sbomB.format} ${sbomB.specVersion || ''}`.trim() : '',
      aComponentCount: aList.length,
      bComponentCount: bList.length
    },
    summary: {
      added: added.length,
      removed: removed.length,
      changed: changed.length,
      unchanged: unchanged.length
    },
    added,
    removed,
    changed,
    unchanged
  };
}
