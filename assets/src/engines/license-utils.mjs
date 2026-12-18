const RESTRICTIVE_PREFIXES = ['AGPL', 'GPL', 'LGPL', 'SSPL', 'BUSL'];

export function splitSpdxExpression(expr) {
  if (expr == null) return [];
  const raw = String(expr).trim();
  if (!raw) return [];
  const tokens = raw.match(/[A-Za-z0-9.\-+:]+|\(|\)|AND|OR|WITH/gi) || [];
  return tokens.map((t) => t.toUpperCase() === 'AND' || t.toUpperCase() === 'OR' || t.toUpperCase() === 'WITH' ? t.toUpperCase() : t)
    .filter((t) => t !== '(' && t !== ')');
}

export function classifyLicenseExpression(expr) {
  const raw = expr == null ? '' : String(expr).trim();
  if (!raw) {
    return {
      raw: '',
      tokens: [],
      hasNoAssertion: false,
      hasNone: false,
      hasCustomRef: false,
      restrictive: [],
      flags: ['MISSING']
    };
  }
  const tokens = splitSpdxExpression(raw);
  const flags = [];
  const restrictive = [];
  let hasNoAssertion = false;
  let hasNone = false;
  let hasCustomRef = false;

  for (const token of tokens) {
    if (token === 'AND' || token === 'OR' || token === 'WITH') continue;
    const upper = token.toUpperCase();
    if (upper === 'NOASSERTION') {
      hasNoAssertion = true;
      if (!flags.includes('NOASSERTION')) flags.push('NOASSERTION');
      continue;
    }
    if (upper === 'NONE') {
      hasNone = true;
      if (!flags.includes('NONE')) flags.push('NONE');
      continue;
    }
    if (upper.startsWith('LICENSEREF-') || upper.startsWith('DOCUMENTREF-')) {
      hasCustomRef = true;
      if (!flags.includes('CUSTOM_REF')) flags.push('CUSTOM_REF');
    }
    for (const prefix of RESTRICTIVE_PREFIXES) {
      if (upper === prefix || upper.startsWith(prefix + '-') || upper.startsWith(prefix + '.')) {
        if (!restrictive.includes(upper)) restrictive.push(upper);
        if (!flags.includes('RESTRICTIVE')) flags.push('RESTRICTIVE');
        break;
      }
    }
  }
  if (flags.length === 0) flags.push('CLEAR');
  return { raw, tokens, hasNoAssertion, hasNone, hasCustomRef, restrictive, flags };
}

export function summarizeLicenseFlags(components) {
  const summary = { total: 0, restrictive: 0, noassertion: 0, none: 0, customRef: 0, missing: 0, clear: 0 };
  for (const c of components || []) {
    summary.total += 1;
    const f = c.licenseFlags || classifyLicenseExpression(c.licenseExpression || '').flags;
    if (f.includes('RESTRICTIVE')) summary.restrictive += 1;
    if (f.includes('NOASSERTION')) summary.noassertion += 1;
    if (f.includes('NONE')) summary.none += 1;
    if (f.includes('CUSTOM_REF')) summary.customRef += 1;
    if (f.includes('MISSING')) summary.missing += 1;
    if (f.includes('CLEAR')) summary.clear += 1;
  }
  return summary;
}
