// Minimal XML parser for CycloneDX subset (no DTD, no entities beyond basic XML).
// Produces a tiny DOM-like tree with: nodeType, nodeName, childNodes, textContent, getAttribute, getElementsByTagName.

function decodeEntities(s) {
  return String(s)
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&'); // last
}

function parseAttrs(attrStr) {
  const attrs = {};
  const re = /([A-Za-z_:\-][A-Za-z0-9_:\-.]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'))?/g;
  let m;
  while ((m = re.exec(attrStr))) {
    const name = m[1];
    const value = decodeEntities(m[2] != null ? m[2] : (m[3] != null ? m[3] : ''));
    attrs[name] = value;
  }
  return attrs;
}

class MiniNode {
  constructor(nodeType, nodeName) {
    this.nodeType = nodeType; // 1 element, 3 text
    this.nodeName = nodeName || '';
    this.childNodes = [];
    this.parentNode = null;
    this._attrs = {};
    this._text = '';
  }
  getAttribute(name) {
    return Object.prototype.hasOwnProperty.call(this._attrs, name) ? this._attrs[name] : null;
  }
  get textContent() {
    if (this.nodeType === 3) return this._text;
    let out = '';
    for (const c of this.childNodes) out += c.textContent;
    return out;
  }
  getElementsByTagName(tagName) {
    const out = [];
    const walk = (node) => {
      for (const c of node.childNodes) {
        if (c.nodeType === 1) {
          const local = c.nodeName.includes(':') ? c.nodeName.split(':').pop() : c.nodeName;
          if (c.nodeName === tagName || local === tagName) out.push(c);
          walk(c);
        }
      }
    };
    walk(this);
    return out;
  }
  get documentElement() {
    for (const c of this.childNodes) if (c.nodeType === 1) return c;
    return null;
  }
}

export function parseXmlMini(xmlText) {
  const xml = String(xmlText || '').replace(/^\uFEFF/, '');
  const rootDoc = new MiniNode(9, '#document');
  const stack = [rootDoc];
  let i = 0;
  const len = xml.length;

  while (i < len) {
    const lt = xml.indexOf('<', i);
    if (lt < 0) {
      const text = xml.slice(i);
      if (text && stack.length) {
        const tn = new MiniNode(3, '#text');
        tn._text = decodeEntities(text);
        stack[stack.length - 1].childNodes.push(tn);
      }
      break;
    }
    if (lt > i) {
      const text = xml.slice(i, lt);
      if (text) {
        const tn = new MiniNode(3, '#text');
        tn._text = decodeEntities(text);
        stack[stack.length - 1].childNodes.push(tn);
      }
    }
    // Comment
    if (xml.startsWith('<!--', lt)) {
      const end = xml.indexOf('-->', lt + 4);
      i = end >= 0 ? end + 3 : len;
      continue;
    }
    // CDATA
    if (xml.startsWith('<![CDATA[', lt)) {
      const end = xml.indexOf(']]>', lt + 9);
      const content = xml.slice(lt + 9, end >= 0 ? end : len);
      const tn = new MiniNode(3, '#text');
      tn._text = content;
      stack[stack.length - 1].childNodes.push(tn);
      i = end >= 0 ? end + 3 : len;
      continue;
    }
    // Processing instruction or doctype
    if (xml.startsWith('<?', lt) || xml.startsWith('<!', lt)) {
      const end = xml.indexOf('>', lt + 2);
      i = end >= 0 ? end + 1 : len;
      continue;
    }
    // End tag
    if (xml.startsWith('</', lt)) {
      const end = xml.indexOf('>', lt + 2);
      const tagName = xml.slice(lt + 2, end >= 0 ? end : len).trim().replace(/\s.*$/, '');
      // pop until matching
      for (let s = stack.length - 1; s > 0; s--) {
        const node = stack[s];
        const local = node.nodeName.includes(':') ? node.nodeName.split(':').pop() : node.nodeName;
        const tagLocal = tagName.includes(':') ? tagName.split(':').pop() : tagName;
        if (node.nodeName === tagName || local === tagLocal) {
          stack.length = s;
          break;
        }
      }
      i = end >= 0 ? end + 1 : len;
      continue;
    }
    // Start tag / self-closing
    const end = xml.indexOf('>', lt + 1);
    if (end < 0) { i = len; break; }
    let inner = xml.slice(lt + 1, end).trim();
    const selfClosing = inner.endsWith('/');
    if (selfClosing) inner = inner.slice(0, -1).trim();
    const spaceIdx = inner.search(/\s/);
    const tagName = spaceIdx >= 0 ? inner.slice(0, spaceIdx) : inner;
    const attrStr = spaceIdx >= 0 ? inner.slice(spaceIdx + 1) : '';
    if (!tagName) { i = end + 1; continue; }
    const el = new MiniNode(1, tagName);
    el._attrs = parseAttrs(attrStr);
    stack[stack.length - 1].childNodes.push(el);
    if (!selfClosing) stack.push(el);
    i = end + 1;
  }

  return rootDoc;
}
