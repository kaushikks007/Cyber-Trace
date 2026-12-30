/**
 * Pure ES module for safe HTML escaping, syntax rule compilation,
 * and layered span rendering (syntax rules + active search hit spans).
 * Compatible with both browsers and Node.js (`node --test`).
 */

export function escapeHtml(str) {
  return String(str)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function escapeRegex(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function safeCssColor(value) {
  if (!value || typeof value !== 'string') return '';
  const trimmed = value.trim();
  if (/^#[0-9a-fA-F]{3,8}$/.test(trimmed)) return trimmed;
  if (/^rgba?\(\s*[\d.,\s%]+\)$/.test(trimmed)) return trimmed;
  if (/^[a-zA-Z]+$/.test(trimmed)) return trimmed;
  return '';
}

export function compileRules(rules = []) {
  const compiled = [];
  for (const rule of rules) {
    if (!rule || !rule.enabled || !rule.pattern) continue;
    try {
      const flags = rule.case_sensitive ? 'g' : 'gi';
      const re = new RegExp(rule.pattern, flags);
      compiled.push({
        id: rule.id || '',
        name: rule.name || '',
        re,
        color: safeCssColor(rule.color),
        background: safeCssColor(rule.background),
        bold: Boolean(rule.bold),
        wholeLine: Boolean(rule.whole_line),
      });
    } catch {
      // Skip invalid user regex without breaking rendering
    }
  }
  return compiled;
}

export function compileHighlightTerms(
  terms = [],
  caseSensitive = false,
  regex = true,
  wholeWord = false
) {
  const compiled = [];
  const flags = caseSensitive ? 'g' : 'gi';
  for (const term of terms || []) {
    if (!term || typeof term !== 'string') continue;
    try {
      let pat = regex ? term : escapeRegex(term);
      if (wholeWord) {
        pat = `\\b(?:${pat})\\b`;
      }
      compiled.push(new RegExp(pat, flags));
    } catch {
      // Ignore invalid term
    }
  }
  return compiled;
}

function collectMatches(text, regexList, buildMeta, maxMatches = 200) {
  const spans = [];
  for (let p = 0; p < regexList.length; p++) {
    const item = regexList[p];
    const re = item.re || item;
    re.lastIndex = 0;
    let m;
    let guard = 0;
    while ((m = re.exec(text)) !== null) {
      if (m[0].length === 0) {
        re.lastIndex += 1;
        if (re.lastIndex > text.length) break;
        continue;
      }
      spans.push({ start: m.index, end: m.index + m[0].length, priority: p, ...buildMeta(item) });
      guard += 1;
      if (guard >= maxMatches) break;
    }
  }
  return spans;
}

/**
 * Render a single log line with safe HTML escaping, highlighter rules, and search match spans.
 * Returns { html, wholeLineStyle }.
 */
export function renderLineSegments(text, compiledRules = [], compiledSearchTerms = []) {
  const safeText = String(text ?? '');
  if (!safeText) {
    return { html: '', wholeLineStyle: '' };
  }

  // Whole-line style applies from the first matching rule with wholeLine enabled.
  let wholeLineStyle = '';
  for (const rule of compiledRules) {
    if (!rule.wholeLine) continue;
    rule.re.lastIndex = 0;
    if (rule.re.test(safeText)) {
      const parts = [];
      if (rule.color) parts.push(`color:${rule.color}`);
      if (rule.background) parts.push(`background:${rule.background}`);
      if (rule.bold) parts.push('font-weight:600');
      wholeLineStyle = parts.join(';');
      break;
    }
  }

  // Build style spans for inline rules and search hits (search hits win highest layer).
  const inlineRules = compiledRules.filter((r) => !r.wholeLine);
  const syntaxSpans = collectMatches(safeText, inlineRules, (rule) => ({
    kind: 'syntax',
    color: rule.color,
    background: rule.background,
    bold: rule.bold,
  }));
  const searchSpans = collectMatches(safeText, compiledSearchTerms, () => ({
    kind: 'search',
  }));

  if (syntaxSpans.length === 0 && searchSpans.length === 0) {
    return { html: escapeHtml(safeText), wholeLineStyle };
  }

  // Per-character winner resolution capped at 4000 chars for guaranteed 60fps on giant minified lines.
  const limit = Math.min(safeText.length, 4000);
  const syntaxMap = new Array(limit).fill(null);
  // Apply lower-index rules with higher precedence (iterate back-to-front).
  for (let i = syntaxSpans.length - 1; i >= 0; i--) {
    const s = syntaxSpans[i];
    const end = Math.min(s.end, limit);
    for (let j = Math.max(0, s.start); j < end; j++) {
      syntaxMap[j] = s;
    }
  }

  const searchMask = new Uint8Array(limit);
  for (const s of searchSpans) {
    const end = Math.min(s.end, limit);
    for (let j = Math.max(0, s.start); j < end; j++) {
      searchMask[j] = 1;
    }
  }

  let html = '';
  let idx = 0;
  while (idx < limit) {
    const isHit = searchMask[idx] === 1;
    const syn = syntaxMap[idx];
    let end = idx + 1;
    while (end < limit && (searchMask[end] === 1) === isHit && syntaxMap[end] === syn) {
      end += 1;
    }
    const chunk = escapeHtml(safeText.slice(idx, end));
    if (isHit) {
      html += `<mark class="search-hit">${chunk}</mark>`;
    } else if (syn) {
      const styleParts = [];
      if (syn.color) styleParts.push(`color:${syn.color}`);
      if (syn.background) styleParts.push(`background:${syn.background}`);
      if (syn.bold) styleParts.push('font-weight:600');
      html += `<span style="${styleParts.join(';')}">${chunk}</span>`;
    } else {
      html += chunk;
    }
    idx = end;
  }

  if (safeText.length > limit) {
    html += escapeHtml(safeText.slice(limit));
  }

  return { html, wholeLineStyle };
}
