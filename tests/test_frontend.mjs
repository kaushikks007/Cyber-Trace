import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

import {
  escapeHtml,
  compileRules,
  compileHighlightTerms,
  renderLineSegments,
} from '../frontend/highlight.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const frontendDir = path.resolve(__dirname, '..', 'frontend');

test('escapeHtml neutralizes HTML injection', () => {
  assert.equal(
    escapeHtml('<script>alert("x")</script>'),
    '&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;'
  );
});

test('renderLineSegments applies syntax rules and search hits safely', () => {
  const rules = compileRules([
    {
      id: 'err',
      name: 'Error',
      pattern: '\\bERROR\\b',
      case_sensitive: false,
      enabled: true,
      color: '#ff6b6b',
      background: '',
      bold: true,
      whole_line: false,
    },
  ]);
  const terms = compileHighlightTerms(['timeout'], false, false, false);
  const { html, wholeLineStyle } = renderLineSegments(
    '2026-12-29 ERROR <tag> upstream timeout',
    rules,
    terms
  );

  assert.equal(wholeLineStyle, '');
  assert.match(html, /color:#ff6b6b/);
  assert.match(html, /&lt;tag&gt;/);
  assert.match(html, /<mark class="search-hit">timeout<\/mark>/);
});

test('whole_line rule returns CSS style string', () => {
  const rules = compileRules([
    {
      id: 'fatal',
      name: 'Fatal',
      pattern: 'FATAL',
      case_sensitive: true,
      enabled: true,
      color: '#ffffff',
      background: '#991b1b',
      bold: true,
      whole_line: true,
    },
  ]);
  const out = renderLineSegments('FATAL crash', rules, []);
  assert.match(out.wholeLineStyle, /background:#991b1b/);
  assert.match(out.wholeLineStyle, /font-weight:600/);
});

test('frontend static assets exist and reference modules cleanly', async () => {
  const indexHtml = await readFile(path.join(frontendDir, 'index.html'), 'utf-8');
  const css = await readFile(path.join(frontendDir, 'styles.css'), 'utf-8');
  const apiJs = await readFile(path.join(frontendDir, 'api.js'), 'utf-8');
  const appJs = await readFile(path.join(frontendDir, 'app.js'), 'utf-8');

  assert.match(indexHtml, /type="module" src="\/app\.js"/);
  assert.match(indexHtml, /overview-canvas/);
  assert.match(indexHtml, /chat-drawer/);
  assert.match(indexHtml, /view-timeline/);
  assert.match(indexHtml, /view-evidence/);
  assert.match(indexHtml, /view-upload/);
  assert.match(indexHtml, /view-report/);
  assert.match(css, /--row-height:/);
  assert.match(css, /#FAF5EC/i);
  assert.match(css, /#52525B/i);
  assert.match(apiJs, /subscribeFileStream/);
  assert.match(apiJs, /askChatbot/);
  assert.match(apiJs, /analyzeForensics/);
  assert.match(apiJs, /uploadLogFile/);
  assert.match(apiJs, /getReportData/);
  assert.match(appJs, /renderMainView/);
  assert.match(appJs, /drawOverview/);
  assert.match(appJs, /sendChatQuestion/);
  assert.match(appJs, /renderEvidenceView/);
  assert.match(appJs, /renderUploadSlots/);
  assert.match(appJs, /renderReportView/);
});
