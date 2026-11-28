'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  parseSourceMapArtifact,
  countVlqMappings,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
} = require('../src/sourcemap');
const { SourceMapViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const SAMPLE_DIR = path.join(__dirname, '..', 'samples');

test('parses JS Source Map v3 sample with VLQ stats, sensitive file, secret and local path', () => {
  const buf = fs.readFileSync(path.join(SAMPLE_DIR, 'app.bundle.js.map'));
  const parsed = parseSourceMapArtifact(buf, 'app.bundle.js.map');
  assert.equal(parsed.meta.format, 'JS/TS Source Map v3');
  assert.equal(parsed.meta.sourcesCount, 4);
  assert.ok(parsed.meta.vlqSegments >= 10);
  assert.ok(parsed.findings.some((f) => f.rule === 'SENSITIVE_FILE_IN_MAP' && f.severity === 'error'));
  assert.ok(parsed.findings.some((f) => f.rule === 'SECRET_IN_SOURCES_CONTENT' && f.severity === 'error'));
  assert.ok(parsed.findings.some((f) => f.rule === 'LOCAL_PATH_LEAK' && f.severity === 'warning'));
});

test('parses TypeScript .tsbuildinfo sample with compiler options and cached diagnostics', () => {
  const buf = fs.readFileSync(path.join(SAMPLE_DIR, 'tsconfig.tsbuildinfo'));
  const parsed = parseSourceMapArtifact(buf, 'tsconfig.tsbuildinfo');
  assert.equal(parsed.meta.format, 'TypeScript BuildInfo');
  assert.equal(parsed.meta.sourcesCount, 3);
  assert.ok(parsed.findings.some((f) => f.rule === 'INLINE_SOURCES_ENABLED' && f.severity === 'warning'));
  assert.ok(parsed.findings.some((f) => f.rule === 'STRICT_MODE_DISABLED' && f.severity === 'warning'));
  assert.ok(parsed.findings.some((f) => f.rule === 'STORED_TS_DIAGNOSTICS' && f.severity === 'error'));
  assert.ok(parsed.findings.some((f) => f.rule === 'LOCAL_PATH_LEAK' && f.severity === 'warning'));
});

test('counts VLQ lines and segments accurately', () => {
  const res = countVlqMappings('AAAA,CAAC;AACA;');
  assert.equal(res.generatedLines, 3);
  assert.equal(res.segments, 3);
});

test('view model filters by text, kind and findings and returns detail', () => {
  const buf = fs.readFileSync(path.join(SAMPLE_DIR, 'app.bundle.js.map'));
  const parsed = parseSourceMapArtifact(buf, 'app.bundle.js.map');
  const vm = new SourceMapViewModel(parsed, 'app.bundle.js.map', buf.length);
  assert.equal(vm.count(), parsed.rows.length);
  assert.ok(vm.setFilter({ kind: 'findings' }) >= 2);
  assert.ok(vm.setFilter({ text: 'lodash' }) >= 1);
  const d = vm.detail(parsed.rows[0].index);
  assert.ok(d && d.attrs && d.raw);
});

test('builds audit, diff and CSV/Markdown inventories', () => {
  const a = parseSourceMapArtifact(fs.readFileSync(path.join(SAMPLE_DIR, 'app.bundle.js.map')), 'app.bundle.js.map');
  const b = parseSourceMapArtifact(fs.readFileSync(path.join(SAMPLE_DIR, 'tsconfig.tsbuildinfo')), 'tsconfig.tsbuildinfo');
  const audit = buildAuditMarkdown([{ fileName: 'app.bundle.js.map', parsed: a }]);
  const diff = buildDiffMarkdown('app.bundle.js.map', a, 'tsconfig.tsbuildinfo', b);
  const invMd = buildInventoryMarkdown(a, 'app.bundle.js.map');
  const invCsv = buildInventoryCsv(a);
  assert.ok(audit.includes('# Source Map & TSBuild Audit'));
  assert.ok(diff.includes('# Source Map & TSBuild Diff'));
  assert.ok(invMd.includes('lodash-es'));
  assert.ok(invCsv.startsWith('index,line,name,scope,kind,badge,value,risk,security'));
});

test('editorHtml enforces strict CSP with nonce', () => {
  const html = editorHtml({ cspSource: 'vscode-webview://x', script: 's.js', styleUri: 's.css', title: 'app.bundle.js.map', nonce: 'abc123' });
  assert.ok(html.includes(csp('vscode-webview://x', 'abc123')));
  assert.ok(html.includes('nonce="abc123"'));
});
