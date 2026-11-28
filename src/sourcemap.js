'use strict';
// Offline parser and auditor for JS/TS/CSS Source Map v3 (.map, .sourcemap) and TypeScript .tsbuildinfo files.

const SECRET_RE = /(sk_live_[A-Za-z0-9]{12,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|postgres(?:ql)?:\/\/[^:\s]+:[^@\s]+@|Bearer\s+[A-Za-z0-9._-]{20,}|(?:api[_-]?key|client[_-]?secret|auth[_-]?token|db[_-]?password)\s*[:=]\s*['"][^'"]{8,}['"])/i;
const LOCAL_PATH_RE = /(?:\/Users\/[A-Za-z0-9._-]+\/|\/home\/[A-Za-z0-9._-]+\/|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+\\)/;
const SENSITIVE_FILE_RE = /(?:^|\/)(\.env(?:\.[A-Za-z0-9_-]+)?|id_rsa|secrets?\.(?:json|ts|js|ya?ml)|credentials?\.(?:json|ts|js)|\.npmrc)$/i;

function fmtBytes(n) {
  const v = Number(n) || 0;
  if (v >= 1048576) return `${(v / 1048576).toFixed(2)} MB`;
  if (v >= 1024) return `${(v / 1024).toFixed(1)} KB`;
  return `${v} B`;
}

function redactSnippet(text) {
  if (!text) return '';
  return String(text)
    .replace(/(sk_live_[A-Za-z0-9]{4})[A-Za-z0-9]+/gi, '$1***')
    .replace(/(ghp_[A-Za-z0-9]{4})[A-Za-z0-9]+/gi, '$1***')
    .replace(/(AKIA[0-9A-Z]{4})[0-9A-Z]+/g, '$1***')
    .slice(0, 600);
}

function countVlqMappings(mappingsStr) {
  if (typeof mappingsStr !== 'string' || !mappingsStr) {
    return { generatedLines: 0, segments: 0 };
  }
  const lines = mappingsStr.split(';');
  let segments = 0;
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (!line) continue;
    let count = 1;
    for (let j = 0; j < line.length; j += 1) {
      if (line.charCodeAt(j) === 44) count += 1; // ','
    }
    segments += count;
  }
  return { generatedLines: lines.length, segments };
}

function parseSourceMapV3(json, fileName) {
  const sources = Array.isArray(json.sources) ? json.sources : [];
  const contents = Array.isArray(json.sourcesContent) ? json.sourcesContent : [];
  const names = Array.isArray(json.names) ? json.names : [];
  const vlq = countVlqMappings(json.mappings);
  const isCss = /\.css\.map$/i.test(fileName) || /\.css$/i.test(String(json.file || ''));
  const format = isCss ? 'CSS Source Map v3' : 'JS/TS Source Map v3';

  let totalContentBytes = 0;
  let nodeModulesBytes = 0;
  let missingContentCount = 0;
  const sourceEntries = sources.map((srcPath, idx) => {
    const content = typeof contents[idx] === 'string' ? contents[idx] : null;
    const bytes = content != null ? Buffer.byteLength(content, 'utf8') : 0;
    totalContentBytes += bytes;
    const isNodeMod = /(?:^|\/)node_modules\//.test(String(srcPath));
    if (isNodeMod) nodeModulesBytes += bytes;
    if (content == null) missingContentCount += 1;
    return { idx, srcPath: String(srcPath), content, bytes, isNodeMod };
  });

  const rows = [];
  const hotspots = [];
  const runtime = [];
  const findings = [];
  let rowIndex = 0;

  function addFinding(rule, severity, scope, message, targetRow) {
    const f = { rule, severity, scope, message };
    findings.push(f);
    if (targetRow) {
      targetRow.findings.push(f);
      if (severity === 'error') targetRow.errorCount += 1;
      else targetRow.warningCount += 1;
      targetRow.risk = targetRow.errorCount > 0 ? 'error' : (targetRow.warningCount > 0 ? 'warning' : 'ok');
      targetRow.security = targetRow.errorCount > 0
        ? `${targetRow.errorCount} err${targetRow.warningCount ? `, ${targetRow.warningCount} warn` : ''}`
        : (targetRow.warningCount > 0 ? `${targetRow.warningCount} warn` : 'clean');
    }
  }

  for (const entry of sourceEntries) {
    const share = totalContentBytes > 0 ? (entry.bytes / totalContentBytes) * 100 : 0;
    const shareStr = `${share.toFixed(1)}%`;
    const scope = entry.isNodeMod ? 'node_modules' : 'app-source';
    const row = {
      index: rowIndex,
      line: entry.idx + 1,
      name: entry.srcPath,
      scope,
      kind: 'hotspot',
      badge: entry.isNodeMod ? 'VENDOR' : 'SOURCE',
      value: `${fmtBytes(entry.bytes)} (${shareStr})`,
      security: 'clean',
      risk: 'ok',
      errorCount: 0,
      warningCount: 0,
      findings: [],
      attrs: {
        sourceIndex: entry.idx,
        sourcePath: entry.srcPath,
        embeddedBytes: entry.bytes,
        sharePct: shareStr,
        hasSourcesContent: entry.content != null ? 'yes' : 'no',
        vendorModule: entry.isNodeMod ? 'yes' : 'no',
      },
      raw: entry.content != null ? redactSnippet(entry.content) : '(sourcesContent omitted)',
    };

    if (SENSITIVE_FILE_RE.test(entry.srcPath)) {
      addFinding('SENSITIVE_FILE_IN_MAP', 'error', entry.srcPath, `Sensitive file "${entry.srcPath}" is referenced in the source map.`, row);
    }
    if (entry.content && SECRET_RE.test(entry.content)) {
      addFinding('SECRET_IN_SOURCES_CONTENT', 'error', entry.srcPath, `Potential secret or credential literal detected inside embedded sourcesContent for "${entry.srcPath}".`, row);
    }
    if (LOCAL_PATH_RE.test(entry.srcPath) || (entry.content && LOCAL_PATH_RE.test(entry.content))) {
      addFinding('LOCAL_PATH_LEAK', 'warning', entry.srcPath, `Absolute workstation path leaked in source path or embedded content for "${entry.srcPath}".`, row);
    }
    if (entry.bytes >= 100 * 1024 || (entry.isNodeMod && share >= 45 && entry.bytes >= 4096)) {
      addFinding('OVERSIZED_EMBEDDED_SOURCE', 'warning', entry.srcPath, `Embedded source "${entry.srcPath}" contributes ${fmtBytes(entry.bytes)} (${shareStr}) to sourcesContent.`, row);
    }

    rows.push(row);
    hotspots.push({
      index: rowIndex,
      name: entry.srcPath,
      scope,
      selfSize: fmtBytes(entry.bytes),
      sharePct: shareStr,
      risk: row.risk,
      bytes: entry.bytes,
    });
    rowIndex += 1;
  }

  const metaEntries = [
    ['version', String(json.version != null ? json.version : 'unknown'), 'spec'],
    ['generated_file', String(json.file || '(unspecified)'), 'output'],
    ['source_root', String(json.sourceRoot || '(none)'), 'paths'],
    ['sources_count', String(sources.length), 'sources'],
    ['embedded_sources_bytes', fmtBytes(totalContentBytes), 'size'],
    ['node_modules_bytes', fmtBytes(nodeModulesBytes), 'vendor'],
    ['names_table_count', String(names.length), 'symbols'],
    ['vlq_generated_lines', String(vlq.generatedLines), 'vlq'],
    ['vlq_segments', String(vlq.segments), 'vlq'],
  ];

  for (const [key, val, scope] of metaEntries) {
    const row = {
      index: rowIndex,
      line: rowIndex + 1,
      name: key,
      scope,
      kind: 'runtime',
      badge: 'META',
      value: val,
      security: 'clean',
      risk: 'ok',
      errorCount: 0,
      warningCount: 0,
      findings: [],
      attrs: { field: key, value: val, category: scope },
      raw: JSON.stringify({ [key]: val }, null, 2),
    };
    if (key === 'sources_count' && missingContentCount > 0 && contents.length > 0) {
      addFinding('MISSING_SOURCES_CONTENT', 'warning', 'sourcesContent', `${missingContentCount} of ${sources.length} source entries are missing embedded sourcesContent.`, row);
    }
    if (key === 'vlq_segments' && vlq.segments === 0 && sources.length > 0) {
      addFinding('EMPTY_VLQ_MAPPINGS', 'warning', 'mappings', 'Source map lists sources but has 0 VLQ mapping segments.', row);
    }
    rows.push(row);
    runtime.push({ index: rowIndex, badge: 'META', name: key, scope, value: val });
    rowIndex += 1;
  }

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    meta: {
      format,
      duration: `${sources.length} sources · ${fmtBytes(totalContentBytes)} embedded`,
      version: json.version || 3,
      generatedFile: json.file || '',
      sourcesCount: sources.length,
      totalContentBytes,
      vlqSegments: vlq.segments,
      namesCount: names.length,
    },
    totalLines: sources.length + metaEntries.length,
    rows,
    hotspots,
    runtime,
    findings,
    stats: {
      rowCount: rows.length,
      hotspotCount: hotspots.length,
      runtimeCount: runtime.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function parseTsBuildInfo(json) {
  const prog = json.program || {};
  const fileNames = Array.isArray(prog.fileNames) ? prog.fileNames : [];
  const fileInfos = prog.fileInfos && typeof prog.fileInfos === 'object' ? prog.fileInfos : {};
  const options = prog.options && typeof prog.options === 'object' ? prog.options : {};
  const semanticDiagnostics = Array.isArray(prog.semanticDiagnosticsPerFile) ? prog.semanticDiagnosticsPerFile : [];
  const tsVersion = String(json.version || 'unknown');

  const rows = [];
  const hotspots = [];
  const runtime = [];
  const findings = [];
  let rowIndex = 0;

  function addFinding(rule, severity, scope, message, targetRow) {
    const f = { rule, severity, scope, message };
    findings.push(f);
    if (targetRow) {
      targetRow.findings.push(f);
      if (severity === 'error') targetRow.errorCount += 1;
      else targetRow.warningCount += 1;
      targetRow.risk = targetRow.errorCount > 0 ? 'error' : (targetRow.warningCount > 0 ? 'warning' : 'ok');
      targetRow.security = targetRow.errorCount > 0
        ? `${targetRow.errorCount} err${targetRow.warningCount ? `, ${targetRow.warningCount} warn` : ''}`
        : (targetRow.warningCount > 0 ? `${targetRow.warningCount} warn` : 'clean');
    }
  }

  fileNames.forEach((fname, idx) => {
    const info = fileInfos[String(idx + 1)] || fileInfos[fname] || {};
    const versionHash = typeof info === 'string' ? info : String(info.version || 'n/a');
    const affectsGlobal = typeof info === 'object' && !!info.affectsGlobalScope;
    const isVendor = /node_modules/.test(String(fname));
    const scope = isVendor ? 'node_modules' : 'ts-program';
    const row = {
      index: rowIndex,
      line: idx + 1,
      name: String(fname),
      scope,
      kind: 'hotspot',
      badge: affectsGlobal ? 'GLOBAL' : (isVendor ? 'LIB' : 'TSFILE'),
      value: `hash ${versionHash.slice(0, 12)}`,
      security: 'clean',
      risk: 'ok',
      errorCount: 0,
      warningCount: 0,
      findings: [],
      attrs: {
        fileIndex: idx + 1,
        filePath: String(fname),
        versionHash,
        affectsGlobalScope: affectsGlobal ? 'yes' : 'no',
      },
      raw: JSON.stringify({ fileName: fname, fileInfo: info }, null, 2),
    };
    if (LOCAL_PATH_RE.test(String(fname))) {
      addFinding('LOCAL_PATH_LEAK', 'warning', String(fname), `Absolute workstation path stored in .tsbuildinfo program file list: "${fname}".`, row);
    }
    if (SENSITIVE_FILE_RE.test(String(fname))) {
      addFinding('SENSITIVE_FILE_IN_MAP', 'error', String(fname), `Sensitive file "${fname}" is tracked in .tsbuildinfo.`, row);
    }
    rows.push(row);
    hotspots.push({
      index: rowIndex,
      name: String(fname),
      scope,
      selfSize: affectsGlobal ? 'global-scope' : 'module',
      sharePct: `${fileNames.length ? (100 / fileNames.length).toFixed(1) : '0.0'}%`,
      risk: row.risk,
      bytes: versionHash.length,
    });
    rowIndex += 1;
  });

  const optEntries = [
    ['typescript_version', tsVersion, 'compiler'],
    ['tracked_files', String(fileNames.length), 'graph'],
    ['semantic_diagnostic_entries', String(semanticDiagnostics.length), 'diagnostics'],
    ...Object.entries(options).map(([k, v]) => [`option.${k}`, JSON.stringify(v), 'compilerOptions']),
  ];

  for (const [key, val, scope] of optEntries) {
    const row = {
      index: rowIndex,
      line: rowIndex + 1,
      name: key,
      scope,
      kind: 'runtime',
      badge: 'TSOPT',
      value: val,
      security: 'clean',
      risk: 'ok',
      errorCount: 0,
      warningCount: 0,
      findings: [],
      attrs: { option: key, value: val, category: scope },
      raw: JSON.stringify({ [key]: val }, null, 2),
    };
    if (key === 'option.inlineSources' && val === 'true') {
      addFinding('INLINE_SOURCES_ENABLED', 'warning', 'compilerOptions', 'inlineSources is enabled in tsconfig; production maps will embed full TypeScript source code.', row);
    }
    if (key === 'option.strict' && val === 'false') {
      addFinding('STRICT_MODE_DISABLED', 'warning', 'compilerOptions', 'TypeScript strict mode is disabled in this incremental build.', row);
    }
    if (key === 'semantic_diagnostic_entries' && semanticDiagnostics.some((d) => Array.isArray(d))) {
      addFinding('STORED_TS_DIAGNOSTICS', 'error', 'diagnostics', 'Cached TypeScript semantic diagnostics are present in .tsbuildinfo.', row);
    }
    rows.push(row);
    runtime.push({ index: rowIndex, badge: 'TSOPT', name: key, scope, value: val });
    rowIndex += 1;
  }

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    meta: {
      format: 'TypeScript BuildInfo',
      duration: `TS ${tsVersion} · ${fileNames.length} files`,
      version: tsVersion,
      sourcesCount: fileNames.length,
      totalContentBytes: 0,
      vlqSegments: 0,
      namesCount: Object.keys(options).length,
    },
    totalLines: fileNames.length + optEntries.length,
    rows,
    hotspots,
    runtime,
    findings,
    stats: {
      rowCount: rows.length,
      hotspotCount: hotspots.length,
      runtimeCount: runtime.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function parseSourceMapArtifact(input, fileName = 'artifact.js.map') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  let json;
  try {
    json = JSON.parse(text);
  } catch (e) {
    throw new Error(`Invalid JSON in ${fileName}: ${e.message}`);
  }
  if (!json || typeof json !== 'object') {
    throw new Error(`Expected a JSON object in ${fileName}.`);
  }
  if (/\.tsbuildinfo$/i.test(fileName) || (json.program && typeof json.program === 'object' && !Array.isArray(json.sources))) {
    return parseTsBuildInfo(json, fileName);
  }
  if (Array.isArray(json.sources) || typeof json.mappings === 'string') {
    return parseSourceMapV3(json, fileName);
  }
  throw new Error(`${fileName} does not look like a Source Map v3 (.map) or TypeScript .tsbuildinfo file.`);
}

function buildAuditMarkdown(entries) {
  const lines = ['# Source Map & TSBuild Audit', ''];
  for (const { fileName, parsed } of entries) {
    lines.push(`## ${fileName}`);
    lines.push(`- Format: ${parsed.meta.format}`);
    lines.push(`- Summary: ${parsed.meta.duration}`);
    lines.push(`- Findings: ${parsed.stats.findingErrors} errors, ${parsed.stats.findingWarnings} warnings`);
    lines.push('');
    if (parsed.findings.length) {
      lines.push('| Severity | Rule | Scope | Message |');
      lines.push('| --- | --- | --- | --- |');
      for (const f of parsed.findings) {
        lines.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | ${f.scope} | ${f.message.replace(/\|/g, '\\|')} |`);
      }
      lines.push('');
    } else {
      lines.push('No issues flagged.');
      lines.push('');
    }
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const leftMap = new Map(left.hotspots.map((h) => [h.name, h]));
  const rightMap = new Map(right.hotspots.map((h) => [h.name, h]));
  const added = [...rightMap.keys()].filter((k) => !leftMap.has(k));
  const removed = [...leftMap.keys()].filter((k) => !rightMap.has(k));
  const lines = [
    '# Source Map & TSBuild Diff',
    '',
    `- Baseline: **${leftName}** (${left.meta.format}, ${left.meta.sourcesCount} entries, ${fmtBytes(left.meta.totalContentBytes)})`,
    `- Target: **${rightName}** (${right.meta.format}, ${right.meta.sourcesCount} entries, ${fmtBytes(right.meta.totalContentBytes)})`,
    `- Embedded bytes delta: ${right.meta.totalContentBytes - left.meta.totalContentBytes >= 0 ? '+' : ''}${fmtBytes(Math.abs(right.meta.totalContentBytes - left.meta.totalContentBytes))}`,
    `- Findings delta: errors ${left.stats.findingErrors} -> ${right.stats.findingErrors}, warnings ${left.stats.findingWarnings} -> ${right.stats.findingWarnings}`,
    '',
    `## Added Sources (${added.length})`,
    ...(added.length ? added.map((a) => `- \`${a}\``) : ['- None']),
    '',
    `## Removed Sources (${removed.length})`,
    ...(removed.length ? removed.map((r) => `- \`${r}\``) : ['- None']),
    '',
  ];
  return lines.join('\n');
}

function buildInventoryMarkdown(parsed, fileName) {
  const lines = [
    `# Source Map Inventory: ${fileName}`,
    '',
    `- Format: ${parsed.meta.format}`,
    `- Summary: ${parsed.meta.duration}`,
    `- Rows: ${parsed.stats.rowCount}`,
    '',
    '| # | Badge | Name | Scope | Value | Status |',
    '| --- | --- | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    lines.push(`| ${r.line} | ${r.badge} | \`${r.name}\` | ${r.scope} | ${r.value} | ${r.security} |`);
  }
  lines.push('');
  return lines.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const header = 'index,line,name,scope,kind,badge,value,risk,security';
  const rows = parsed.rows.map((r) => [
    r.index, r.line, r.name, r.scope, r.kind, r.badge, r.value, r.risk, r.security,
  ].map(csvCell).join(','));
  return [header, ...rows].join('\n') + '\n';
}

module.exports = {
  parseSourceMapArtifact,
  countVlqMappings,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
};
