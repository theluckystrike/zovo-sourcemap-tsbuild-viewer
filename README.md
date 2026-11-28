# Source Map & TSBuild Viewer for VS Code

Inspect `.js.map`, `.mjs.map`, `.cjs.map`, `.css.map`, `.sourcemap` and `.tsbuildinfo` build artifacts locally with zero network calls. Runs 100% offline in Cursor, Windsurf, VSCodium, Trae, and VS Code.

Webpack, Vite, esbuild, Rollup, SWC and TypeScript emit source maps and incremental build info files as single-line JSON packed with Base64 VLQ mappings, full embedded `sourcesContent` buffers and file dependency graphs. This extension parses them statically in plain JavaScript without uploading production build artifacts to an online map explorer.

![Source Map & TSBuild Viewer showing embedded sources, VLQ stats, compiler options and findings](https://github.com/theluckystrike/zovo-sourcemap-tsbuild-viewer/raw/HEAD/images/screenshot.png)

## What it opens

- JavaScript and TypeScript Source Map v3 files (`*.js.map`, `*.mjs.map`, `*.cjs.map`, `*.sourcemap`).
- Stylesheet Source Map v3 files (`*.css.map`).
- TypeScript incremental compilation caches (`*.tsbuildinfo`).

## The free part

- Summary bar shows artifact format, source count, embedded `sourcesContent` bytes, VLQ segment count, compiler metadata and findings.
- Main table lists every mapped source file, dependency entry and build metadata item with byte size, share and risk status.
- Sources & Modules view isolates oversized embedded files, `node_modules` inclusions and missing `sourcesContent` entries.
- Build & VLQ Metadata view shows map version, generated target file, `sourceRoot`, `names` table size, TypeScript version and compiler flags.
- Findings view flags embedded secrets or API tokens in `sourcesContent`, leaked local workstation paths, `.env` or private key files bundled into maps, oversized inline source maps and stale incremental diagnostics.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps. Generate a Markdown bundle-size and security audit for one map or `.tsbuildinfo` file or a folder, compare two source maps or build caches in Markdown to spot added sources or size regressions, or export Markdown and CSV inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Raw `.js.map` and `.tsbuildinfo` files are multi-megabyte minified JSON blobs where VLQ strings and escaped source code hide accidental `.env` leaks, absolute developer paths and bloated third-party packages. Opening them in a local table viewer surfaces both bundle bloat and secret exposure immediately without leaving your editor.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-sourcemap-tsbuild-viewer/](https://vscode.zovo.one/extensions/zovo-sourcemap-tsbuild-viewer/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), check team licensing at [vscode.zovo.one/enterprise/](https://vscode.zovo.one/enterprise/), or view [Zovo Pro](https://vscode.zovo.one/pro/).

## Related Offline Zovo Tools

- [JS Bundle & Metafile Viewer](https://open-vsx.org/extension/zovo/zovo-bundle-stats-viewer)
- [JS CPU & Heap Profile Viewer](https://open-vsx.org/extension/zovo/zovo-js-cpuprofile-viewer)
- [ESLint & TSConfig Viewer](https://open-vsx.org/extension/zovo/zovo-eslint-tsconfig-viewer)
