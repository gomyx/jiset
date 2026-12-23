#!/usr/bin/env node
// jiset: audit AI tool config files for leaked secrets.
import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { basename, join, relative, resolve } from "node:path";
import { parseArgs } from "node:util";

const NAMES = /^(\.mcp\.json|mcp(_config)?\.json|claude_desktop_config\.json|settings(\.local)?\.json|CLAUDE(\.local)?\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.windsurfrules|copilot-instructions\.md|\.aider\.conf\.yml|config\.toml)$/;
const AI_DIRS = /(^|\/)\.(claude|cursor|codex|gemini|continue|windsurf)(\/|$)/;
const RULES = [
  ["anthropic-key", /sk-ant-[A-Za-z0-9_-]{20,}/g],
  ["openai-key", /sk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{32,}/g],
  ["github-token", /\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_\w{50,})/g],
  ["aws-access-key", /\bAKIA[0-9A-Z]{16}\b/g],
  ["google-api-key", /\bAIza[0-9A-Za-z_-]{35}/g],
  ["slack-token", /\bxox[abprs]-[A-Za-z0-9-]{10,}/g],
  ["private-key", /-----BEGIN [A-Z ]*PRIVATE KEY-----/g],
  ["url-password", /\b[a-z][a-z0-9+]*:\/\/[^\s:/@"']+:([^\s@/"'$<{]{3,})@/g],
  ["bearer-header", /\bBearer\s+([A-Za-z0-9._~+/-]{20,})/g],
  ["assigned-secret", /(?:api[_-]?key|token|secret|passw(?:or)?d)["']?\s*[:=]\s*["']?([A-Za-z0-9_\-./+]{12,})/gi],
];

export const redact = (s) => `${s.slice(0, 4)}...(${s.length} chars)`;

export function scanText(text) {
  const found = [];
  text.split("\n").forEach((line, i) => {
    const taken = [];
    for (const [rule, pattern] of RULES) {
      for (const m of line.matchAll(pattern)) {
        const value = m[1] ?? m[0];
        const start = m.index + m[0].indexOf(value);
        if (taken.some(([a, b]) => start < b && start + value.length > a)) continue;
        taken.push([start, start + value.length]);
        found.push({ line: i + 1, rule, preview: rule === "private-key" ? "key block" : redact(value) });
      }
    }
  });
  return found;
}

export function* configFiles(root, rel = "") {
  for (const entry of readdirSync(join(root, rel), { withFileTypes: true })) {
    const path = rel ? `${rel}/${entry.name}` : entry.name;
    if (entry.isDirectory()) {
      if (!/^(node_modules|\.git|Library|\.venv)$/.test(entry.name)) {
        try { yield* configFiles(root, path); } catch (err) { console.error(`aiaudit: skipped ${path}: ${err.code}`); }
      }
    } else if (entry.isFile()) {
      const inside = AI_DIRS.test(`${basename(resolve(root))}/${path}`);
      const generic = /^(settings(\.local)?\.json|config\.toml)$/.test(entry.name);
      if ((NAMES.test(entry.name) && (!generic || inside)) || (inside && /\.(json|toml|ya?ml|md)$/.test(entry.name))) yield path;
    }
  }
}

function main() {
  const { values, positionals } = parseArgs({ allowPositionals: true, options: { json: { type: "boolean" } } });
  const targets = positionals.length ? positionals : ["."];
  const findings = [];
  let scanned = 0;
  for (const target of targets) {
    const stat = lstatSync(target);
    const files = stat.isDirectory() ? [...configFiles(target)].map((p) => join(target, p)) : [target];
    for (const file of files) {
      const info = lstatSync(file);
      if (info.size > 2_000_000) { console.error(`aiaudit: skipped large file ${file}`); continue; }
      scanned++;
      const open = process.platform !== "win32" && (info.mode & 0o044) !== 0;
      for (const f of scanText(readFileSync(file, "utf8"))) {
        findings.push({ file: stat.isDirectory() ? relative(target, file) : file, ...f, othersCanRead: open });
      }
    }
  }
  if (values.json) console.log(JSON.stringify(findings, null, 2));
  else {
    for (const f of findings) console.log(`${f.file}:${f.line}  ${f.rule}  ${f.preview}${f.othersCanRead ? "  [readable by other users]" : ""}`);
    console.log(`${findings.length} finding(s) in ${scanned} config file(s)`);
  }
  process.exitCode = findings.length ? 1 : 0;
}

try { main(); } catch (err) { console.error(`aiaudit: ${err.message}`); process.exitCode = 2; }
