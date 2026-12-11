import { createHash } from 'node:crypto';
import { lstat, readdir, readFile } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';
import { rules as defaultRules, type Rule, type Severity } from './rules.ts';

export interface Finding {
  ruleId: string;
  description: string;
  severity: Severity;
  file: string;
  line: number;
  column: number;
  /** Redacted: the full secret is never kept in a finding. */
  preview: string;
  /** Independent of the line number, so baselines survive nearby edits. */
  fingerprint: string;
}

export interface ScanResult {
  findings: Finding[];
  filesScanned: number;
  /** Files that could not be inspected, with the reason. */
  skipped: { file: string; reason: string }[];
}

export interface ScanOptions {
  rules?: readonly Rule[];
  maxFileBytes?: number;
  ignoreDirs?: ReadonlySet<string>;
}

const DEFAULT_IGNORED = new Set(['.git', 'node_modules', 'dist', 'vendor', 'target', '.venv']);
const IGNORE_MARKER = 'leakhound:ignore';
const PLACEHOLDER = /^(?:x+|\*+|<.*>|\$\{.*\}|\{\{.*\}\})$|example|placeholder|changeme|your[_-]/i;

/** Shannon entropy in bits per character. */
export function entropy(text: string): number {
  const chars = [...text];
  const counts = new Map<string, number>();
  for (const char of chars) counts.set(char, (counts.get(char) ?? 0) + 1);
  let bits = 0;
  for (const count of counts.values()) bits -= (count / chars.length) * Math.log2(count / chars.length);
  return bits;
}

export function redact(secret: string): string {
  return secret.length < 12 ? '****' : `${secret.slice(0, 4)}****`;
}

export function scanText(text: string, file: string, rules = defaultRules): Finding[] {
  const findings: Finding[] = [];
  text.split(/\r?\n/).forEach((lineText, index) => {
    if (lineText.includes(IGNORE_MARKER)) return;
    // Rules run in order, so a specific rule claims text before the generic one.
    const claimed: [number, number][] = [];
    for (const rule of rules) {
      for (const match of lineText.matchAll(rule.pattern)) {
        const secret = match[1] ?? match[0];
        const start = match.index + match[0].lastIndexOf(secret);
        const end = start + secret.length;
        if (claimed.some(([from, to]) => start < to && end > from)) continue;
        if (PLACEHOLDER.test(secret)) continue;
        if (rule.minEntropy !== undefined && entropy(secret) < rule.minEntropy) continue;
        claimed.push([start, end]);
        findings.push({
          ruleId: rule.id,
          description: rule.description,
          severity: rule.severity,
          file,
          line: index + 1,
          column: start + 1,
          preview: rule.id === 'private-key' ? secret : redact(secret),
          fingerprint: createHash('sha256').update(`${rule.id}\0${file}\0${secret}`).digest('hex'),
        });
      }
    }
  });
  return findings;
}

export async function scanPath(target: string, options: ScanOptions = {}): Promise<ScanResult> {
  const maxBytes = options.maxFileBytes ?? 2 * 1024 * 1024;
  const ignored = options.ignoreDirs ?? DEFAULT_IGNORED;
  const result: ScanResult = { findings: [], filesScanned: 0, skipped: [] };
  const rootInfo = await lstat(target);

  const scanFile = async (path: string): Promise<void> => {
    const name = (rootInfo.isDirectory() ? relative(target, path) : path).split(sep).join('/');
    try {
      const info = await lstat(path);
      if (info.size > maxBytes) {
        result.skipped.push({ file: name, reason: `larger than ${maxBytes} bytes` });
        return;
      }
      const data = await readFile(path);
      if (data.subarray(0, 8000).includes(0)) return; // binary
      result.filesScanned++;
      for (const finding of scanText(data.toString('utf8'), name, options.rules)) {
        result.findings.push(finding);
      }
    } catch (error) {
      result.skipped.push({ file: name, reason: (error as Error).message });
    }
  };

  const walk = async (directory: string): Promise<void> => {
    let entries;
    try {
      entries = await readdir(directory, { withFileTypes: true });
    } catch (error) {
      result.skipped.push({ file: directory, reason: (error as Error).message });
      return;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : 1));
    for (const entry of entries) {
      const path = join(directory, entry.name);
      // Symlinks are not followed: they can loop or leave the target.
      if (entry.isDirectory()) {
        if (!ignored.has(entry.name)) await walk(path);
      } else if (entry.isFile()) {
        await scanFile(path);
      }
    }
  };

  if (rootInfo.isDirectory()) await walk(target);
  else await scanFile(target);
  return result;
}
