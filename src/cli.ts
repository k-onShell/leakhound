#!/usr/bin/env node
import { readFile, writeFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { toSarif, toText } from './report.ts';
import { scanPath } from './scanner.ts';

const USAGE = `Usage: leakhound [path] [options]

  -f, --format <text|json|sarif>  Output format (default: text)
  -b, --baseline <file>           Hide findings recorded in this baseline
      --write-baseline <file>     Record current findings and exit 0
  -h, --help                      Show this help

Exit codes: 0 clean, 1 findings, 2 error`;

async function main(): Promise<number> {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      format: { type: 'string', short: 'f', default: 'text' },
      baseline: { type: 'string', short: 'b' },
      'write-baseline': { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  if (values.help) {
    console.log(USAGE);
    return 0;
  }
  if (!['text', 'json', 'sarif'].includes(values.format)) throw new Error(`unknown format: ${values.format}`);
  if (positionals.length > 1) throw new Error('only one path can be scanned at a time');

  const result = await scanPath(positionals[0] ?? '.');

  if (values['write-baseline']) {
    const fingerprints = [...new Set(result.findings.map((f) => f.fingerprint))].sort();
    await writeFile(values['write-baseline'], JSON.stringify({ version: 1, fingerprints }, null, 2) + '\n');
    console.error(`Recorded ${fingerprints.length} finding(s)`);
    return 0;
  }
  if (values.baseline) {
    const parsed = JSON.parse(await readFile(values.baseline, 'utf8')) as { fingerprints?: unknown };
    if (!Array.isArray(parsed.fingerprints)) throw new Error('baseline has no fingerprints array');
    const known = new Set<unknown>(parsed.fingerprints);
    result.findings = result.findings.filter((f) => !known.has(f.fingerprint));
  }

  if (values.format === 'json') console.log(JSON.stringify(result, null, 2));
  else console.log(values.format === 'sarif' ? toSarif(result) : toText(result));
  return result.findings.length > 0 ? 1 : 0;
}

try {
  process.exitCode = await main();
} catch (error) {
  console.error(`leakhound: ${(error as Error).message}`);
  process.exitCode = 2;
}
