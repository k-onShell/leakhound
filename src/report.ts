import { rules } from './rules.ts';
import type { ScanResult } from './scanner.ts';

export function toText(result: ScanResult): string {
  const lines = result.findings.map(
    (f) => `${f.severity.toUpperCase().padEnd(8)} ${f.file}:${f.line}:${f.column}  ${f.description}  ${f.preview}`,
  );
  for (const s of result.skipped) lines.push(`SKIPPED  ${s.file}  ${s.reason}`);
  lines.push(`${result.findings.length} finding(s) in ${result.filesScanned} file(s)`);
  return lines.join('\n');
}

/** SARIF 2.1.0, the format GitHub code scanning ingests. */
export function toSarif(result: ScanResult): string {
  return JSON.stringify(
    {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'LeakHound',
              rules: rules.map((r) => ({ id: r.id, shortDescription: { text: r.description } })),
            },
          },
          results: result.findings.map((f) => ({
            ruleId: f.ruleId,
            level: f.severity === 'medium' ? 'warning' : 'error',
            message: { text: `${f.description} (${f.preview})` },
            partialFingerprints: { 'leakhound/v1': f.fingerprint },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: encodeURI(f.file) },
                  region: { startLine: f.line, startColumn: f.column },
                },
              },
            ],
          })),
        },
      ],
    },
    null,
    2,
  );
}
