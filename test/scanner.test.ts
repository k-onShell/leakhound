import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { entropy, redact, scanText } from '../src/scanner.ts';

// Fake secrets are assembled at run time so no scanner flags this repository.
const awsKey = ['AK', 'IA', 'Q3EGR7XKZ2LMNP5T'].join('');
const githubToken = ['gh', 'p_', 'a8Kd93jfLq02MzXpTrY6vBnW1sCe5HgU7iOo'].join('');
const dbUrl = ['postgres://app:', 'hunter2hunter', '@db/x'].join('');
const password = ['q9Zr!t7L', 'w2#Xv8Pk4m'].join('');

test('entropy of uniform and repeated text', () => {
  assert.equal(entropy('aaaa'), 0);
  assert.equal(entropy('abcd'), 2);
});

test('detects provider tokens with their position', () => {
  const [finding, ...rest] = scanText(`one\nkey = ${awsKey}`, 'a.env');
  assert.equal(rest.length, 0);
  assert.equal(finding?.ruleId, 'aws-access-key-id');
  assert.deepEqual([finding?.line, finding?.column], [2, 7]);
});

test('a specific rule wins over the generic rule', () => {
  const found = scanText(`token = "${githubToken}"`, 'a.ts');
  assert.deepEqual(found.map((f) => f.ruleId), ['github-token']);
});

test('detects URL credentials and generic secrets', () => {
  assert.equal(scanText(`db=${dbUrl}`, 'a')[0]?.ruleId, 'url-credentials');
  assert.equal(scanText(`password: "${password}"`, 'a')[0]?.ruleId, 'generic-secret');
});

test('ignores placeholders, low entropy and marked lines', () => {
  assert.equal(scanText('api_key = "your_api_key_goes_here"', 'a').length, 0);
  assert.equal(scanText('password = "aaaaaaaaaaaaaaaaaaaa"', 'a').length, 0);
  assert.equal(scanText(`${awsKey} // leakhound:ignore`, 'a').length, 0);
});

test('findings never contain the full secret', () => {
  assert.ok(!JSON.stringify(scanText(awsKey, 'a')).includes(awsKey));
  assert.equal(redact('short'), '****');
});

test('CLI: exit codes, baseline and SARIF', () => {
  const root = mkdtempSync(join(tmpdir(), 'leakhound-'));
  const cli = (...args: string[]) =>
    spawnSync(process.execPath, [join(import.meta.dirname, '../src/cli.ts'), ...args], { encoding: 'utf8' });
  try {
    const project = join(root, 'project');
    mkdirSync(join(project, 'node_modules'), { recursive: true });
    writeFileSync(join(project, 'app.env'), `KEY=${awsKey}\n`);
    writeFileSync(join(project, 'node_modules', 'x.js'), awsKey);

    const sarif = cli(project, '--format', 'sarif');
    assert.equal(sarif.status, 1, sarif.stderr);
    assert.equal(JSON.parse(sarif.stdout).runs[0].results.length, 1);

    const baseline = join(root, 'baseline.json');
    assert.equal(cli(project, '--write-baseline', baseline).status, 0);
    writeFileSync(join(project, 'app.env'), `\n\nKEY=${awsKey}\n`);
    assert.equal(cli(project, '--baseline', baseline).status, 0);
    assert.equal(cli(join(root, 'missing')).status, 2);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
