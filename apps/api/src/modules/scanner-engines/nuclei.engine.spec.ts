import { writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { NucleiEngine } from './nuclei.engine';
import { ScopeViolation } from './pinned-http';
import type { ScopePolicy } from '../scope';

/**
 * Policy de laboratorio local: 127.0.0.1, sin DNS real. allowPrivate=true es
 * intencional aqui porque la prueba corre 100% local; en produccion el target
 * real pasa por las politicas de scope normales (allowPrivate=false).
 */
const LAB_POLICY: ScopePolicy[] = [{ allowedHostPatterns: ['127.0.0.1'], allowPrivate: true }];

/**
 * Escribe un script Node que simula la salida de Nuclei, sin depender del
 * binario real ni de la red. `node` se invoca explicitamente via
 * `binaryArgsPrefix` porque `spawn()` no interpreta shebangs de forma
 * portable (en particular en Windows).
 */
function writeFakeNuclei(jsonlLines: string[], versionLine = 'Nuclei Engine Version: v3.11.1'): string {
  const path = join(tmpdir(), `fake-nuclei-${Date.now()}-${Math.random().toString(36).slice(2)}.js`);
  const body = [
    "const a = process.argv.slice(2);",
    "if (a.includes('-version')) { console.log(" + JSON.stringify(versionLine) + "); process.exit(0); }",
    ...jsonlLines.map((l) => `console.log(${JSON.stringify(l)});`),
    'process.exit(0);',
  ].join('\n');
  writeFileSync(path, body);
  return path;
}

describe('NucleiEngine', () => {
  it('parses JSONL findings and maps severity, cwe and extracted results', async () => {
    const line = JSON.stringify({
      'template-id': 'exposed-panel',
      info: { name: 'Exposed admin panel', severity: 'high', description: 'desc', classification: { 'cwe-id': ['CWE-200'] } },
      'matched-at': 'http://127.0.0.1/admin',
      type: 'http',
      'extracted-results': ['secret-token-abc'],
    });
    const script = writeFakeNuclei([line]);
    const engine = new NucleiEngine();
    const result = await engine.run(
      {
        scanId: 's',
        targetUrl: 'http://127.0.0.1/',
        policies: LAB_POLICY,
        timeoutMs: 1000,
        intensity: 'low',
        binaryPath: process.execPath,
        binaryArgsPrefix: [script],
      },
      new AbortController().signal,
    );
    expect(result.engine).toBe('nuclei');
    expect(result.version).toBe('v3.11.1');
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({
      ruleId: 'nuclei.exposed-panel',
      severity: 'high',
      cwe: 'CWE-200',
      endpoint: 'http://127.0.0.1/admin',
    });
    expect(result.findings[0].evidence.extracted).toEqual(['secret-token-abc']);
  });

  it('ignores malformed JSON lines instead of throwing', async () => {
    const script = writeFakeNuclei([
      'not json',
      JSON.stringify({ 'template-id': 'x', info: { name: 'n', severity: 'low' }, 'matched-at': 'http://127.0.0.1/x' }),
    ]);
    const engine = new NucleiEngine();
    const result = await engine.run(
      {
        scanId: 's',
        targetUrl: 'http://127.0.0.1/',
        policies: LAB_POLICY,
        timeoutMs: 1000,
        intensity: 'low',
        binaryPath: process.execPath,
        binaryArgsPrefix: [script],
      },
      new AbortController().signal,
    );
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].ruleId).toBe('nuclei.x');
  });

  it('rejects an out-of-scope target before ever spawning the binary', async () => {
    const engine = new NucleiEngine();
    await expect(
      engine.run(
        {
          scanId: 's',
          targetUrl: 'https://evil.test/',
          policies: LAB_POLICY,
          timeoutMs: 1000,
          intensity: 'low',
        },
        new AbortController().signal,
      ),
    ).rejects.toBeInstanceOf(ScopeViolation);
  });
});
