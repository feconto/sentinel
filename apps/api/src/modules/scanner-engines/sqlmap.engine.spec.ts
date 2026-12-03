import { writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SqlmapEngine } from './sqlmap.engine';
import { ScopeViolation } from './pinned-http';
import type { ScopePolicy } from '../scope';

/** Policy de laboratorio local: 127.0.0.1, sin DNS real. */
const LAB_POLICY: ScopePolicy[] = [{ allowedHostPatterns: ['127.0.0.1'], allowPrivate: true }];

/** Escribe un script Node que imprime stdout fijo, simulando sqlmap, sin red ni Python. */
function writeFakeSqlmap(stdout: string): string {
  const path = join(tmpdir(), `fake-sqlmap-${Date.now()}-${Math.random().toString(36).slice(2)}.js`);
  writeFileSync(path, `process.stdout.write(${JSON.stringify(stdout)});\nprocess.exit(0);`);
  return path;
}

const VULNERABLE_OUTPUT = `
        ___
       __H__
 ___ ___[.]_____ ___ ___  {1.8.3#stable}
sqlmap/1.8.3 - automatic SQL injection and database takeover tool

[*] starting scan

Parameter: id (GET)
    Type: boolean-based blind
    Title: OR boolean-based blind - WHERE or HAVING clause (Generic comment)
    Payload: id=1 AND 1=1

Parameter: id (GET)
    Type: error-based
    Title: MySQL error-based - comment
    Payload: id=1 AND (SELECT 1 FROM(SELECT COUNT(*))x)

[*] shutting down
`;

describe('SqlmapEngine', () => {
  it('parses vulnerable parameter blocks and maps severity, cwe and payload', async () => {
    const script = writeFakeSqlmap(VULNERABLE_OUTPUT);
    const engine = new SqlmapEngine();
    const result = await engine.run(
      {
        scanId: 's1',
        targetUrl: 'http://127.0.0.1/?id=1',
        policies: LAB_POLICY,
        timeoutMs: 1000,
        intensity: 'low',
        binaryPath: process.execPath,
        binaryArgsPrefix: [script],
      },
      new AbortController().signal,
    );
    expect(result.engine).toBe('sqlmap');
    expect(result.version).toBe('1.8.3');
    expect(result.findings).toHaveLength(2);
    expect(result.findings[0]).toMatchObject({
      ruleId: 'sqlmap.boolean-based-blind',
      severity: 'high',
      cwe: 'CWE-89',
      parameter: 'id',
    });
    expect(result.findings[1]).toMatchObject({
      ruleId: 'sqlmap.error-based',
      severity: 'critical',
      cwe: 'CWE-89',
    });
  });

  it('returns no findings when sqlmap reports nothing vulnerable', async () => {
    const script = writeFakeSqlmap('sqlmap/1.8.3\n[*] all tested parameters do not appear to be injectable\n');
    const engine = new SqlmapEngine();
    const result = await engine.run(
      {
        scanId: 's2',
        targetUrl: 'http://127.0.0.1/',
        policies: LAB_POLICY,
        timeoutMs: 1000,
        intensity: 'low',
        binaryPath: process.execPath,
        binaryArgsPrefix: [script],
      },
      new AbortController().signal,
    );
    expect(result.findings).toHaveLength(0);
  });

  it('rejects an out-of-scope target before ever spawning the binary', async () => {
    const engine = new SqlmapEngine();
    await expect(
      engine.run(
        { scanId: 's3', targetUrl: 'https://evil.test/', policies: LAB_POLICY, timeoutMs: 1000, intensity: 'low' },
        new AbortController().signal,
      ),
    ).rejects.toBeInstanceOf(ScopeViolation);
  });
});
