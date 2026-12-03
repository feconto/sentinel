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

/**
 * Salida real capturada de una corrida de sqlmap 1.10.12.5#dev contra DVWA
 * (vulnerabilities/sqli/?id=1&Submit=Submit, autenticado, security=low):
 * un solo "Parameter:" con VARIOS bloques Type/Title/Payload, uno por tecnica.
 */
const REAL_VULNERABLE_OUTPUT = `
        ___
       __H__
 ___ ___[)]_____ ___ ___  {1.10.12.5#dev}
|_ -| . [(]     | .'| . |
|___|_  [,]_|_|_|__,|  _|
      |_|V...       |_|   https://sqlmap.org

[*] starting @ 20:21:16 /2026-12-03/

sqlmap identified the following injection point(s) with a total of 182 HTTP(s) requests:
---
Parameter: id (GET)
    Type: boolean-based blind
    Title: OR boolean-based blind - WHERE or HAVING clause (NOT - MySQL comment)
    Payload: id=1' OR NOT 8214=8214#&Submit=Submit

    Type: error-based
    Title: MySQL >= 5.1 AND error-based - WHERE, HAVING, ORDER BY or GROUP BY clause (EXTRACTVALUE)
    Payload: id=1' AND EXTRACTVALUE(6527,CONCAT(0x5c,0x7176786a71,(SELECT (ELT(6527=6527,1))),0x71787a7871))-- teOI&Submit=Submit

    Type: time-based blind
    Title: MySQL >= 5.0.12 AND time-based blind (query SLEEP)
    Payload: id=1' AND (SELECT 2245 FROM (SELECT(!SLEEP(5)))aHSB)-- nnYr&Submit=Submit

    Type: UNION query
    Title: MySQL UNION query (NULL) - 2 columns
    Payload: id=1' UNION ALL SELECT CONCAT(0x7176786a71,0x626650667a62437069624a536e7842565771426d48757a4e7147636e6c6672586478536a6d45496f,0x71787a7871),NULL#&Submit=Submit
---

[*] ending @ 20:21:33 /2026-12-03/
`;

describe('SqlmapEngine', () => {
  it('parses all technique blocks under one Parameter and maps severity, cwe and payload', async () => {
    const script = writeFakeSqlmap(REAL_VULNERABLE_OUTPUT);
    const engine = new SqlmapEngine();
    const result = await engine.run(
      {
        scanId: 's1',
        targetUrl: 'http://127.0.0.1/vulnerabilities/sqli/?id=1&Submit=Submit',
        policies: LAB_POLICY,
        timeoutMs: 1000,
        intensity: 'low',
        binaryPath: process.execPath,
        binaryArgsPrefix: [script],
      },
      new AbortController().signal,
    );
    expect(result.engine).toBe('sqlmap');
    expect(result.version).toBe('1.10.12.5#dev');
    expect(result.findings).toHaveLength(4);
    expect(result.findings[0]).toMatchObject({
      ruleId: 'sqlmap.boolean-based-blind',
      severity: 'high',
      cwe: 'CWE-89',
      parameter: 'id',
    });
    expect(result.findings[1]).toMatchObject({ ruleId: 'sqlmap.error-based', severity: 'critical' });
    expect(result.findings[2]).toMatchObject({ ruleId: 'sqlmap.time-based-blind', severity: 'high' });
    expect(result.findings[3]).toMatchObject({ ruleId: 'sqlmap.union-query', severity: 'critical' });
  });

  it('returns no findings when sqlmap reports nothing vulnerable', async () => {
    const script = writeFakeSqlmap('{1.10.12.5#dev}\n[*] all tested parameters do not appear to be injectable\n');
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
