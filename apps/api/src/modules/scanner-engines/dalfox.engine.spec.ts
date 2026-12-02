import { writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DalfoxEngine } from './dalfox.engine';
import { ScopeViolation } from './pinned-http';
import type { ScopePolicy } from '../scope';

/** Policy de laboratorio local: 127.0.0.1, sin DNS real. */
const LAB_POLICY: ScopePolicy[] = [{ allowedHostPatterns: ['127.0.0.1'], allowPrivate: true }];

/**
 * Escribe un script Node que simula Dalfox: ignora todos los argumentos de scan y
 * escribe un reporte JSON fijo en la ruta que recibe via --output, igual que lo
 * haria el binario real. `dalfox version` imprime una linea con un numero de version.
 */
function writeFakeDalfox(report: unknown, versionLine = 'Dalfox v3.11.1'): string {
  const path = join(tmpdir(), `fake-dalfox-${Date.now()}-${Math.random().toString(36).slice(2)}.js`);
  const body = [
    "const a = process.argv.slice(2);",
    "if (a[0] === 'version') { console.log(" + JSON.stringify(versionLine) + "); process.exit(0); }",
    "const outIdx = a.indexOf('--output');",
    "const outPath = outIdx >= 0 ? a[outIdx + 1] : null;",
    `const report = ${JSON.stringify(JSON.stringify(report))};`,
    'if (outPath) require("node:fs").writeFileSync(outPath, report);',
    'process.exit(0);',
  ].join('\n');
  writeFileSync(path, body);
  return path;
}

describe('DalfoxEngine', () => {
  it('parses the JSON report and maps severity, cwe and PoC fields', async () => {
    const report = {
      findings: [
        {
          type: 'V',
          severity: 'High',
          cwe: 'CWE-79',
          data: 'http://127.0.0.1/?q=%3Csvg%20onload%3Dalert(1)%3E',
          param: 'q',
          payload: '<svg onload=alert(1)>',
          evidence: 'DOM verification successful for param q',
          inject_type: 'inHTML',
          location: 'Query',
          method: 'GET',
        },
      ],
      meta: { dalfox_version: '3.11.1', total_requests: 42, incomplete: false },
    };
    const script = writeFakeDalfox(report);
    const engine = new DalfoxEngine();
    const result = await engine.run(
      {
        scanId: 's1',
        targetUrl: 'http://127.0.0.1/?q=a',
        policies: LAB_POLICY,
        timeoutMs: 1000,
        intensity: 'low',
        binaryPath: process.execPath,
        binaryArgsPrefix: [script],
      },
      new AbortController().signal,
    );
    expect(result.engine).toBe('dalfox');
    expect(result.version).toBe('3.11.1');
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({
      ruleId: 'dalfox.inHTML',
      severity: 'high',
      cwe: 'CWE-79',
      parameter: 'q',
      endpoint: 'http://127.0.0.1/?q=%3Csvg%20onload%3Dalert(1)%3E',
    });
    expect(result.coverage.totalRequests).toBe(42);
  });

  it('returns no findings when the report has an empty findings array', async () => {
    const script = writeFakeDalfox({ findings: [], meta: { dalfox_version: '3.11.1', total_requests: 5 } });
    const engine = new DalfoxEngine();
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
    const engine = new DalfoxEngine();
    await expect(
      engine.run(
        { scanId: 's3', targetUrl: 'https://evil.test/', policies: LAB_POLICY, timeoutMs: 1000, intensity: 'low' },
        new AbortController().signal,
      ),
    ).rejects.toBeInstanceOf(ScopeViolation);
  });
});
