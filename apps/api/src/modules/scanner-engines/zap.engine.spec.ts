import { writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ZapEngine } from './zap.engine';
import { ScopeViolation } from './pinned-http';
import type { ScopePolicy } from '../scope';

/** Policy de laboratorio local: 127.0.0.1, sin DNS real. */
const LAB_POLICY: ScopePolicy[] = [{ allowedHostPatterns: ['127.0.0.1'], allowPrivate: true }];

/**
 * Escribe un script Node que simula zap-baseline.py: ignora los argumentos de scan
 * y escribe un reporte JSON fijo en la ruta recibida via -J, igual que el script real.
 */
function writeFakeZap(report: unknown): string {
  const path = join(tmpdir(), `fake-zap-${Date.now()}-${Math.random().toString(36).slice(2)}.js`);
  const body = [
    "const a = process.argv.slice(2);",
    "const outIdx = a.indexOf('-J');",
    "const outPath = outIdx >= 0 ? a[outIdx + 1] : null;",
    `const report = ${JSON.stringify(JSON.stringify(report))};`,
    'if (outPath) require("node:fs").writeFileSync(outPath, report);',
    'process.exit(0);', // zap-baseline.py normalmente sale 0/1/2 sin ser un error real
  ].join('\n');
  writeFileSync(path, body);
  return path;
}

describe('ZapEngine', () => {
  it('parses the JSON report and maps riskcode to severity, cwe and instance fields', async () => {
    const report = {
      '@version': '2.16.1',
      site: [
        {
          '@name': 'http://127.0.0.1',
          alerts: [
            {
              pluginid: '40012',
              alert: 'Cross Site Scripting (Reflected)',
              name: 'Cross Site Scripting (Reflected)',
              riskcode: '3',
              confidence: '2',
              riskdesc: 'High (Medium)',
              desc: '<p>Cross-site Scripting (XSS) is an attack technique.</p>',
              solution: '<p>Use a vetted library or framework.</p>',
              cweid: '79',
              wascid: '8',
              instances: [
                { uri: 'http://127.0.0.1/search?q=%3Cscript%3E', method: 'GET', param: 'q', attack: '<script>alert(1)</script>', evidence: '<script>alert(1)</script>' },
              ],
              count: '1',
            },
          ],
        },
      ],
    };
    const script = writeFakeZap(report);
    const engine = new ZapEngine();
    const result = await engine.run(
      {
        scanId: 's1',
        targetUrl: 'http://127.0.0.1/',
        policies: LAB_POLICY,
        timeoutMs: 1000,
        intensity: 'low',
        scriptPath: process.execPath,
        binaryArgsPrefix: [script],
      },
      new AbortController().signal,
    );
    expect(result.engine).toBe('zap');
    expect(result.version).toBe('2.16.1');
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({
      ruleId: 'zap.40012',
      severity: 'high',
      cwe: 'CWE-79',
      parameter: 'q',
      endpoint: 'http://127.0.0.1/search?q=%3Cscript%3E',
    });
    expect(result.findings[0].description).not.toContain('<p>');
    expect(result.findings[0].remediation).not.toContain('<p>');
  });

  it('returns no findings when the report has no sites or alerts', async () => {
    const script = writeFakeZap({ '@version': '2.16.1', site: [] });
    const engine = new ZapEngine();
    const result = await engine.run(
      {
        scanId: 's2',
        targetUrl: 'http://127.0.0.1/',
        policies: LAB_POLICY,
        timeoutMs: 1000,
        intensity: 'low',
        scriptPath: process.execPath,
        binaryArgsPrefix: [script],
      },
      new AbortController().signal,
    );
    expect(result.findings).toHaveLength(0);
  });

  it('uses zap-full-scan.py only for high/aggressive intensity', async () => {
    const engine = new ZapEngine();
    // No se invoca un binario real aqui: solo se verifica el coverage.script elegido
    // via un shim que registra sus propios argv y responde con reporte vacio.
    const script = writeFakeZap({ '@version': '2.16.1', site: [] });
    const resultLow = await engine.run(
      { scanId: 's3', targetUrl: 'http://127.0.0.1/', policies: LAB_POLICY, timeoutMs: 1000, intensity: 'low', scriptPath: process.execPath, binaryArgsPrefix: [script] },
      new AbortController().signal,
    );
    expect(resultLow.coverage.script).toBe('zap-baseline.py');

    const resultHigh = await engine.run(
      { scanId: 's4', targetUrl: 'http://127.0.0.1/', policies: LAB_POLICY, timeoutMs: 1000, intensity: 'high', scriptPath: process.execPath, binaryArgsPrefix: [script] },
      new AbortController().signal,
    );
    expect(resultHigh.coverage.script).toBe('zap-full-scan.py');
  });

  it('rejects an out-of-scope target before ever spawning the script', async () => {
    const engine = new ZapEngine();
    await expect(
      engine.run(
        { scanId: 's5', targetUrl: 'https://evil.test/', policies: LAB_POLICY, timeoutMs: 1000, intensity: 'low' },
        new AbortController().signal,
      ),
    ).rejects.toBeInstanceOf(ScopeViolation);
  });
});
