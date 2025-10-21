import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { afterEach, describe, expect, test, vi } from 'vitest';

import { ScanService } from '../src/services/scanService.js';

const FIXTURE_PATH = path.resolve('test/fixtures/sample-nmap.xml');

afterEach(() => {
  vi.restoreAllMocks();
});

describe('ScanService', () => {
  test('runScan executes curated command and parses result', async () => {
    const service = new ScanService({ nmapPath: '/usr/bin/nmap', databasePath: ':memory:' });
    const fixtureOutput = readFileSync(FIXTURE_PATH, 'utf8');

    const spy = vi
      .spyOn(service as unknown as { executeNmap(args: string[]): Promise<{ stdout: string; stderr: string; exitCode: number }>; }, 'executeNmap')
      .mockResolvedValue({
        stdout: fixtureOutput,
        stderr: '',
        exitCode: 0
      });

    const result = await service.runScan({
      profileId: 'service-detect',
      targets: ['192.168.1.10'],
      treatHostsAsOnline: true
    });

    expect(spy).toHaveBeenCalledTimes(1);
    const callArgs = spy.mock.calls[0][0];
    expect(callArgs).toContain('-sV');
    expect(callArgs).toContain('-sC');
    expect(callArgs).toContain('-Pn');
    expect(callArgs).toContain('-oX');
    expect(callArgs.at(-1)).toBe('192.168.1.10');

    expect(result.status).toBe('succeeded');
    expect(result.summary?.openPorts.length).toBe(2);
    expect(result.summary?.criticalFindings[0]).toContain('http-vuln-cve2014-0160');
  });

  test('persists scans between service instances', async () => {
    const tempDir = mkdtempSync(path.join(os.tmpdir(), 'mcp-nmap-'));
    const dbPath = path.join(tempDir, 'scans.sqlite3');

    let serviceA: ScanService | undefined;
    let serviceB: ScanService | undefined;

    try {
      serviceA = new ScanService({ nmapPath: '/usr/bin/nmap', databasePath: dbPath });
      vi.spyOn(serviceA as unknown as { executeNmap(args: string[]): Promise<{ stdout: string; stderr: string; exitCode: number }>; }, 'executeNmap').mockResolvedValue({
        stdout: readFileSync(FIXTURE_PATH, 'utf8'),
        stderr: '',
        exitCode: 0
      });

      const result = await serviceA.runScan({
        profileId: 'fast-discovery',
        targets: ['192.168.1.10']
      });

      serviceB = new ScanService({ databasePath: dbPath });
      const persisted = serviceB.getScan(result.id);

      expect(persisted?.status).toBe('succeeded');
      expect(persisted?.summary?.openPorts.length).toBe(2);

      const history = serviceB.listScans();
      expect(history.some((scan) => scan.id === result.id)).toBe(true);
    } finally {
      serviceA?.dispose();
      serviceB?.dispose();
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test('rejects invalid targets', async () => {
    const service = new ScanService({ databasePath: ':memory:' });
    await expect(
      service.runScan({
        profileId: 'fast-discovery',
        targets: ['192.168.1.1;rm -rf /']
      })
    ).rejects.toThrow(/invalid target/i);
  });
});
