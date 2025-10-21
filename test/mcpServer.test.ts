import { describe, expect, test, vi } from 'vitest';

import { createMcpScanServer } from '../src/mcp/server.js';
import type { ScanService } from '../src/services/scanService.js';
import { SCAN_PROFILES, type ScanRecord, type ScanResult } from '../src/types/scans.js';

describe('MCP server tools', () => {
  test('tools produce structured responses', async () => {
    const sampleScan: ScanResult = {
      id: 'scan-123',
      profileId: 'fast-discovery',
      targets: ['192.168.1.10'],
      options: {},
      startedAt: new Date('2024-01-01T00:00:00Z'),
      completedAt: new Date('2024-01-01T00:05:00Z'),
      command: ['nmap', '-F', '-T4', '-oX', '-', '192.168.1.10'],
      status: 'succeeded',
      exitCode: 0,
      stdout: '<nmaprun></nmaprun>',
      stderr: '',
      summary: {
        totalHosts: 1,
        hostsUp: 1,
        openPorts: [
          {
            address: '192.168.1.10',
            port: 22,
            protocol: 'tcp',
            serviceName: 'ssh'
          }
        ],
        criticalFindings: ['CVE-2024-9999'],
        informationalFindings: []
      }
    };

    const historyRecord: ScanRecord = {
      id: sampleScan.id,
      profileId: sampleScan.profileId,
      targets: sampleScan.targets,
      options: sampleScan.options,
      startedAt: sampleScan.startedAt,
      completedAt: sampleScan.completedAt,
      command: sampleScan.command,
      status: sampleScan.status,
      exitCode: sampleScan.exitCode,
      stdout: sampleScan.stdout,
      stderr: sampleScan.stderr,
      error: undefined
    };

    const service = {
      listProfiles: () => SCAN_PROFILES,
      listScans: vi.fn().mockReturnValue([historyRecord]),
      getScan: vi.fn().mockReturnValue(sampleScan),
      runScan: vi.fn().mockResolvedValue(sampleScan)
    } as unknown as ScanService;

    const { server } = createMcpScanServer({ service });
    const tools = (server as unknown as { _registeredTools: Record<string, { callback: Function }> })._registeredTools;

    const listProfilesResult = await tools['nmap.list_profiles'].callback();
    expect(listProfilesResult.structuredContent.profiles).toHaveLength(SCAN_PROFILES.length);

    const listScansResult = await tools['nmap.list_scans'].callback();
    expect(listScansResult.structuredContent.scans[0].id).toBe('scan-123');

    const getScanResult = await tools['nmap.get_scan_result'].callback({ scanId: 'scan-123' });
    expect(getScanResult.structuredContent.scan.summary.criticalFindings[0]).toContain('CVE-2024-9999');

    const runScanResult = await tools['nmap.run_scan'].callback({
      profileId: 'fast-discovery',
      targets: ['192.168.1.10']
    });
    expect(runScanResult.structuredContent.scan.summary.openPorts[0].port).toBe(22);
    expect(service.runScan).toHaveBeenCalledWith({
      profileId: 'fast-discovery',
      targets: ['192.168.1.10']
    });
  });
});
