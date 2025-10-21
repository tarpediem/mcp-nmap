import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, test } from 'vitest';

import { parseNmapXml } from '../src/utils/nmapParser.js';
import { summarizeNmapRun } from '../src/utils/nmapSummary.js';

const FIXTURE_PATH = path.resolve('test/fixtures/sample-nmap.xml');

describe('parseNmapXml', () => {
  test('parses host, ports, and scripts from Nmap XML output', async () => {
    const xml = readFileSync(FIXTURE_PATH, 'utf8');
    const parsed = await parseNmapXml(xml);

    expect(parsed.scanner).toBe('nmap');
    expect(parsed.version).toBe('7.94');
    expect(parsed.hosts).toHaveLength(1);

    const host = parsed.hosts[0];
    expect(host.address).toBe('192.168.1.10');
    expect(host.hostname).toBe('example-host');
    expect(host.status).toBe('up');
    expect(host.ports).toHaveLength(3);

    const sshPort = host.ports.find((port) => port.portId === 22);
    expect(sshPort?.service?.name).toBe('ssh');
    expect(sshPort?.service?.product).toBe('OpenSSH');
    expect(sshPort?.scripts?.[0]?.id).toBe('ssh-hostkey');

    const httpPort = host.ports.find((port) => port.portId === 80);
    expect(httpPort?.scripts?.[0]?.id).toBe('http-vuln-cve2014-0160');
    expect(httpPort?.scripts?.[0]?.output).toContain('VULNERABLE');
  });
});

describe('summarizeNmapRun', () => {
  test('produces high-level findings from parsed output', async () => {
    const xml = readFileSync(FIXTURE_PATH, 'utf8');
    const parsed = await parseNmapXml(xml);
    const summary = summarizeNmapRun(parsed);

    expect(summary.totalHosts).toBe(1);
    expect(summary.hostsUp).toBe(1);
    expect(summary.openPorts).toHaveLength(2);

    const openPortIds = summary.openPorts.map((port) => port.port);
    expect(openPortIds).toEqual(expect.arrayContaining([22, 80]));

    expect(summary.criticalFindings.length).toBeGreaterThanOrEqual(1);
    expect(summary.criticalFindings[0]).toContain('http-vuln-cve2014-0160');
  });
});
