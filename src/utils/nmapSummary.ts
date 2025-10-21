import type { ParsedNmapRun } from '../types/nmap.js';
import type { ScanSummary } from '../types/scans.js';

interface FindingBuckets {
  critical: Set<string>;
  informational: Set<string>;
}

function isOpenState(state: string): boolean {
  return state === 'open' || state === 'open|filtered';
}

function collectFindingsFromScript(output: string, scriptId: string, buckets: FindingBuckets): void {
  const normalized = output.toLowerCase();
  if (normalized.includes('vulnerable') || normalized.includes('cve') || /cvss/i.test(output)) {
    buckets.critical.add(`${scriptId}: ${output.split('\n')[0]}`);
  } else if (normalized.trim().length > 0) {
    buckets.informational.add(`${scriptId}: ${output.split('\n')[0]}`);
  }
}

export function summarizeNmapRun(parsed: ParsedNmapRun): ScanSummary {
  const openPorts: ScanSummary['openPorts'] = [];
  const findings: FindingBuckets = {
    critical: new Set<string>(),
    informational: new Set<string>()
  };

  for (const host of parsed.hosts) {
    for (const port of host.ports) {
      if (!isOpenState(port.state)) {
        continue;
      }

      openPorts.push({
        address: host.address,
        port: port.portId,
        protocol: port.protocol,
        serviceName: port.service?.name,
        product: port.service?.product,
        version: port.service?.version,
        scripts: port.scripts?.map((script) => script.output) ?? []
      });

      for (const script of port.scripts ?? []) {
        collectFindingsFromScript(script.output, script.id, findings);
      }
    }

    for (const script of host.scripts ?? []) {
      collectFindingsFromScript(script.output, script.id, findings);
    }
  }

  const hostsUp = parsed.hosts.filter((host) => host.status === 'up').length;

  return {
    totalHosts: parsed.hosts.length,
    hostsUp,
    openPorts,
    criticalFindings: Array.from(findings.critical),
    informationalFindings: Array.from(findings.informational)
  };
}
