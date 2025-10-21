export type ScanProfileId = 'fast-discovery' | 'service-detect' | 'os-detect' | 'vuln-scan' | 'exploit-scan';

export interface ScanProfile {
  id: ScanProfileId;
  name: string;
  description: string;
  arguments: string[];
  privileged?: boolean;
  maxTargets?: number;
}

export const SCAN_PROFILES: readonly ScanProfile[] = [
  {
    id: 'fast-discovery',
    name: 'Fast Discovery',
    description: 'Quick host discovery and top ports using aggressive timing for rapid feedback.',
    arguments: ['-T4', '-F', '--min-rate', '300'],
    maxTargets: 32
  },
  {
    id: 'service-detect',
    name: 'Service & Script Detection',
    description:
      'Detect open ports, running services, and default scripts for vulnerability enumeration.',
    arguments: ['-sV', '-sC', '-T4'],
    maxTargets: 8
  },
  {
    id: 'os-detect',
    name: 'OS Fingerprinting',
    description: 'Identify operating systems and versions for exposed hosts (requires privileges).',
    arguments: ['-O', '-T4', '--osscan-limit'],
    privileged: true,
    maxTargets: 4
  },
  {
    id: 'vuln-scan',
    name: 'Vulnerability Scan',
    description: 'Run NSE vulnerability detection scripts to identify known CVEs and security issues.',
    arguments: ['-sV', '-sC', '--script', 'vuln', '-T4'],
    maxTargets: 4
  },
  {
    id: 'exploit-scan',
    name: 'Exploit Detection',
    description: 'Run NSE exploit scripts to test for exploitable vulnerabilities (use with caution).',
    arguments: ['-sV', '-sC', '--script', 'exploit', '-T4'],
    maxTargets: 2
  }
] as const;

export interface ScanOptions {
  profileId: ScanProfileId;
  targets: string[];
  ports?: string;
  topPorts?: number;
  timingTemplate?: 'T0' | 'T1' | 'T2' | 'T3' | 'T4' | 'T5';
  treatHostsAsOnline?: boolean;
  aggressiveServiceDetection?: boolean;
  outputFormat?: 'xml';
}

export type ScanStatus = 'queued' | 'running' | 'succeeded' | 'failed';

export interface ScanRecord {
  id: string;
  profileId: ScanProfileId;
  targets: string[];
  options: Omit<ScanOptions, 'profileId' | 'targets'>;
  startedAt: Date;
  completedAt?: Date;
  command: string[];
  status: ScanStatus;
  exitCode?: number;
  stdout?: string;
  stderr?: string;
  error?: string;
}

export interface ScanResult extends ScanRecord {
  parsedOutput?: ParsedNmapRun;
  summary?: ScanSummary;
}
import type { ParsedNmapRun } from './nmap.js';

export interface ScanSummary {
  totalHosts: number;
  hostsUp: number;
  openPorts: Array<{
    address: string;
    port: number;
    protocol: string;
    serviceName?: string;
    product?: string;
    version?: string;
    scripts?: string[];
  }>;
  criticalFindings: string[];
  informationalFindings: string[];
}
