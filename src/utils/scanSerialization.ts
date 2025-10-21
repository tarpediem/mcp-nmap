import type { ParsedNmapRun } from '../types/nmap.js';
import type { ScanRecord, ScanResult } from '../types/scans.js';

export interface SerializedScanRecord {
  id: string;
  profileId: string;
  targets: string[];
  options: ScanRecord['options'];
  startedAt: string;
  completedAt?: string;
  command: string[];
  status: ScanRecord['status'];
  exitCode?: number;
  error?: string;
}

export interface SerializedScanResult extends SerializedScanRecord {
  stdout?: string;
  stderr?: string;
  parsedOutput?: ParsedNmapRun;
  summary?: ScanResult['summary'];
}

export function serializeScanRecord(scan: ScanRecord): SerializedScanRecord {
  return {
    id: scan.id,
    profileId: scan.profileId,
    targets: scan.targets,
    options: scan.options,
    startedAt: scan.startedAt.toISOString(),
    completedAt: scan.completedAt?.toISOString(),
    command: scan.command,
    status: scan.status,
    exitCode: scan.exitCode,
    error: scan.error
  };
}

export function serializeScanResult(scan: ScanResult): SerializedScanResult {
  return {
    ...serializeScanRecord(scan),
    stdout: scan.stdout,
    stderr: scan.stderr,
    parsedOutput: scan.parsedOutput,
    summary: scan.summary
  };
}
