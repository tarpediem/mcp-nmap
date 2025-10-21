import { randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';

import {
  SCAN_PROFILES,
  type ScanOptions,
  type ScanProfile,
  type ScanProfileId,
  type ScanRecord,
  type ScanResult
} from '../types/scans.js';
import { parseNmapXml } from '../utils/nmapParser.js';
import { summarizeNmapRun } from '../utils/nmapSummary.js';
import { ScanRepository } from './scanRepository.js';

const DEFAULT_TIMEOUT_MS = 5 * 60 * 1000;

export interface ScanServiceOptions {
  nmapPath?: string;
  timeoutMs?: number;
  repository?: ScanRepository;
  databasePath?: string;
}

export class ScanService {
  private readonly nmapPath: string;
  private readonly timeoutMs: number;
  private readonly repository: ScanRepository;

  constructor(options: ScanServiceOptions = {}) {
    this.nmapPath = options.nmapPath ?? 'nmap';
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.repository =
      options.repository ?? new ScanRepository({ databasePath: options.databasePath });
  }

  dispose(): void {
    this.repository.close();
  }

  listProfiles(): readonly ScanProfile[] {
    return SCAN_PROFILES;
  }

  listScans(limit = 20): ScanRecord[] {
    return this.repository.listScans(limit).map((scan) => ({
      id: scan.id,
      profileId: scan.profileId,
      targets: scan.targets,
      options: scan.options,
      startedAt: scan.startedAt,
      completedAt: scan.completedAt,
      command: scan.command,
      status: scan.status,
      exitCode: scan.exitCode,
      stdout: scan.stdout,
      stderr: scan.stderr,
      error: scan.error
    }));
  }

  getScan(scanId: string): ScanResult | undefined {
    return this.repository.getScan(scanId);
  }

  async runScan(options: ScanOptions): Promise<ScanResult> {
    const profile = this.resolveProfile(options.profileId);
    const targets = this.validateTargets(options.targets, profile);
    const scanId = randomUUID();

    const command = this.buildNmapCommand(profile, options, targets);
    const startedAt = new Date();
    const baseRecord: ScanResult = {
      id: scanId,
      profileId: profile.id,
      targets,
      options: {
        ports: options.ports,
        topPorts: options.topPorts,
        timingTemplate: options.timingTemplate,
        treatHostsAsOnline: options.treatHostsAsOnline,
        aggressiveServiceDetection: options.aggressiveServiceDetection,
        outputFormat: options.outputFormat
      },
      startedAt,
      command,
      status: 'running'
    };

    this.repository.upsertScan(baseRecord);

    try {
      const execution = await this.executeNmap(command);
      const completedAt = new Date();

      const result: ScanResult = {
        ...baseRecord,
        completedAt,
        status: execution.exitCode === 0 ? 'succeeded' : 'failed',
        exitCode: execution.exitCode,
        stdout: execution.stdout,
        stderr: execution.stderr
      };

      if (execution.stdout?.trim()) {
        try {
          const parsed = await parseNmapXml(execution.stdout);
          result.parsedOutput = parsed;
          result.summary = summarizeNmapRun(parsed);
        } catch (parseError) {
          result.error = `Failed to parse Nmap output: ${(parseError as Error).message}`;
        }
      }

      this.repository.upsertScan(result);
      return result;
    } catch (error) {
      const failure: ScanResult = {
        ...baseRecord,
        completedAt: new Date(),
        status: 'failed',
        error: error instanceof Error ? error.message : String(error)
      };
      this.repository.upsertScan(failure);
      throw error;
    }
  }

  private resolveProfile(profileId: ScanProfileId): ScanProfile {
    const profile = SCAN_PROFILES.find((candidate) => candidate.id === profileId);
    if (!profile) {
      throw new Error(`Unsupported scan profile: ${profileId}`);
    }
    return profile;
  }

  private validateTargets(targets: string[], profile: ScanProfile): string[] {
    if (!targets || targets.length === 0) {
      throw new Error('At least one target is required');
    }

    if (profile.maxTargets && targets.length > profile.maxTargets) {
      throw new Error(
        `Profile ${profile.name} allows a maximum of ${profile.maxTargets} targets per scan`
      );
    }

    const sanitizedTargets: string[] = [];
    const targetPattern = /^[\w.\-:/]+$/;
    for (const target of targets) {
      if (!target || !targetPattern.test(target)) {
        throw new Error(`Invalid target value: ${target}`);
      }
      sanitizedTargets.push(target);
    }

    return sanitizedTargets;
  }

  private buildNmapCommand(
    profile: ScanProfile,
    options: ScanOptions,
    targets: string[]
  ): string[] {
    const args: string[] = [];
    const baseArgs = [...profile.arguments];

    if (options.timingTemplate) {
      const filtered = baseArgs.filter((arg) => !/^[-]T[0-5]$/.test(arg));
      filtered.push(`-${options.timingTemplate}`);
      args.push(...filtered);
    } else {
      args.push(...baseArgs);
    }

    if (options.treatHostsAsOnline) {
      args.push('-Pn');
    }

    if (options.aggressiveServiceDetection) {
      args.push('--version-all');
    }

    if (options.ports) {
      if (!/^[0-9,\-]+$/.test(options.ports)) {
        throw new Error('Ports must be a comma-separated list of numbers and ranges');
      }
      args.push('-p', options.ports);
    }

    if (typeof options.topPorts === 'number') {
      if (options.topPorts <= 0 || options.topPorts > 65535) {
        throw new Error('topPorts must be between 1 and 65535');
      }
      args.push('--top-ports', String(options.topPorts));
    }

    // Always emit XML to stdout to enable machine parsing.
    args.push('-oX', '-');

    args.push(...targets);
    return args;
  }

  private async executeNmap(
    args: string[]
  ): Promise<{ stdout: string; stderr: string; exitCode: number }> {
    const child = spawn(this.nmapPath, args, {
      stdio: ['ignore', 'pipe', 'pipe'],
      env: {
        ...process.env,
        LANG: 'C'
      }
    });

    let stdout = '';
    let stderr = '';

    child.stdout?.on('data', (chunk) => {
      stdout += chunk.toString();
    });
    child.stderr?.on('data', (chunk) => {
      stderr += chunk.toString();
    });

    const timeout = setTimeout(() => {
      child.kill('SIGKILL');
    }, this.timeoutMs);

    try {
      const exitCode = await new Promise<number>((resolve, reject) => {
        child.once('error', (error) => {
          reject(
            new Error(
              `Failed to execute Nmap: ${
                error instanceof Error ? error.message : String(error)
              }`
            )
          );
        });

        child.once('close', (code, signal) => {
          if (signal) {
            reject(new Error(`Nmap terminated due to signal: ${signal}`));
            return;
          }

          resolve(code ?? 1);
        });
      });

      return {
        stdout,
        stderr,
        exitCode
      };
    } finally {
      clearTimeout(timeout);
    }
  }
}
