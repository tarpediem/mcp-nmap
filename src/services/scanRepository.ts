import fs from 'node:fs';
import path from 'node:path';

import Database from 'better-sqlite3';

import type { ParsedNmapRun } from '../types/nmap.js';
import type { ScanRecord, ScanResult, ScanSummary } from '../types/scans.js';

export interface ScanRepositoryOptions {
  databasePath?: string;
}

interface ScanRow {
  id: string;
  profileId: string;
  targets: string;
  options: string;
  startedAt: string;
  completedAt: string | null;
  command: string;
  status: string;
  exitCode: number | null;
  stdout: string | null;
  stderr: string | null;
  error: string | null;
  parsedOutput: string | null;
  summary: string | null;
}

const DEFAULT_DB_PATH = path.resolve(process.cwd(), 'data', 'scans.sqlite3');

function ensureDirectoryExists(filePath: string): void {
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
}

function serializeJSON(value: unknown): string | null {
  if (value === undefined || value === null) {
    return null;
  }
  return JSON.stringify(value);
}

function parseJSON<T>(value: string | null): T | undefined {
  if (!value) {
    return undefined;
  }
  try {
    return JSON.parse(value) as T;
  } catch {
    return undefined;
  }
}

function mapRowToScanResult(row: ScanRow): ScanResult {
  const options = parseJSON<ScanRecord['options']>(row.options) ?? {};
  const command = parseJSON<string[]>(row.command) ?? [];
  const parsedOutput = parseJSON<ParsedNmapRun>(row.parsedOutput);
  const summary = parseJSON<ScanSummary>(row.summary);

  return {
    id: row.id,
    profileId: row.profileId as ScanRecord['profileId'],
    targets: parseJSON<string[]>(row.targets) ?? [],
    options,
    startedAt: new Date(row.startedAt),
    completedAt: row.completedAt ? new Date(row.completedAt) : undefined,
    command,
    status: row.status as ScanRecord['status'],
    exitCode: row.exitCode ?? undefined,
    stdout: row.stdout ?? undefined,
    stderr: row.stderr ?? undefined,
    error: row.error ?? undefined,
    parsedOutput,
    summary
  };
}

function mapScanResultToParams(scan: ScanResult): Omit<ScanRow, 'targets' | 'options' | 'command'> & {
  targets: string;
  options: string;
  command: string;
} {
  return {
    id: scan.id,
    profileId: scan.profileId,
    targets: JSON.stringify(scan.targets),
    options: JSON.stringify(scan.options ?? {}),
    startedAt: scan.startedAt.toISOString(),
    completedAt: scan.completedAt ? scan.completedAt.toISOString() : null,
    command: JSON.stringify(scan.command),
    status: scan.status,
    exitCode: scan.exitCode ?? null,
    stdout: scan.stdout ?? null,
    stderr: scan.stderr ?? null,
    error: scan.error ?? null,
    parsedOutput: serializeJSON(scan.parsedOutput),
    summary: serializeJSON(scan.summary)
  };
}

export class ScanRepository {
  private readonly db: Database.Database;

  constructor(options: ScanRepositoryOptions = {}) {
    const databasePath = options.databasePath ?? DEFAULT_DB_PATH;
    if (databasePath !== ':memory:') {
      ensureDirectoryExists(databasePath);
    }

    this.db = new Database(databasePath);
    this.initialize();
  }

  private initialize(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS scans (
        id TEXT PRIMARY KEY,
        profileId TEXT NOT NULL,
        targets TEXT NOT NULL,
        options TEXT NOT NULL,
        startedAt TEXT NOT NULL,
        completedAt TEXT,
        command TEXT NOT NULL,
        status TEXT NOT NULL,
        exitCode INTEGER,
        stdout TEXT,
        stderr TEXT,
        error TEXT,
        parsedOutput TEXT,
        summary TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_scans_started_at ON scans(startedAt DESC);
    `);
  }

  upsertScan(scan: ScanResult): void {
    const params = mapScanResultToParams(scan);
    const stmt = this.db.prepare(`
      INSERT INTO scans (
        id, profileId, targets, options, startedAt, completedAt,
        command, status, exitCode, stdout, stderr, error, parsedOutput, summary
      ) VALUES (
        @id, @profileId, @targets, @options, @startedAt, @completedAt,
        @command, @status, @exitCode, @stdout, @stderr, @error, @parsedOutput, @summary
      )
      ON CONFLICT(id) DO UPDATE SET
        profileId = excluded.profileId,
        targets = excluded.targets,
        options = excluded.options,
        startedAt = excluded.startedAt,
        completedAt = excluded.completedAt,
        command = excluded.command,
        status = excluded.status,
        exitCode = excluded.exitCode,
        stdout = excluded.stdout,
        stderr = excluded.stderr,
        error = excluded.error,
        parsedOutput = excluded.parsedOutput,
        summary = excluded.summary
    `);
    stmt.run(params);
  }

  getScan(scanId: string): ScanResult | undefined {
    const stmt = this.db.prepare('SELECT * FROM scans WHERE id = ?');
    const row = stmt.get(scanId) as ScanRow | undefined;
    if (!row) {
      return undefined;
    }
    return mapRowToScanResult(row);
  }

  listScans(limit = 20): ScanResult[] {
    const stmt = this.db.prepare(
      'SELECT * FROM scans ORDER BY startedAt DESC LIMIT ?'
    );
    const rows = stmt.all(limit) as ScanRow[];
    return rows.map((row) => mapRowToScanResult(row));
  }

  close(): void {
    this.db.close();
  }
}
