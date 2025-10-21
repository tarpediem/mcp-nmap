import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import type { Implementation } from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod';

import { ScanService } from '../services/scanService.js';
import { SCAN_PROFILES, type ScanOptions, type ScanProfileId } from '../types/scans.js';
import { serializeScanRecord, serializeScanResult } from '../utils/scanSerialization.js';

const profileIdEnum = z.enum(
  SCAN_PROFILES.map((profile) => profile.id) as [ScanProfileId, ...ScanProfileId[]]
);

const targetRegex = /^[\w.\-:/]+$/;

function sanitizeTargets(targets: string[]): string[] {
  for (const target of targets) {
    if (!targetRegex.test(target)) {
      throw new Error(`Target contains unsupported characters: ${target}`);
    }
  }
  return targets;
}

function buildRunScanSchema() {
  return {
    profileId: profileIdEnum.describe('Predefined scan profile identifier'),
    targets: z
      .array(z.string().min(1).max(255).regex(targetRegex, 'Only hostnames, IPs, CIDR, or ports'))
      .min(1)
      .max(64)
      .describe('List of target hosts/IPs/subnets the user owns'),
    ports: z
      .string()
      .regex(/^[0-9,\-]+$/, 'Comma-separated list of ports and ranges')
      .optional()
      .describe('Optional explicit port selection (e.g., "22,80,443,8000-8100")'),
    topPorts: z
      .number()
      .int()
      .min(1)
      .max(65535)
      .optional()
      .describe('Scan the top N most common ports'),
    timingTemplate: z
      .enum(['T0', 'T1', 'T2', 'T3', 'T4', 'T5'])
      .optional()
      .describe('Override the timing template (default from profile)'),
    treatHostsAsOnline: z
      .boolean()
      .optional()
      .describe('Skip discovery (-Pn) and treat all targets as online'),
    aggressiveServiceDetection: z
      .boolean()
      .optional()
      .describe('Enable intense service detection (--version-all)')
  };
}

export interface ServerBootstrapOptions {
  service?: ScanService;
  implementation?: Implementation;
  databasePath?: string;
}

const runScanInputShape = buildRunScanSchema();
const RunScanInputSchema = z.object(runScanInputShape);
type RunScanInput = z.infer<typeof RunScanInputSchema>;

const GetScanResultSchema = z.object({
  scanId: z.string().min(1).describe('Scan identifier returned by run_scan')
});
type GetScanResultInput = z.infer<typeof GetScanResultSchema>;

export function createMcpScanServer(
  options: ServerBootstrapOptions = {}
): { server: McpServer; service: ScanService } {
  const databasePath = options.databasePath ?? process.env.MCP_NMAP_DB_PATH;
  const service = options.service ?? new ScanService({ databasePath });
  const server = new McpServer(
    options.implementation ?? {
      name: 'mcp-nmap',
      version: '0.1.0'
    }
  );

  server.registerTool(
    'nmap.list_profiles',
    {
      description: 'Describe available Nmap scan profiles and their capabilities.'
    },
    async () => {
      const profiles = service
        .listProfiles()
        .map(({ id, name, description, arguments: args, privileged, maxTargets }) => ({
          id,
          name,
          description,
          requiresPrivileges: Boolean(privileged),
          maxTargets,
          arguments: args
        }));

      return {
        content: [
          {
            type: 'text',
            text: `Available profiles:\n${profiles
              .map(
                (profile) =>
                  `• ${profile.name} (${profile.id}) – ${profile.description}${
                    profile.requiresPrivileges ? ' [may require sudo]' : ''
                  }`
              )
              .join('\n')}`
          }
        ],
        structuredContent: {
          profiles
        }
      };
    }
  );

  server.registerTool(
    'nmap.list_scans',
    {
      description: 'List recent scan executions with status and metadata.'
    },
    async () => {
      const history = service.listScans().map((scan) => serializeScanRecord(scan));
      return {
        content: [
          {
            type: 'text',
            text:
              history.length === 0
                ? 'No scans have been executed yet.'
                : `Recent scans:\n${history
                    .map(
                      (item) =>
                        `${item.id} – ${item.status} – ${item.profileId} – targets: ${item.targets.join(', ')}`
                    )
                    .join('\n')}`
          }
        ],
        structuredContent: {
          scans: history
        }
      };
    }
  );

  server.registerTool('nmap.get_scan_result', {
    description: 'Fetch the full result for a previously executed scan.',
    inputSchema: GetScanResultSchema.shape
  }, async ({ scanId }: GetScanResultInput) => {
    const result = service.getScan(scanId);
    if (!result) {
      return {
        content: [
          {
            type: 'text',
            text: `Scan ${scanId} was not found`
          }
        ],
        structuredContent: {
          error: `Unknown scan: ${scanId}`
        },
        isError: true
      };
    }

    const serialized = serializeScanResult(result);
    return {
      content: [
        {
          type: 'text',
          text: `Scan ${scanId} status: ${serialized.status}`
        }
      ],
      structuredContent: {
        scan: serialized
      }
    };
  });

  server.registerTool(
    'nmap.run_scan',
    {
      description: 'Execute a curated Nmap scan profile against approved targets.',
      inputSchema: runScanInputShape
    },
    async (input: RunScanInput) => {
      let scanResult;
      try {
        const safeTargets = sanitizeTargets(input.targets);
        const options: ScanOptions = {
          ...input,
          targets: safeTargets
        };
        scanResult = await service.runScan(options);
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        return {
          content: [
            {
              type: 'text',
              text: `Scan failed to start: ${message}`
            }
          ],
          structuredContent: {
            error: message
          },
          isError: true
        };
      }

      const serialized = serializeScanResult(scanResult);
      const summaryLines = [
        `Scan ${serialized.id} completed with status: ${serialized.status}`,
        serialized.summary
          ? `Hosts up: ${serialized.summary.hostsUp}/${serialized.summary.totalHosts}, open ports: ${serialized.summary.openPorts.length}`
          : undefined
      ].filter(Boolean);

      return {
        content: [
          {
            type: 'text',
            text: summaryLines.join('\n')
          }
        ],
        structuredContent: {
          scan: serialized
        }
      };
    }
  );

  return { server, service };
}

export async function runStdioServer(): Promise<void> {
  const { server } = createMcpScanServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error('mcp-nmap MCP server ready on stdio');
}
