#!/usr/bin/env node
import { fileURLToPath } from 'node:url';
import path from 'node:path';

import { createMcpScanServer, runStdioServer } from './mcp/server.js';

export { createMcpScanServer, runStdioServer };

function isExecutingDirectly(): boolean {
  const currentFilePath = fileURLToPath(import.meta.url);
  return path.resolve(process.argv[1] ?? '') === currentFilePath;
}

if (isExecutingDirectly()) {
  runStdioServer().catch((error) => {
    console.error(error instanceof Error ? error.message : error);
    process.exit(1);
  });
}
