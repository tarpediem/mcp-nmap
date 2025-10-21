# mcp-nmap

Model Context Protocol server that exposes a curated set of Nmap vulnerability scans for AI assistants. The server wraps the `nmap` CLI with guardrails, parses XML output into structured JSON, and summarizes the most important findings so agents can reason about host hardening steps.

## Prerequisites

- Node.js 20+
- `nmap` CLI (v7.94 or newer) available on the host path

## Getting Started

```bash
npm install
npm run build
npm start
```

The server communicates over stdio, making it compatible with MCP-aware clients. Use `npm run dev` to run directly from TypeScript sources during development.

By default, scan history persists to `data/scans.sqlite3`. Override the location by setting `MCP_NMAP_DB_PATH=/custom/path.sqlite3` before starting the server.

## Available Tools

- `nmap.list_profiles`: enumerate supported scan profiles and guardrails.
- `nmap.run_scan`: execute a vetted Nmap profile against approved targets.
- `nmap.list_scans`: inspect recent scans and their status.
- `nmap.get_scan_result`: retrieve the structured output and summaries for a prior scan.

Scan results include:

- Raw Nmap stdout/stderr.
- Parsed host/port/service data.
- Highlighted critical and informational findings based on script output heuristics.

## Testing

```bash
npm test
```

Vitest runs in thread pool mode to avoid fork limitations in restricted environments. Sample Nmap XML fixtures ensure parsers and summarizers stay deterministic without executing the real CLI during tests.

Integration tests combine stubbed MCP tool calls with the SQLite-backed service to ensure the full stack behaves as expected.

## Safety Notes

- Only a vetted subset of Nmap flags is exposed; requests with arbitrary arguments are rejected.
- Users must confirm they own the target assets before scanning.
- Long-running scans are terminated automatically after the configured timeout (default 5 minutes).
- Sensitive details can be redacted at the AI layer—review downstream handling policies before exposing results.
