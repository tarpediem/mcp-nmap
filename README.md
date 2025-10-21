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

- `nmap_list_profiles`: enumerate supported scan profiles and guardrails.
- `nmap_run_scan`: execute a vetted Nmap profile against approved targets.
- `nmap_list_scans`: inspect recent scans and their status.
- `nmap_get_scan_result`: retrieve the structured output and summaries for a prior scan.

## Scan Profiles

The server provides five curated scan profiles, each optimized for different security assessment scenarios:

### 1. Fast Discovery (`fast-discovery`)
**Purpose:** Quick host discovery and top ports scanning
**Nmap Arguments:** `-T4 -F --min-rate 300`
**Max Targets:** 32 hosts
**Privileges Required:** No

Performs rapid network reconnaissance to identify active hosts and common open ports. Uses aggressive timing (T4) and fast scan mode (-F) for quick feedback. Ideal for initial network mapping and large subnet scans.

### 2. Service & Script Detection (`service-detect`)
**Purpose:** Detailed service identification and vulnerability enumeration
**Nmap Arguments:** `-sV -sC -T4`
**Max Targets:** 8 hosts
**Privileges Required:** No

Detects running services with version information (-sV) and executes default NSE scripts (-sC) to gather additional details about services, configurations, and potential vulnerabilities. Best for thorough service profiling of known hosts.

### 3. OS Fingerprinting (`os-detect`)
**Purpose:** Operating system identification and version detection
**Nmap Arguments:** `-O -T4 --osscan-limit`
**Max Targets:** 4 hosts
**Privileges Required:** Yes (root/sudo)

Identifies operating systems and their versions using TCP/IP stack fingerprinting. The `--osscan-limit` flag restricts OS detection to hosts with at least one open and one closed port for better accuracy. Requires elevated privileges.

### 4. Vulnerability Scan (`vuln-scan`)
**Purpose:** Automated vulnerability detection using NSE scripts
**Nmap Arguments:** `-sV -sC --script vuln -T4`
**Max Targets:** 4 hosts
**Privileges Required:** No

Runs comprehensive vulnerability detection scripts from the NSE vuln category. Identifies known CVEs, misconfigurations, and security weaknesses. Combines service detection with vulnerability-specific checks for thorough security assessment.

### 5. Exploit Detection (`exploit-scan`)
**Purpose:** Test for actively exploitable vulnerabilities
**Nmap Arguments:** `-sV -sC --script exploit -T4`
**Max Targets:** 2 hosts
**Privileges Required:** No

**⚠️ Use with extreme caution!** Executes NSE exploit scripts that attempt to actively exploit vulnerabilities. Only use on systems you own with explicit authorization. Limited to 2 targets to prevent accidental widespread testing.

## Scan Options

All scan profiles support additional customization options:

- **ports**: Specific ports to scan (e.g., `"22,80,443,8000-8100"`)
- **topPorts**: Scan only the N most common ports (e.g., `1000`)
- **timingTemplate**: Override timing (`T0`-`T5`, default varies by profile)
- **treatHostsAsOnline**: Skip ping and treat all hosts as online (`-Pn`)
- **aggressiveServiceDetection**: Enable intense service detection (`--version-all`)

## Scan Results

Scan results include:

- Raw Nmap stdout/stderr.
- Parsed host/port/service data with version information.
- Highlighted critical and informational findings based on script output heuristics.
- Structured JSON output for easy integration and analysis.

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
