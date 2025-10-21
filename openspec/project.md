# Project Context

## Purpose
Build a Model Context Protocol (MCP) server that wraps Nmap vulnerability scans so AI assistants can request targeted security assessments and reason about the results to help users harden their systems. The server exposes curated scan commands, normalizes machine-friendly output, and enforces safe operational guardrails.

## Tech Stack
- TypeScript (Node.js 20 LTS runtime)
- MCP server framework (Model Context Protocol reference implementation)
- Child-process wrapper around the `nmap` CLI
- YAML/JSON serialization for scan request and response payloads
- Vitest + ts-node for testing and scripts

## Project Conventions

### Code Style
- TypeScript strict mode with ESLint (`eslint:recommended`, `@typescript-eslint/recommended`)
- Prettier for formatting (print width 100, tabs=false, singleQuote=true, semicolons=true)
- `camelCase` for variables/functions, `PascalCase` for types/classes, `UPPER_SNAKE_CASE` for constants
- Avoid implicit `any`; enforce exhaustive `switch` and prefer narrow types for scan options

### Architecture Patterns
- Thin MCP transport layer delegating to domain-specific `ScanService`
- Command builder pattern for whitelisting Nmap flags and profiles (e.g., fast scan, service detection)
- Result adapters convert Nmap XML/grepable output into structured JSON objects before returning to MCP
- Separation between request validation, command execution, and AI-friendly summarization modules

### Testing Strategy
- Unit tests for command builders, option validators, and result parsers (Vitest)
- Contract tests for MCP method handlers using captured Nmap fixtures
- Optional integration smoke tests gated behind `NMAP_TEST_TARGET` env var; skipped in CI by default
- Static analysis (TS, ESLint) and formatting checks run in CI prior to merging

### Git Workflow
- `main` holds the latest stable server
- Feature branches named `feat/`, `fix/`, or `chore/` followed by a short descriptor
- Conventional Commits (`feat:`, `fix:`, `chore:`, `refactor:`, `docs:`) with imperative mood bodies
- Pull requests require passing CI and at least one review focused on security implications

## Domain Context
- Nmap supports numerous scan types; only a vetted subset is exposed (e.g., `-sV`, `-sC`, `-O`, `-T4`)
- Some scans require elevated privileges; the server negotiates available capabilities and warns when unavailable
- Scan outputs may include sensitive host details—responses are redacted according to privacy guidelines before returning to AI clients
- MCP methods include `listScans`, `runScan`, and `getScanResult`, enabling async scan workflows

## Important Constraints
- Must comply with Model Context Protocol contract (see MCP docs) to maintain compatibility with AI clients
- Never execute unvalidated or user-supplied arbitrary Nmap flags; enforce allowlists and sane defaults
- Respect legal/ethical scanning boundaries—require user confirmation that they own target assets
- Ensure timeout and resource limits to prevent long-running or runaway scans in shared environments

## External Dependencies
- `nmap` CLI (v7.94+) installed on host system
- Model Context Protocol documentation: https://modelcontextprotocol.io/docs/getting-started/intro
- Nmap reference documentation: https://nmap.org/docs.html
- Optional: Local file storage or SQLite for caching recent scan artifacts (pruned regularly)
