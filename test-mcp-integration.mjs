#!/usr/bin/env node
import { spawn } from 'child_process';
import { fileURLToPath } from 'url';
import path from 'path';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const serverPath = path.join(__dirname, 'dist', 'index.js');

console.log('Starting MCP server integration test...\n');

// Start the MCP server
const server = spawn('node', [serverPath], {
  env: { ...process.env, MCP_NMAP_DB_PATH: ':memory:' }
});

let messageId = 0;
const pendingRequests = new Map();

function sendRequest(method, params = {}) {
  const id = ++messageId;
  const request = {
    jsonrpc: '2.0',
    id,
    method,
    params
  };

  return new Promise((resolve, reject) => {
    pendingRequests.set(id, { resolve, reject });
    server.stdin.write(JSON.stringify(request) + '\n');
  });
}

let buffer = '';
server.stdout.on('data', (data) => {
  buffer += data.toString();
  const lines = buffer.split('\n');
  buffer = lines.pop() || '';

  for (const line of lines) {
    if (!line.trim()) continue;

    try {
      const message = JSON.parse(line);

      if (message.id && pendingRequests.has(message.id)) {
        const { resolve, reject } = pendingRequests.get(message.id);
        pendingRequests.delete(message.id);

        if (message.error) {
          reject(new Error(message.error.message || JSON.stringify(message.error)));
        } else {
          resolve(message.result);
        }
      }
    } catch (err) {
      console.error('Failed to parse message:', line);
    }
  }
});

server.stderr.on('data', (data) => {
  console.error('Server:', data.toString());
});

async function runTests() {
  try {
    // Give server time to start
    await new Promise(resolve => setTimeout(resolve, 500));

    // Initialize
    console.log('1. Initializing MCP connection...');
    const initResult = await sendRequest('initialize', {
      protocolVersion: '2025-11-05',
      capabilities: {},
      clientInfo: {
        name: 'test-client',
        version: '1.0.0'
      }
    });
    console.log('   ✓ Server initialized:', initResult.serverInfo.name, initResult.serverInfo.version);

    // List tools
    console.log('\n2. Listing available tools...');
    const toolsResult = await sendRequest('tools/list');
    console.log('   ✓ Found', toolsResult.tools.length, 'tools:');
    toolsResult.tools.forEach(tool => {
      console.log('     -', tool.name, ':', tool.description);
    });

    // List profiles
    console.log('\n3. Calling nmap.list_profiles...');
    const profilesResult = await sendRequest('tools/call', {
      name: 'nmap.list_profiles',
      arguments: {}
    });
    console.log('   ✓ Profiles retrieved:', profilesResult.content[0].text);

    // List scans (should be empty initially)
    console.log('\n4. Calling nmap.list_scans...');
    const scansResult = await sendRequest('tools/call', {
      name: 'nmap.list_scans',
      arguments: {}
    });
    console.log('   ✓', scansResult.content[0].text);

    // Run a scan (localhost should be safe)
    console.log('\n5. Running a fast-discovery scan on localhost...');
    const scanResult = await sendRequest('tools/call', {
      name: 'nmap.run_scan',
      arguments: {
        profileId: 'fast-discovery',
        targets: ['127.0.0.1']
      }
    });
    console.log('   ✓ Scan completed:', scanResult.content[0].text);
    const scanId = scanResult.structuredContent?.scan?.id;
    console.log('   ✓ Scan ID:', scanId);

    // Get scan result
    if (scanId) {
      console.log('\n6. Retrieving scan result...');
      const resultData = await sendRequest('tools/call', {
        name: 'nmap.get_scan_result',
        arguments: { scanId }
      });
      console.log('   ✓', resultData.content[0].text);

      const summary = resultData.structuredContent?.scan?.summary;
      if (summary) {
        console.log('   ✓ Hosts up:', summary.hostsUp);
        console.log('   ✓ Open ports:', summary.openPorts.length);
        if (summary.openPorts.length > 0) {
          console.log('   ✓ First port:', summary.openPorts[0]);
        }
      }
    }

    console.log('\n✅ All tests passed successfully!\n');
    process.exit(0);

  } catch (error) {
    console.error('\n❌ Test failed:', error.message);
    process.exit(1);
  } finally {
    server.kill();
  }
}

server.on('error', (err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});

runTests();
