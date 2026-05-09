#!/usr/bin/env node
// Identity Fuzzer CLI — headless LDAP & Traffic fuzzing without Electron
const { LdapFuzzerClient } = require('./lib/ldap/fuzzer-client');
const { LdapFuzzerServer } = require('./lib/ldap/fuzzer-server');
const { listLdapScenarios, getLdapScenario, listLdapClientScenarios, listLdapServerScenarios } = require('./lib/ldap/scenarios');
const { TrafficFuzzerClient } = require('./lib/traffic/client');
const { TrafficFuzzerServer } = require('./lib/traffic/server');
const { listTrafficScenarios, getTrafficScenario, listTrafficClientScenarios, listTrafficServerScenarios } = require('./lib/traffic/scenarios');
const { parseDSCP, DSCP_NAME } = require('./lib/traffic/constants');
const { Logger } = require('./lib/logger');
const { computeOverallGrade, gradeResult } = require('./lib/grader');

const args = process.argv.slice(2);

// Detect subcommand: "traffic" as first arg switches to traffic module
const isTrafficModule = args[0] === 'traffic';
if (isTrafficModule) args.shift();

function usage() {
  if (isTrafficModule) {
    console.log(`
Usage: identity-fuzzer traffic [options]

Options:
  --host <host>             Target host (default: localhost)
  --port <port>             Target port (default: 8080)
  --mode <mode>             client or server (default: client)
  --dscp <value>            DSCP marking: EF, AF11, CS1, or numeric 0xNN (default: 0)
  --http-host <host>        HTTP Host header (default: testserver.local)
  --http-endpoint <path>    HTTP endpoint path (default: /api/v1/health)
  --http2-endpoint <path>   HTTP/2 endpoint path (default: /api/v2/status)
  --category <cat>          Run only scenarios in category (e.g. TA, HD, H2A)
  --scenario <name>         Run a specific scenario by name
  --timeout <sec>           Timeout per scenario in seconds (default: 10)
  --delay <ms>              Delay between scenarios in ms (default: 100)
  --pcap <file>             Save PCAP capture to file
  --list                    List all traffic scenarios and exit
  --verbose                 Show detailed packet logs
  --json                    Output results as JSON
  --help                    Show this help

Examples:
  identity-fuzzer traffic --host 10.0.0.1 --port 8080 --category HD
  identity-fuzzer traffic --dscp EF --category TB
  identity-fuzzer traffic --mode server --port 8080 --category HI
  identity-fuzzer traffic --http-host myapp.local --http-endpoint /health
  identity-fuzzer traffic --list
`);
  } else {
    console.log(`
Usage: identity-fuzzer [subcommand] [options]

Subcommands:
  traffic               TCP/HTTP/HTTP2 traffic fuzzer
  (none)                LDAP protocol fuzzer (default)

LDAP Options:
  --host <host>       Target host (default: localhost)
  --port <port>       Target port (default: 389)
  --mode <mode>       client or server (default: client)
  --category <cat>    Run only scenarios in this category (e.g. LA, LB, LJ)
  --scenario <name>   Run a specific scenario by name
  --timeout <sec>     Timeout per scenario in seconds (default: 10)
  --delay <ms>        Delay between scenarios in ms (default: 100)
  --pcap <file>       Save PCAP capture to file
  --list              List all scenarios and exit
  --verbose           Show detailed packet logs
  --json              Output results as JSON
  --help              Show this help

Examples:
  identity-fuzzer --host ldap.example.com --port 389 --category LA
  identity-fuzzer --mode server --port 10389 --category LJ
  identity-fuzzer traffic --host 10.0.0.1 --dscp EF --category TB
  identity-fuzzer --list
`);
  }
}

// Parse args
const opts = {
  host: 'localhost',
  port: isTrafficModule ? 8080 : 389,
  mode: 'client',
  category: null,
  scenario: null,
  timeout: 10,
  delay: 100,
  pcap: null,
  list: false,
  verbose: false,
  json: false,
  // Traffic-specific options
  dscp: 0,
  httpHost: null,
  httpEndpoint: null,
  http2Endpoint: null,
};

for (let i = 0; i < args.length; i++) {
  switch (args[i]) {
    case '--host': opts.host = args[++i]; break;
    case '--port': opts.port = parseInt(args[++i], 10); break;
    case '--mode': opts.mode = args[++i]; break;
    case '--category': opts.category = args[++i]; break;
    case '--scenario': opts.scenario = args[++i]; break;
    case '--timeout': opts.timeout = parseInt(args[++i], 10); break;
    case '--delay': opts.delay = parseInt(args[++i], 10); break;
    case '--pcap': opts.pcap = args[++i]; break;
    case '--list': opts.list = true; break;
    case '--verbose': opts.verbose = true; break;
    case '--json': opts.json = true; break;
    // Traffic-specific flags
    case '--dscp': opts.dscp = args[++i]; break;
    case '--http-host': opts.httpHost = args[++i]; break;
    case '--http-endpoint': opts.httpEndpoint = args[++i]; break;
    case '--http2-endpoint': opts.http2Endpoint = args[++i]; break;
    case '--help': case '-h': usage(); process.exit(0);
    default: console.error(`Unknown option: ${args[i]}`); usage(); process.exit(1);
  }
}

async function main() {
  if (isTrafficModule) {
    return mainTraffic();
  }
  return mainLdap();
}

// ── LDAP Module ─────────────────────────────────────────────────────────────
async function mainLdap() {
  // List mode
  if (opts.list) {
    const { categories, scenarios } = listLdapScenarios();
    for (const [cat, catInfo] of Object.entries(categories)) {
      const items = scenarios[cat] || [];
      console.log(`\n${cat} — ${catInfo.name} (${items.length} scenarios) [${catInfo.severity || 'info'}]`);
      for (const s of items) {
        console.log(`  ${s.name.padEnd(45)} ${(s.side || 'client').padEnd(8)} ${s.description}`);
      }
    }
    console.log(`\nTotal: ${Object.values(scenarios).reduce((t, items) => t + items.length, 0)} scenarios`);
    return;
  }

  // Resolve scenarios
  let scenarioList;
  if (opts.scenario) {
    const s = getLdapScenario(opts.scenario);
    if (!s) { console.error(`Scenario not found: ${opts.scenario}`); process.exit(1); }
    scenarioList = [s];
  } else if (opts.category) {
    const { scenarios } = listLdapScenarios();
    scenarioList = scenarios[opts.category];
    if (!scenarioList || scenarioList.length === 0) {
      console.error(`No scenarios found for category: ${opts.category}`);
      process.exit(1);
    }
  } else {
    // All scenarios for the mode
    if (opts.mode === 'server') {
      scenarioList = listLdapServerScenarios();
    } else {
      scenarioList = listLdapClientScenarios();
    }
  }

  const logger = new Logger({ verbose: opts.verbose, json: opts.json });
  const results = [];

  if (opts.mode === 'client') {
    const client = new LdapFuzzerClient({
      host: opts.host,
      port: opts.port,
      timeout: opts.timeout * 1000,
      delay: opts.delay,
      logger,
      pcapFile: opts.pcap,
    });

    for (const s of scenarioList) {
      try {
        const result = await client.runScenario(s);
        result.category = s.category;
        result.description = s.description;
        result.finding = gradeResult(result, s);
        if (s.expected) {
          const effective = result.status === 'TIMEOUT' ? 'DROPPED' : result.status;
          result.verdict = effective === s.expected ? 'AS EXPECTED' : 'UNEXPECTED';
        }
        results.push(result);
      } catch (err) {
        results.push({ scenario: s.name, category: s.category, status: 'ERROR', response: err.message });
      }
    }
  } else {
    const server = new LdapFuzzerServer({
      port: opts.port,
      hostname: '::',
      timeout: opts.timeout * 1000,
      delay: opts.delay,
      logger,
      pcapFile: opts.pcap,
    });

    await server.start();
    console.log(`LDAP fuzzer server listening on port ${server.actualPort || opts.port}`);

    for (const s of scenarioList) {
      try {
        const result = await server.runScenario(s);
        result.category = s.category;
        result.description = s.description;
        result.finding = gradeResult(result, s);
        results.push(result);
      } catch (err) {
        results.push({ scenario: s.name, category: s.category, status: 'ERROR', response: err.message });
      }
    }

    server.stop();
  }

  // Summary
  const report = computeOverallGrade(results);
  logger.summary(results, report);
  process.exit(report.grade === 'F' ? 1 : 0);
}

// ── Traffic Module ──────────────────────────────────────────────────────────
async function mainTraffic() {
  const dscpValue = parseDSCP(opts.dscp);
  const dscpLabel = DSCP_NAME[dscpValue] || `0x${dscpValue.toString(16).padStart(2, '0')}`;

  // List mode
  if (opts.list) {
    const { categories, scenarios, categorySeverity } = listTrafficScenarios();
    for (const [cat, catInfo] of Object.entries(categories)) {
      const items = scenarios[cat] || [];
      const severity = categorySeverity[cat] || 'info';
      console.log(`\n${cat} — ${catInfo.name} (${items.length} scenarios) [${severity}]`);
      console.log(`  ${catInfo.description}`);
      for (const s of items) {
        console.log(`  ${s.name.padEnd(45)} ${(s.side || 'client').padEnd(8)} ${s.description}`);
      }
    }
    const total = Object.values(scenarios).reduce((t, items) => t + items.length, 0);
    console.log(`\nTotal: ${total} traffic scenarios`);
    return;
  }

  // Resolve scenarios
  let scenarioList;
  if (opts.scenario) {
    const s = getTrafficScenario(opts.scenario);
    if (!s) { console.error(`Traffic scenario not found: ${opts.scenario}`); process.exit(1); }
    scenarioList = [s];
  } else if (opts.category) {
    const { scenarios } = listTrafficScenarios();
    scenarioList = scenarios[opts.category];
    if (!scenarioList || scenarioList.length === 0) {
      console.error(`No traffic scenarios found for category: ${opts.category}`);
      process.exit(1);
    }
  } else {
    if (opts.mode === 'server') {
      scenarioList = listTrafficServerScenarios();
    } else {
      scenarioList = listTrafficClientScenarios();
    }
  }

  console.log(`Traffic Fuzzer — ${scenarioList.length} scenarios, DSCP=${dscpLabel}, mode=${opts.mode}`);

  const logger = new Logger({ verbose: opts.verbose, json: opts.json });
  const results = [];

  if (opts.mode === 'client') {
    const client = new TrafficFuzzerClient({
      host: opts.host,
      port: opts.port,
      timeout: opts.timeout * 1000,
      delay: opts.delay,
      dscp: dscpValue,
      httpHost: opts.httpHost,
      httpEndpoint: opts.httpEndpoint,
      http2Endpoint: opts.http2Endpoint,
      logger,
      pcapFile: opts.pcap,
    });

    for (const s of scenarioList) {
      try {
        const result = await client.runScenario(s);
        result.category = s.category;
        result.description = s.description;
        if (s.expected) {
          const effective = result.status === 'TIMEOUT' ? 'DROPPED' : result.status;
          result.verdict = effective === s.expected ? 'AS EXPECTED' : 'UNEXPECTED';
        }
        results.push(result);
      } catch (err) {
        results.push({ scenario: s.name, category: s.category, status: 'ERROR', response: err.message });
      }
      // Delay between scenarios
      if (opts.delay > 0) await new Promise(r => setTimeout(r, opts.delay));
    }
  } else {
    // Server mode — start the server and keep it running
    const server = new TrafficFuzzerServer({
      port: opts.port,
      hostname: '::',
      timeout: opts.timeout * 1000,
      delay: opts.delay,
      httpHost: opts.httpHost,
      httpEndpoint: opts.httpEndpoint,
      http2Endpoint: opts.http2Endpoint,
      logger,
      pcapFile: opts.pcap,
    });

    await server.start();
    console.log(`\n═══ Traffic Generator Server ═══`);
    console.log(`TCP/HTTP server listening on port ${server.actualPort}`);
    console.log(`HTTPS/HTTP2 server listening on port ${server.actualHttpsPort}`);
    console.log(`\nHTTP endpoints:`);
    console.log(`  GET  http://localhost:${server.actualPort}/api/v1/health`);
    console.log(`  GET  http://localhost:${server.actualPort}/api/v1/echo`);
    console.log(`  POST http://localhost:${server.actualPort}/api/v1/data`);
    console.log(`\nHTTP/2 endpoints:`);
    console.log(`  GET  https://localhost:${server.actualHttpsPort}/api/v2/status`);
    console.log(`  GET  https://localhost:${server.actualHttpsPort}/api/v2/echo`);
    console.log(`  POST https://localhost:${server.actualHttpsPort}/api/v2/data`);
    console.log(`\nPress Ctrl+C to stop.\n`);

    // Keep running until Ctrl+C
    await new Promise((resolve) => {
      process.on('SIGINT', () => {
        console.log('\nShutting down...');
        server.stop();
        resolve();
      });
      process.on('SIGTERM', () => {
        server.stop();
        resolve();
      });
    });
    return;
  }

  // Summary (client mode only)
  const passed = results.filter(r => r.status === 'PASSED').length;
  const failed = results.filter(r => r.status === 'ERROR' || r.status === 'FAILED').length;
  const timeout = results.filter(r => r.status === 'TIMEOUT').length;
  console.log(`\n═══ Traffic Fuzzer Summary ═══`);
  console.log(`Total: ${results.length} | Passed: ${passed} | Failed: ${failed} | Timeout: ${timeout}`);

  if (opts.json) {
    console.log(JSON.stringify(results, null, 2));
  } else {
    for (const r of results) {
      const icon = r.status === 'PASSED' ? '✓' : r.status === 'ERROR' ? '✗' : '?';
      const verdict = r.verdict ? ` [${r.verdict}]` : '';
      console.log(`  ${icon} ${r.scenario.padEnd(45)} ${r.status.padEnd(8)} ${r.response || ''}${verdict}`);
    }
  }

  process.exit(failed > 0 ? 1 : 0);
}

main().catch(err => {
  console.error('Fatal error:', err);
  process.exit(2);
});
