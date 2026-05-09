# Traffic Module — Architecture Plan

## Overview

Add a new `lib/traffic/` module to the Identity Fuzzer that provides a unified TCP client/server with support for:

1. **Raw TCP** with configurable IP-level fields (DSCP/TOS)
2. **HTTP/1.1** traffic with custom Host headers, endpoints, methods, and bodies
3. **HTTP/2** traffic with custom Host headers, API endpoints, and multiplexed streams

The module runs in **client mode** (connects to a remote server) or **server mode** (listens for incoming connections), mirroring the existing LDAP fuzzer pattern. It includes full fuzzing scenario suites for both HTTP and HTTP/2, following the same category/scenario architecture as the LDAP module.

## Requirements Summary

| Requirement | Detail |
|-------------|--------|
| TCP client/server | Run as either client or server via `--mode` flag |
| DSCP/TOS on real sockets | Use `socket.setTOS()` on live TCP connections |
| DSCP/TOS in PCAP | Extend `pcap-writer.js` to write configurable TOS byte in IP header |
| HTTP/1.1 traffic | Configurable host, endpoint, method, body; full fuzzing scenarios |
| HTTP/2 traffic | Configurable host, API endpoint; full fuzzing scenarios |
| Default endpoints | HTTP: `GET /api/v1/health`; HTTP/2: `GET /api/v2/status` |
| Scenario suites | Categorized fuzzing scenarios like LDAP module |
| CLI integration | New `--module traffic` flag or separate CLI entry point |
| GUI integration | New "Traffic" nav tab in sidebar |

## Architecture

```mermaid
graph TD
    A[CLI - traffic mode] -->|direct| C[lib/traffic/index.js]
    B[GUI - Traffic Tab] -->|IPC| M[main.js IPC Handlers]
    M --> C
    C --> D[constants.js]
    C --> E[transport.js]
    C --> F[http-builder.js]
    C --> G[http2-builder.js]
    C --> H[scenarios.js]
    C --> I[client.js]
    C --> J[server.js]
    E -->|socket.setTOS| K[Node.js net/tls]
    E -->|http1| L[Node.js http/https]
    E -->|http2| N[Node.js http2]
    I --> P[pcap-writer.js - extended]
    J --> P
```

## File Structure

```
lib/traffic/
├── index.js            # Re-exports for clean imports
├── constants.js        # Ports, DSCP values, HTTP methods, status codes, defaults
├── transport.js        # TCP transport with TOS/DSCP support
├── http-builder.js     # HTTP/1.1 request/response builder
├── http2-builder.js    # HTTP/2 frame and request builder
├── scenarios.js        # All fuzzing scenarios (TCP, HTTP, HTTP/2)
├── client.js           # Traffic fuzzer client engine
└── server.js           # Traffic fuzzer server engine
```

## Detailed Component Design

### 1. `constants.js` — Protocol Constants

```javascript
// DSCP values (RFC 2474, RFC 4594)
const DSCP = {
  DEFAULT:    0x00,  // Best Effort (BE) - 000000
  CS1:        0x20,  // Class Selector 1 - 001000 (scavenger)
  AF11:       0x28,  // Assured Forwarding 11 - 001010
  AF12:       0x30,  // Assured Forwarding 12 - 001100
  AF13:       0x38,  // Assured Forwarding 13 - 001110
  CS2:        0x40,  // Class Selector 2 - 010000
  AF21:       0x48,  // Assured Forwarding 21 - 010010
  AF22:       0x50,  // Assured Forwarding 22 - 010100
  AF23:       0x58,  // Assured Forwarding 23 - 010110
  CS3:        0x60,  // Class Selector 3 - 011000
  AF31:       0x68,  // Assured Forwarding 31 - 011010
  AF32:       0x70,  // Assured Forwarding 32 - 011100
  AF33:       0x78,  // Assured Forwarding 33 - 011110
  CS4:        0x80,  // Class Selector 4 - 100000
  AF41:       0x88,  // Assured Forwarding 41 - 100010
  AF42:       0x90,  // Assured Forwarding 42 - 100100
  AF43:       0x98,  // Assured Forwarding 43 - 100110
  CS5:        0xA0,  // Class Selector 5 - 101000 (voice bearer)
  EF:         0xB8,  // Expedited Forwarding - 101110 (voice/video)
  CS6:        0xC0,  // Class Selector 6 - 110000 (network control)
  CS7:        0xE0,  // Class Selector 7 - 111000 (network control)
};

// Default ports
const DEFAULT_TCP_PORT = 8080;
const DEFAULT_HTTP_PORT = 8080;
const DEFAULT_HTTPS_PORT = 8443;
const DEFAULT_HTTP2_PORT = 8443;

// Default endpoints
const DEFAULT_HTTP_ENDPOINT = '/api/v1/health';
const DEFAULT_HTTP2_ENDPOINT = '/api/v2/status';
const DEFAULT_HOST = 'testserver.local';

// HTTP methods
const HTTP_METHOD = {
  GET: 'GET', POST: 'POST', PUT: 'PUT',
  DELETE: 'DELETE', PATCH: 'PATCH',
  HEAD: 'HEAD', OPTIONS: 'OPTIONS',
};

// Transport state (reuse pattern from syslog)
const TRANSPORT_STATE = { ... };
const SCENARIO_STATUS = { ... };
```

### 2. `transport.js` — TCP Transport with DSCP Support

The transport layer wraps Node.js `net`, `tls`, `http`, `https`, and `http2` modules. The key feature is setting the TOS/DSCP byte on the underlying socket.

```javascript
class TCPTransport {
  constructor(opts = {}) {
    this._dscp = opts.dscp || 0;  // DSCP value (shifted into TOS byte)
    this._socket = null;
    this._state = TRANSPORT_STATE.DISCONNECTED;
    this._stats = new TransportStats();
  }

  // Connect as client
  async connect(host, port, opts = {}) {
    this._socket = net.createConnection({ host, port });
    await new Promise((resolve, reject) => {
      this._socket.on('connect', resolve);
      this._socket.on('error', reject);
    });
    // Set DSCP/TOS on the live socket
    if (this._dscp) {
      this._socket.setTOS(this._dscp);
    }
    this._state = TRANSPORT_STATE.CONNECTED;
  }

  // Listen as server
  async listen(port, hostname = '::') { ... }
}

class TLSTransport extends TCPTransport {
  // TLS-wrapped version; sets TOS after TLS handshake
  async connect(host, port, opts = {}) {
    this._socket = tls.connect({ host, port, ...tlsOpts });
    await new Promise((resolve, reject) => {
      this._socket.on('secureConnect', resolve);
      this._socket.on('error', reject);
    });
    if (this._dscp) {
      this._socket.setTOS(this._dscp);
    }
  }
}
```

**Key Node.js API**: `socket.setTOS(value)` — sets the IP_TOS socket option. The `value` is the full TOS byte where DSCP occupies the upper 6 bits. For example, EF (DSCP 46) = `0xB8` = `184`.

### 3. `http-builder.js` — HTTP/1.1 Request/Response Builder

Builds raw HTTP/1.1 messages for precise control over headers and body, rather than relying on Node.js `http` module which normalizes things.

```javascript
// Build a raw HTTP/1.1 request
function buildHTTPRequest(opts = {}) {
  const method = opts.method || 'GET';
  const path = opts.path || DEFAULT_HTTP_ENDPOINT;
  const host = opts.host || DEFAULT_HOST;
  const headers = opts.headers || {};
  const body = opts.body || '';

  let req = `${method} ${path} HTTP/1.1\r\n`;
  req += `Host: ${host}\r\n`;
  for (const [k, v] of Object.entries(headers)) {
    req += `${k}: ${v}\r\n`;
  }
  if (body) {
    req += `Content-Length: ${Buffer.byteLength(body)}\r\n`;
  }
  req += `\r\n`;
  if (body) req += body;
  return Buffer.from(req);
}

// Build a raw HTTP/1.1 response
function buildHTTPResponse(opts = {}) { ... }

// Parse raw HTTP request/response
function parseHTTPMessage(buffer) { ... }
```

### 4. `http2-builder.js` — HTTP/2 Frame Builder

Builds HTTP/2 frames for low-level protocol testing. Uses Node.js built-in `http2` module for standard operations, with raw frame builders for fuzzing.

```javascript
// HTTP/2 frame types (RFC 7540 Section 6)
const H2_FRAME_TYPE = {
  DATA:           0x00,
  HEADERS:        0x01,
  PRIORITY:       0x02,
  RST_STREAM:     0x03,
  SETTINGS:       0x04,
  PUSH_PROMISE:   0x05,
  PING:           0x06,
  GOAWAY:         0x07,
  WINDOW_UPDATE:  0x08,
  CONTINUATION:   0x09,
};

// Build raw HTTP/2 frame
function buildH2Frame(type, flags, streamId, payload) {
  const header = Buffer.alloc(9);
  header.writeUIntBE(payload.length, 0, 3);  // 24-bit length
  header[3] = type;
  header[4] = flags;
  header.writeUInt32BE(streamId & 0x7FFFFFFF, 5);
  return Buffer.concat([header, payload]);
}

// Build HTTP/2 connection preface
function buildH2Preface() {
  return Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n');
}

// Build SETTINGS frame
function buildH2Settings(settings = {}) { ... }

// Build HEADERS frame with HPACK-encoded pseudo-headers
function buildH2Headers(streamId, headers, opts = {}) { ... }
```

### 5. `scenarios.js` — Fuzzing Scenario Suites

Following the LDAP module pattern with categories, each scenario has:
- `name`: Unique identifier
- `category`: Category code
- `description`: Human-readable description
- `side`: 'client' or 'server'
- `steps`: Array of actions
- `expected`: Expected outcome
- `expectedReason`: Why this outcome is expected

#### Scenario Categories

| Code | Name | Description | Side |
|------|------|-------------|------|
| **TA** | TCP Connection Basics | Connect, disconnect, half-close, RST | client |
| **TB** | TCP DSCP/TOS Marking | Send traffic with various DSCP values | client |
| **TC** | TCP Edge Cases | Zero-window, Nagle, keepalive, large segments | client |
| **HD** | HTTP Request Basics | Standard GET/POST/PUT/DELETE requests | client |
| **HE** | HTTP Host Header Fuzzing | Missing, duplicate, oversized Host headers | client |
| **HF** | HTTP Endpoint Fuzzing | Path traversal, encoded paths, long URIs | client |
| **HG** | HTTP Header Fuzzing | Malformed headers, header injection, oversized | client |
| **HH** | HTTP Body Fuzzing | Chunked encoding, content-length mismatch | client |
| **HI** | HTTP Server Responses | Server sends malformed/edge-case responses | server |
| **H2A** | HTTP/2 Connection Setup | Preface, SETTINGS, GOAWAY | client |
| **H2B** | HTTP/2 Stream Management | Stream creation, priority, RST_STREAM | client |
| **H2C** | HTTP/2 Header Fuzzing | HPACK bombs, pseudo-header abuse, oversized | client |
| **H2D** | HTTP/2 Data Frames | Flow control, padding, DATA after END_STREAM | client |
| **H2E** | HTTP/2 Server Push | PUSH_PROMISE handling, server-initiated streams | server |
| **H2F** | HTTP/2 Protocol Violations | Invalid frames, wrong stream states | client |

#### Example Scenarios

```javascript
// TA — TCP Connection Basics
{
  name: 'TA-001-normal-connect-disconnect',
  category: 'TA',
  description: 'Normal TCP connect and graceful disconnect',
  side: 'client',
  steps: [
    { type: 'connect', mode: 'plain', port: DEFAULT_TCP_PORT },
    { type: 'send', data: Buffer.from('PING'), label: 'Ping' },
    { type: 'recv', timeout: 5000, label: 'Pong' },
    { type: 'fin', label: 'GracefulClose' },
  ],
  expected: 'PASSED',
  expectedReason: 'Server should accept connection and respond',
}

// TB — DSCP/TOS Marking
{
  name: 'TB-001-dscp-ef-marking',
  category: 'TB',
  description: 'Send TCP traffic with DSCP EF (Expedited Forwarding) marking',
  side: 'client',
  dscp: DSCP.EF,  // 0xB8
  steps: [
    { type: 'connect', mode: 'plain', port: DEFAULT_TCP_PORT, dscp: DSCP.EF },
    { type: 'send', data: buildHTTPRequest({ path: '/api/v1/health' }), label: 'EF-Request' },
    { type: 'recv', timeout: 5000, label: 'Response' },
    { type: 'close' },
  ],
  expected: 'PASSED',
  expectedReason: 'Traffic should be accepted regardless of DSCP marking',
}

// HD — HTTP Request Basics
{
  name: 'HD-001-simple-get',
  category: 'HD',
  description: 'Simple HTTP GET request to default endpoint',
  side: 'client',
  steps: [
    { type: 'connect', mode: 'plain', port: DEFAULT_HTTP_PORT },
    { type: 'send', data: buildHTTPRequest({
        method: 'GET',
        path: '/api/v1/health',
        host: 'testserver.local',
      }), label: 'GET-Health' },
    { type: 'recv', timeout: 5000, label: 'Response' },
    { type: 'close' },
  ],
  expected: 'PASSED',
}

// HE — HTTP Host Header Fuzzing
{
  name: 'HE-003-host-header-injection',
  category: 'HE',
  description: 'Host header with CRLF injection attempt',
  side: 'client',
  steps: [
    { type: 'connect', mode: 'plain', port: DEFAULT_HTTP_PORT },
    { type: 'send', data: buildHTTPRequest({
        host: 'evil.com\r\nX-Injected: true',
        path: '/api/v1/health',
      }), label: 'CRLF-Host' },
    { type: 'recv', timeout: 5000, label: 'Response' },
    { type: 'close' },
  ],
  expected: 'DROPPED',
  expectedReason: 'Server should reject CRLF injection in Host header',
}

// H2A — HTTP/2 Connection Setup
{
  name: 'H2A-001-valid-preface',
  category: 'H2A',
  description: 'Send valid HTTP/2 connection preface and SETTINGS',
  side: 'client',
  steps: [
    { type: 'connect', mode: 'tls', port: DEFAULT_HTTP2_PORT, alpn: 'h2' },
    { type: 'send', data: buildH2Preface(), label: 'Preface' },
    { type: 'send', data: buildH2Settings(), label: 'Settings' },
    { type: 'recv', timeout: 5000, label: 'ServerSettings' },
    { type: 'send', data: buildH2Headers(1, {
        ':method': 'GET',
        ':path': '/api/v2/status',
        ':scheme': 'https',
        ':authority': 'testserver.local',
      }), label: 'Request' },
    { type: 'recv', timeout: 5000, label: 'Response' },
    { type: 'send', data: buildH2Frame(H2_FRAME_TYPE.GOAWAY, 0, 0,
        Buffer.alloc(8)), label: 'Goaway' },
  ],
  expected: 'PASSED',
}
```

### 6. `client.js` — Traffic Fuzzer Client

Follows the same pattern as `LdapFuzzerClient`:

```javascript
class TrafficFuzzerClient {
  constructor(opts = {}) {
    this.host = opts.host || 'localhost';
    this.port = opts.port || DEFAULT_TCP_PORT;
    this.timeout = opts.timeout || 10000;
    this.delay = opts.delay || 100;
    this.dscp = opts.dscp || 0;
    this.httpHost = opts.httpHost || DEFAULT_HOST;
    this.httpEndpoint = opts.httpEndpoint || DEFAULT_HTTP_ENDPOINT;
    this.http2Endpoint = opts.http2Endpoint || DEFAULT_HTTP2_ENDPOINT;
    this.logger = opts.logger || new Logger();
    this.pcap = null;  // PcapWriter instance
  }

  async runScenario(scenario) {
    // 1. Create transport with DSCP from scenario or default
    // 2. Execute steps sequentially
    // 3. Record to PCAP with TOS byte
    // 4. Return result { scenario, status, response }
  }
}
```

### 7. `server.js` — Traffic Fuzzer Server

Follows the same pattern as `LdapFuzzerServer`:

```javascript
class TrafficFuzzerServer {
  constructor(opts = {}) {
    this.port = opts.port || DEFAULT_TCP_PORT;
    this.hostname = opts.hostname || '::';
    this.timeout = opts.timeout || 10000;
    this.httpHost = opts.httpHost || DEFAULT_HOST;
    this.httpEndpoint = opts.httpEndpoint || DEFAULT_HTTP_ENDPOINT;
    this.http2Endpoint = opts.http2Endpoint || DEFAULT_HTTP2_ENDPOINT;
    this.logger = opts.logger || new Logger();
  }

  async start() {
    // Start TCP server, HTTP server, and HTTP/2 server
    // Each on configurable ports
  }

  async runScenario(scenario) {
    // Server-side scenarios: wait for client, send crafted responses
  }

  stop() { ... }
}
```

### 8. PCAP Writer Extension

Extend the existing [`_buildIPHeader()`](lib/pcap-writer.js:116) method to accept a TOS/DSCP parameter:

```javascript
// Current: buf[1] = 0x00;  (TOS byte hardcoded to 0)
// New: buf[1] = this.tos || 0x00;  (configurable TOS byte)

// Add to PcapWriter constructor opts:
//   opts.tos - TOS byte value (includes DSCP in upper 6 bits)

// Add method to change TOS mid-capture:
setTOS(value) {
  this.tos = value & 0xFF;
}
```

## Integration Points

### CLI Integration

Add traffic module support to [`cli.js`](cli.js:1):

```
Usage: identity-fuzzer traffic [options]

Options:
  --host <host>           Target host (default: localhost)
  --port <port>           Target port (default: 8080)
  --mode <mode>           client or server (default: client)
  --dscp <value>          DSCP marking: EF, AF11, CS1, or numeric (default: 0)
  --http-host <host>      HTTP Host header (default: testserver.local)
  --http-endpoint <path>  HTTP endpoint path (default: /api/v1/health)
  --http2-endpoint <path> HTTP/2 endpoint path (default: /api/v2/status)
  --category <cat>        Run only scenarios in category (e.g. TA, HD, H2A)
  --scenario <name>       Run a specific scenario by name
  --timeout <sec>         Timeout per scenario (default: 10)
  --pcap <file>           Save PCAP capture to file
  --list                  List all traffic scenarios
  --verbose               Show detailed logs
  --json                  Output as JSON
```

### GUI Integration

Add a new **Traffic** tab to the sidebar in [`renderer/index.html`](renderer/index.html:17):

```html
<button class="nav-btn" id="trafficNavBtn" data-page="traffic">
  <span class="nav-icon">🌐</span>
  <span class="nav-label">Traffic</span>
</button>
```

New renderer file: `renderer/traffic-sender.js`

IPC channels in [`main.js`](main.js:1):
- `traffic:list-scenarios` — list all traffic scenarios
- `traffic:run` — run selected scenarios
- `traffic:stop` — abort running scenarios
- `traffic:result` — stream results back to renderer

### Preload Bridge

Add to [`preload.js`](preload.js:1):
```javascript
traffic: {
  listScenarios: () => ipcRenderer.invoke('traffic:list-scenarios'),
  run: (opts) => ipcRenderer.invoke('traffic:run', opts),
  stop: () => ipcRenderer.invoke('traffic:stop'),
  onResult: (cb) => ipcRenderer.on('traffic:result', (_, data) => cb(data)),
  onLog: (cb) => ipcRenderer.on('traffic:log', (_, data) => cb(data)),
}
```

## Data Flow

### Client Mode

```mermaid
sequenceDiagram
    participant User
    participant CLI/GUI
    participant Client as TrafficFuzzerClient
    participant Transport as TCPTransport
    participant Socket as Node.js Socket
    participant PCAP as PcapWriter

    User->>CLI/GUI: Start scenario TB-001
    CLI/GUI->>Client: runScenario with scenario
    Client->>Transport: connect with host, port, dscp=EF
    Transport->>Socket: net.createConnection
    Socket-->>Transport: connected
    Transport->>Socket: socket.setTOS with 0xB8
    Client->>PCAP: setTOS with 0xB8
    Client->>PCAP: writeTCPHandshake
    Client->>Transport: send HTTP request
    Transport->>Socket: socket.write with data
    Client->>PCAP: writePacket with data, TOS in IP header
    Socket-->>Transport: response data
    Client->>PCAP: writePacket with response
    Client-->>CLI/GUI: result with status, response
```

### Server Mode

```mermaid
sequenceDiagram
    participant User
    participant CLI/GUI
    participant Server as TrafficFuzzerServer
    participant TCPServer as net.Server
    participant RemoteClient as Remote Client

    User->>CLI/GUI: Start server scenario HI-001
    CLI/GUI->>Server: runScenario with scenario
    Server->>TCPServer: listen on port
    Note over Server: Waiting for client connection
    RemoteClient->>TCPServer: TCP connect
    TCPServer-->>Server: socket event
    Server->>Server: Execute scenario handler
    Server->>RemoteClient: Send crafted HTTP response
    RemoteClient-->>Server: Client reaction
    Server-->>CLI/GUI: result with status
```

## Default Server Behavior

When running in **server mode**, the server hosts these default endpoints:

### HTTP/1.1 Defaults
| Method | Path | Response |
|--------|------|----------|
| GET | `/api/v1/health` | `200 OK` with `{"status":"healthy","version":"1.0.0"}` |
| GET | `/api/v1/echo` | `200 OK` echoing request headers as JSON |
| POST | `/api/v1/data` | `201 Created` echoing posted body |
| ANY | `/api/v1/*` | `200 OK` with request details |
| ANY | `/*` (fallback) | `404 Not Found` |

### HTTP/2 Defaults
| Method | Path | Response |
|--------|------|----------|
| GET | `/api/v2/status` | `200 OK` with `{"status":"running","protocol":"h2"}` |
| GET | `/api/v2/echo` | `200 OK` echoing request headers |
| POST | `/api/v2/data` | `201 Created` echoing posted body |
| ANY | `/api/v2/*` | `200 OK` with request details |
| ANY | `/*` (fallback) | `404 Not Found` |

## Dependencies

All dependencies are **Node.js built-in modules** — no new npm packages required:

| Module | Usage |
|--------|-------|
| `net` | Raw TCP client/server |
| `tls` | TLS-wrapped TCP for HTTPS and HTTP/2 |
| `http` | HTTP/1.1 server (for server mode convenience) |
| `http2` | HTTP/2 client and server |
| `crypto` | TLS certificate generation |

The existing [`lib/cert-gen.js`](lib/cert-gen.js:1) can be reused for generating self-signed TLS certificates needed by HTTPS and HTTP/2 servers.

## Scenario Count Estimate

| Category | Scenarios | Side |
|----------|-----------|------|
| TA - TCP Basics | ~10 | client |
| TB - DSCP/TOS | ~15 | client |
| TC - TCP Edge Cases | ~10 | client |
| HD - HTTP Basics | ~12 | client |
| HE - Host Header Fuzz | ~10 | client |
| HF - Endpoint Fuzz | ~12 | client |
| HG - Header Fuzz | ~15 | client |
| HH - Body Fuzz | ~10 | client |
| HI - Server Responses | ~12 | server |
| H2A - H2 Connection | ~8 | client |
| H2B - H2 Streams | ~10 | client |
| H2C - H2 Header Fuzz | ~12 | client |
| H2D - H2 Data Frames | ~10 | client |
| H2E - H2 Server Push | ~8 | server |
| H2F - H2 Violations | ~12 | client |
| **Total** | **~166** | |
