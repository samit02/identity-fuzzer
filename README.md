# 🛡️ Identity Fuzzer

**LDAP Protocol Security Fuzzer & AD Simulator** — Test LDAP/Active Directory servers with 149 crafted protocol scenarios across 12 attack categories, plus a built-in Active Directory simulator for local testing.

![Electron](https://img.shields.io/badge/Electron-40.x-blue) ![Node.js](https://img.shields.io/badge/Node.js-18%2B-green) ![Scenarios](https://img.shields.io/badge/Scenarios-149-orange) ![License](https://img.shields.io/badge/License-MIT-yellow)

---

## 📋 Prerequisites

- **Node.js** 18+ (recommended: use [nvm](https://github.com/nvm-sh/nvm))
- **npm** (comes with Node.js)
- **Python** 3.11+ (for AD Simulator feature)
- **macOS**, **Linux**, or **Windows**

## 🚀 Quick Start

### 1. Clone the Repository

```bash
git clone https://github.com/saurabhndis/identity-fuzzer.git
cd identity-fuzzer
```

### 2. Install Dependencies

```bash
# Node.js dependencies (Electron)
npm install
```

**Python dependencies (AD Simulator)** — set up a virtual environment:

<details>
<summary><b>macOS / Linux</b></summary>

```bash
cd lib/ad-simulator
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cd ../..
```
</details>

<details>
<summary><b>Windows (PowerShell)</b></summary>

```powershell
cd lib\ad-simulator
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
cd ..\..
```
</details>

### 3. Run the GUI

```bash
npm start
```

> **⚠️ VS Code Terminal Users (macOS/Linux):** If launching from VS Code's integrated terminal, you must unset the `ELECTRON_RUN_AS_NODE` environment variable first:
> ```bash
> unset ELECTRON_RUN_AS_NODE && npm start
> ```
> **Windows (PowerShell):**
> ```powershell
> $env:ELECTRON_RUN_AS_NODE = ""; npm start
> ```

### 4. Run via CLI (Headless)

```bash
# List all available scenarios
node cli.js --list

# Run all client-mode scenarios against a target
node cli.js --host ldap.example.com --port 389

# Run specific category
node cli.js --host ldap.example.com --port 389 --category LA

# Run in server mode (fuzzes connecting clients)
node cli.js --mode server --port 10389

# Output results as JSON
node cli.js --host ldap.example.com --port 389 --json

# Save packet capture
node cli.js --host ldap.example.com --port 389 --pcap capture.pcap
```

---

## 🖥️ Features

### LDAP Protocol Fuzzer
The core fuzzer sends malformed, malicious, and edge-case LDAP packets to discover vulnerabilities in directory servers including buffer overflows, injection flaws, DoS weaknesses, and protocol violations.

1. **Select Mode**: Choose **Client** (fuzz a server) or **Server** (fuzz connecting clients)
2. **Set Target**: Enter the target hostname and port (default: `localhost:389`)
3. **Select Scenarios**: Browse and select scenarios by category
4. **Run**: Click Run to start fuzzing
5. **Review Results**: View pass/fail status, packet logs, and the overall security grade

### AD Simulator

A built-in Active Directory simulator that provides a fully functional LDAP server with a realistic Microsoft AD directory structure. Click the **🏢 AD Sim** button in the sidebar.

#### Step-by-Step: Starting the AD Simulator

1. **Open the GUI** — `npm start`
2. **Click 🏢 AD Sim** in the left sidebar
3. **Configure** (optional — defaults work out of the box):
   - **Domain**: `testlab.local` (default)
   - **Base DN**: `DC=testlab,DC=local` (auto-generated from domain)
   - **LDAP Port**: `10389` (non-privileged, no root needed)
   - **LDAPS Port**: `10636` (SSL, if certs are available)
   - **Admin Password**: Set the password for `CN=Administrator,CN=Users,DC=testlab,DC=local`
4. **Click "Start Server"** — The server starts and the directory tree auto-populates

#### What Gets Created Automatically

When the server starts, it creates a **realistic Microsoft AD structure** with **57 built-in entries**:

| Category | Count | Examples |
|----------|-------|---------|
| Domain Root | 1 | `DC=testlab,DC=local` |
| CN Containers | 11 | Users, Computers, Builtin, ForeignSecurityPrincipals, Managed Service Accounts, Program Data, System, NTDS Quotas, Keys, Infrastructure, LostAndFound |
| OUs | 1 | Domain Controllers |
| Built-in Users | 4 | Administrator, Guest, krbtgt, svc-panos |
| Domain Groups | 16 | Domain Admins, Domain Users, Enterprise Admins, Schema Admins, etc. |
| Builtin Groups | 24 | Administrators, Account Operators, Backup Operators, Remote Desktop Users, etc. |

#### Step-by-Step: Adding Users

1. Click the **Directory Browser** tab
2. In the tree view, click a container (e.g., **CN=Users**)
3. Fill in the **Add User** form:
   - **Common Name (CN)**: `John Doe`
   - **SAM Account Name**: `jdoe`
   - **Email**: `jdoe@testlab.local`
   - **UPN Format**: Leave blank for default (`{sam}@testlab.local`), or set custom like `{sam}@corp.testlab.local`
   - **Password**: `Password123!`
   - **Custom Attributes** (optional): Add any LDAP attribute name/value pairs (e.g., `department` = `Engineering`)
4. Click **"+ Add User"**

#### Step-by-Step: Adding Groups

1. In the tree view, click a container (e.g., **CN=Users** or **CN=Builtin**)
2. Fill in the **Add Group** form:
   - **Group Name**: `Engineering`
   - **Email**: `engineering@testlab.local` (optional)
3. Click **"+ Add Group"**

#### Step-by-Step: Changing a User's Password

1. In the tree view, click on a user (e.g., **Administrator**)
2. In the details panel, find the **Change Password** section
3. Enter the new password and click **🔑 Set**

#### Step-by-Step: Connecting a Firewall (PAN-OS)

1. Start the AD Simulator on your machine (port `10389`)
2. On PAN-OS, go to **Device → Server Profiles → LDAP**:
   - **Server**: Your machine's IP address
   - **Port**: `10389`
   - **Type**: `active-directory`
   - **Base DN**: `DC=testlab,DC=local`
   - **Bind DN**: `CN=Administrator,CN=Users,DC=testlab,DC=local`
   - **Bind Password**: The password you set in the GUI
3. Go to **Device → User Identification → Group Mapping Settings**:
   - Add a new entry, select the LDAP server profile
   - Set **Group Include List** search base to `DC=testlab,DC=local`
4. **Commit** and click **Retrieve Group List** to verify

#### Verifying with ldapsearch

```bash
# Test bind
ldapsearch -x -H ldap://localhost:10389 \
  -D "CN=Administrator,CN=Users,DC=testlab,DC=local" \
  -w 'YourPassword' -b "DC=testlab,DC=local" "(objectClass=group)" cn member

# Test user lookup
ldapsearch -x -H ldap://localhost:10389 \
  -D "CN=Administrator,CN=Users,DC=testlab,DC=local" \
  -w 'YourPassword' -b "DC=testlab,DC=local" "(sAMAccountName=Administrator)" cn memberOf
```

#### AD Simulator Tabs

- **Server Control** — Configure domain name, base DN, ports, admin password, start/stop server, seed sample data, save/load state
- **Directory Browser** — Interactive tree view of the full AD hierarchy; add/delete users and groups in any container; change passwords
- **Groups** — Flat list of all groups with member management (add/remove members)
- **Fuzzer** — Run 14 built-in AD-specific fuzz scenarios against the simulator
- **Connection Log** — Real-time view of all LDAP operations (CONNECT, BIND, SEARCH, UNBIND, DISCONNECT) with client IP tracking

---

## 🧪 Testing Locally (Self-Test)

### Option A: Use Local Target Mode (GUI)
1. Open the GUI (`npm start`)
2. Check the **"Local Target"** checkbox
3. Click **Run** — the fuzzer will start a built-in echo server and test against it

### Option B: Use AD Simulator
1. Open the GUI and click **🏢 AD Sim** in the sidebar
2. Click **Start Server** to launch the AD Simulator on port 10389
3. Switch to **LDAP** page, set target to `localhost:10389`
4. Run fuzzer scenarios against the realistic AD simulator

### Option C: Run Server + Client via CLI
```bash
# Terminal 1: Start the fuzzer in server mode
node cli.js --mode server --port 10389

# Terminal 2: Run client against the server
node cli.js --host localhost --port 10389
```

---

## 📊 Scenario Categories

| Code | Category | Severity | Description |
|------|----------|----------|-------------|
| **LA** | Authentication Attacks | 🔴 Critical | Anonymous bind, SASL, credential stuffing, buffer overflow |
| **LB** | Search Filter Injection | 🟠 High | Wildcard, OR/AND/NOT injection, substring, extensible match |
| **LC** | BER/ASN.1 Encoding Violations | 🟠 High | Malformed lengths, nested depth bombs, integer overflow |
| **LD** | Protocol Sequence Violations | 🟡 Medium | Out-of-order operations, unbind abuse, abandon flood |
| **LE** | Resource Exhaustion | 🟠 High | Connection flood, large payloads, search bombs |
| **LF** | LDAPS/StartTLS Transport | 🔴 Critical | TLS downgrade, certificate manipulation, cipher abuse |
| **LG** | AD-Specific Attacks | 🔴 Critical | LAPS password extraction, SPN enumeration, GPO abuse |
| **LH** | Operation Fuzzing | 🟡 Medium | Modify/Add/Delete with malformed data |
| **LI** | Extended Operations | 🟡 Medium | Password modify, whoami, cancel, custom OIDs |
| **LJ** | Server-to-Client Attacks | 🟠 High | Malicious server responses (disabled by default) |
| **LK** | CVE Reproductions | 🔴 Critical | Known vulnerability reproductions (disabled by default) |
| **LL** | Connectivity & Baseline | ℹ️ Info | Basic connectivity, ping, echo tests |

---

## 📝 CLI Reference

```
Usage: node cli.js [options]

Options:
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
```

---

## 🏗️ Architecture

```
identity-fuzzer/
├── main.js                    # Electron main process (GUI + AD Sim orchestration)
├── preload.js                 # Secure IPC bridge (contextBridge)
├── cli.js                     # Headless CLI entry point
├── renderer/
│   ├── index.html             # GUI layout (LDAP + AD Simulator pages)
│   ├── app.js                 # LDAP fuzzer frontend logic
│   ├── ad-simulator.js        # AD Simulator frontend logic
│   └── styles.css             # Styling
├── lib/
│   ├── ldap/                  # LDAP fuzzer engine
│   │   ├── scenarios.js       # 149 LDAP fuzzing scenarios
│   │   ├── fuzzer-client.js   # Client-mode fuzzer
│   │   ├── fuzzer-server.js   # Server-mode fuzzer
│   │   ├── packet.js          # LDAP/BER packet builder & parser
│   │   └── constants.js       # LDAP protocol constants
│   ├── ad-simulator/          # AD Simulator (Python)
│   │   ├── bridge.py          # JSON stdin/stdout bridge for Electron
│   │   ├── requirements.txt   # Python dependencies
│   │   ├── certs/             # TLS certificates
│   │   └── src/ad_simulator/  # AD Simulator Python package
│   │       ├── ad/            # AD domain management
│   │       ├── directory/     # LDAP directory (DIT, entries, filters)
│   │       ├── server/        # Twisted/ldaptor LDAP server
│   │       ├── fuzzer/        # Built-in fuzz scenarios
│   │       └── utils/         # Seed data, persistence
│   ├── grader.js              # Security grade computation
│   ├── logger.js              # Event logging
│   ├── pcap-writer.js         # PCAP file writer
│   └── worker.js              # Multi-worker process handler
└── plans/                     # Architecture documentation
```

---

## 📈 Grading System

| Grade | Meaning |
|-------|---------|
| **A** | All tests passed — robust LDAP implementation |
| **B** | Minor issues — mostly cosmetic or informational |
| **C** | Moderate issues — some unexpected behaviors |
| **D** | Significant issues — multiple failures detected |
| **F** | Critical issues — server crashed or major vulnerabilities found |

---

## 🔒 Security Notice

This tool is designed for **authorized security testing only**. Only use it against systems you own or have explicit permission to test.

---

## 📄 License

MIT
