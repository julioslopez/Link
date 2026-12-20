# AI-Ready Technical Specification: Multi-Station Industrial PLC Cloud Bridge

> **SYSTEM CONTEXT FOR AI CODING AGENTS:** *You are tasked with implementing a cross-platform, reverse-tunneling network bridge equivalent to Siemens TIA Portal Cloud Connector. It bridges remote engineering VMs (cloud) to physical industrial hardware (PLCs, HMIs) attached to a local laptop's NIC, supporting both Layer 2 (PROFINET DCP/ARP/LLDP) and Layer 3/4 (S7comm/ISO-on-TCP) traffic. The local client MUST support configuring and connecting to **multiple remote stations** simultaneously or on-demand.*

---

## 1. Project Architecture & Tech Stack

### 1.1 Recommended Stack
- **Core Daemon (Local & Remote Agents):** `Rust` (preferred for memory safety, async performance with `tokio`) or `Go`. *(Spec definitions below use Rust/pseudo-code types)*.
- **Transport Layer:** TLS 1.3 + WebSockets (`wss://` over TCP `443`) using `tokio-tungstenite` + `rustls`.
- **Layer 2 Packet Capture / Injection:**
  - **Windows:** `Npcap SDK` (local NIC) + `TAP-Windows6` (remote virtual NIC).
  - **Linux:** `AF_PACKET` / `libpcap` (local NIC) + `/dev/net/tun` in `IFF_TAP` mode (remote virtual NIC).
- **Control Serialization:** `MessagePack` or `Protobuf`.
- **Local UI (Tray App):** Lightweight IPC client (Tauri / Electron / Native Win32/GTK) communicating with the privileged daemon via Named Pipe (`\\.\pipe\plc-bridge`) or Unix Socket (`/var/run/plc-bridge.sock`).

### 1.2 Proposed Workspace Structure
```text
plc-cloud-bridge/
├── proto/                  # Binary framing & control message definitions
├── core/                   # Shared framing codec, TLS config, L2 filter rules
├── agent-remote/           # Server running in Cloud VM (TAP adapter + WSS server)
├── agent-local/            # Privileged daemon running on Laptop (Npcap + Multi-station manager)
├── cli-ui/                 # Unprivileged Tray/CLI controlling agent-local via IPC
└── config-examples/        # Sample JSON/TOML station profiles
```

## 2. Data Models & Configuration Schemas

### 2.1 Local Agent Station Profile (`stations.json`)
The `agent-local` MUST load and persist an array of remote station profiles.

```json
{
  "version": "1.0",
  "global_settings": {
    "ipc_socket": "\\\\.\\pipe\\plc-bridge",
    "log_level": "info",
    "audit_log_path": "./audit.log"
  },
  "stations": [
    {
      "id": "station-plant-a",
      "name": "Siemens Cloud - Plant A",
      "group": "Production",
      "enabled": true,
      "auto_connect": false,
      "remote_url": "wss://vm-plant-a.example.com:443/tunnel",
      "auth": {
        "client_cert_path": "./certs/plant-a-client.crt",
        "client_key_path": "./certs/plant-a-client.key",
        "ca_cert_path": "./certs/plant-a-ca.crt"
      },
      "local_network": {
        "nic_name": "Ethernet 2",
        "allowed_ethertypes": ["0x8892", "0x88CC", "0x0806", "0x0800"],
        "allowed_tcp_ports": [102, 4840, 80, 443],
        "allowed_subnets": ["192.168.0.0/24", "10.10.0.0/16"]
      },
      "proxy": {
        "use_system_proxy": true,
        "custom_proxy_url": null
      }
    }
  ]
}
```

## 3. Binary Tunnel Protocol Specification

All messages over the WebSocket (`BinaryMessage`) MUST follow this exact Big-Endian framing format. Do NOT use JSON for data-plane packets.

### 3.1 Frame Header (12 bytes fixed)
```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Magic (0x5443)        |  Version (01) |    MsgType    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                           SessionID                           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                          PayloadLen                           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Payload (Variable Length)                  |
|                              ...                              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### 3.2 Message Types (`MsgType`)

| Value | Name | Payload Format | Direction | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0x01` | `KEEP_ALIVE` | Empty (0 bytes) | Both | Heartbeat sent every `5000ms`. |
| `0x02` | `CONTROL_AUTH` | MessagePack | Both | Handshake, capabilities, station metadata, ACK/NACK. |
| `0x03` | `L2_FRAME` | Raw Ethernet Frame | Both | Complete L2 frame (incl. 14-byte MAC header). |
| `0x04` | `TCP_OPEN` | MessagePack `{ip, port}` | Remote -> Local | Request to open native TCP socket (Hybrid L2/L4 mode). |
| `0x05` | `TCP_DATA` | Raw bytes | Both | Stream payload for an active `SessionID`. |
| `0x06` | `TCP_CLOSE` | Empty / Reason byte | Both | Tear down TCP stream for `SessionID`. |

## 4. Core Logic & Execution Rules

### 4.1 Network Handling Rules (Critical)
- **Disable Nagle's Algorithm:** Set `TCP_NODELAY = true` on all WebSocket and proxied TCP sockets.
- **Layer 2 Filtering (Broadcast Storm Prevention):**
  - On `agent-local`, apply a BPF filter on the physical NIC capture handle before passing frames to user-space:
    ```text
    ether proto 0x8892 or ether proto 0x88cc or arp or (ip and (tcp port 102 or tcp port 4840 or tcp port 80 or tcp port 443))
    ```
  - MUST DROP Windows noise (NetBIOS `137-139`, SSDP `1900`, mDNS `5353`, IPv6 Router Solicitations).
- **Hybrid Mode (Recommended for Phase 2):**
  - Capture/inject `0x8892` (PROFINET DCP), `0x88CC` (LLDP), and `0x0806` (ARP) via `L2_FRAME`.
  - Intercept TCP port `102` (S7comm / S7comm Plus) and proxy via `TCP_OPEN`/`TCP_DATA` to avoid TCP-over-TCP congestion collapse.

### 4.2 Local Agent Multi-Station State Machine
Each station in `stations.json` runs as an independent async task (`StationWorker`) with the following states:
- `DISCONNECTED`: No active tunnel.
- `CONNECTING`: Performing TLS 1.3 handshake + `CONTROL_AUTH`.
- `CONNECTED_IDLE`: Tunnel open, `KEEP_ALIVE` active, NIC capture ready.
- `TRAFFIC_ACTIVE`: Actively forwarding L2/L3 frames.
- `ERROR(reason)`: Reconnect backoff timer (`2s -> 4s -> 8s -> max 30s`) if `auto_connect` is true.

### 4.3 Security & IPC Requirements
- **mTLS Mandatory:** Every station uses its own `client_cert`, `client_key`, and `ca_cert`.
- **Kill Switch:** Expose an IPC command `DISCONNECT_ALL` that immediately drops all active `StationWorker` WebSocket connections and flushes capture buffers.
- **Audit Logging:** Log every connection event in structured JSONL format: `{"ts": "...", "station_id": "...", "event": "CONNECTED|DISCONNECTED|TCP_OPEN", "target": "..."}`

---

## 5. Step-by-Step Implementation Roadmap (For AI Execution)

Execute the implementation strictly in this order:
1. **Step 1 (`core`):** Implement the 12-byte binary frame encoder/decoder (`Magic`, `Version`, `MsgType`, `SessionID`, `PayloadLen`) with unit tests.
2. **Step 2 (`agent-remote`):** Build a TLS 1.3 WebSocket server that accepts multiple clients, handles `KEEP_ALIVE`, and echoes `CONTROL_AUTH`.
3. **Step 3 (`agent-local` - Manager):** Implement `stations.json` loader, `StationWorker` async task manager, and mTLS WebSocket client with exponential backoff.
4. **Step 4 (`agent-local` - IPC):** Expose a local Named Pipe / Unix Socket API supporting: `LIST_STATIONS`, `CONNECT(id)`, `DISCONNECT(id)`, `DISCONNECT_ALL`, `ADD_STATION(profile)`.
5. **Step 5 (L2 Integration):** Integrate `libpcap`/`Npcap` in `agent-local` with the BPF filter, and `TAP` device in `agent-remote`, routing `L2_FRAME` packets between them.
6. **Step 6 (TCP Proxy):** Add `TCP_OPEN`/`TCP_DATA`/`TCP_CLOSE` multiplexing per `SessionID` for port `102` (S7comm).
