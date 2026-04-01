# sniffbridge

**You have a PID. You want to sniff its packets. Which network interface should you use?**

No existing Python package answers this question. sniffbridge does.

## The Problem

When building packet capture tools with Scapy or Npcap, you need to specify *which network interface* to sniff on. For simple setups (one NIC, direct connection), this is trivial. But real-world environments are messy:

- **VPN / Accelerator proxies**: The app connects to `localhost:X`, a proxy forwards traffic through a different interface
- **Multiple NICs**: Ethernet + Wi-Fi + VPN adapters — which one carries your target traffic?
- **PPPoE**: Physical NIC has no IP, traffic flows through a virtual PPPoE adapter
- **Self-connections**: Apps connecting to their own ports (IPC) pollute the connection table

`psutil.net_connections()` tells you a PID's connections. But it doesn't tell you which Npcap interface to bind, whether traffic is proxied, or how to build your BPF filter. sniffbridge bridges that gap.

## Install

```bash
pip install sniffbridge
```

**Zero dependencies.** Pure Python stdlib (ctypes). No C extensions, no compilation, no `psutil`.

Windows only (the problem space is Windows + Npcap).

## Quick Start

```python
from sniffbridge import find_pid, classify

# Find your target process
pid = find_pid("MyApp.exe")

# Classify its network path
result = classify(pid, target_port=13328)

for candidate in result.candidates:
    print(f"Type: {candidate.type}")           # "direct" or "proxy"
    print(f"Interface: {candidate.interface}")  # Npcap interface name
    print(f"Port: {candidate.port}")            # Port for BPF filter
    print(f"Proxy: {candidate.proxy_name}")     # e.g. "ExitLag", "UU Booster"
```

## What It Does

Given a PID and target port, sniffbridge:

1. **Queries the OS TCP table** (via `GetExtendedTcpTable`, not subprocess) to find all connections for that PID
2. **Classifies each connection** as direct (app → server) or proxied (app → localhost → proxy → server)
3. **Identifies the proxy process** if applicable (supports common VPN/accelerator software)
4. **Matches connections to Npcap interfaces** using IP-based lookup, VPN NIC pattern matching, or default route fallback
5. **Returns a ranked candidate list** — not just the "best guess", but all viable options with metadata

## Key Concepts

### Direct vs Proxy Detection

```
Direct:  MyApp.exe ──TCP──► server:13328 (via physical NIC)
         → sniff on physical NIC, BPF: "tcp port 13328"

Proxy:   MyApp.exe ──TCP──► localhost:9999 ──► Proxy.exe ──► server
         → sniff on loopback, BPF: "tcp port 9999"
```

sniffbridge detects both patterns and tells you exactly where to point your sniffer.

### Candidate Ranking

Instead of returning a single "best" interface, sniffbridge returns ALL viable candidates ranked by confidence. This enables fallback strategies — if the primary candidate yields no packets, try the next one.

### Custom Proxy Database

```python
my_proxies = {
    "myproxy.exe": "My Custom Proxy",
    "vpnclient.exe": "Corporate VPN",
}

result = classify(pid, target_port=443, known_proxies=my_proxies)
```

## Npcap Interface Matching (Optional)

If you're using Scapy, pass its config to get Npcap interface names:

```python
from scapy.config import conf
from sniffbridge import classify

result = classify(pid, target_port=13328, scapy_conf=conf)
# result.candidates[0].interface → "\\Device\\NPF_{GUID}"
```

Without `scapy_conf`, sniffbridge still classifies connections and identifies proxies — you just won't get Npcap interface names.

## API Reference

### `find_pid(exe_name: str) -> Optional[str]`

Find the PID of a running process by executable name.

### `classify(pid, target_port, ...) -> DetectionResult`

```python
classify(
    pid: str,                              # Target process PID
    target_port: int,                      # The port your target connects to
    known_proxies: dict = None,            # {"exe.exe": "Display Name"}
    scapy_conf = None,                     # scapy.config.conf (optional)
    vpn_patterns: list = None,             # VPN NIC name patterns (optional)
) -> DetectionResult
```

### `DetectionResult`

```python
@dataclass
class DetectionResult:
    pid: Optional[str]
    candidates: List[CandidateTarget]      # Ranked by priority
    loopback_name: Optional[str]           # Npcap loopback interface
    fallback_iface: Optional[str]          # Default route interface
```

### `CandidateTarget`

```python
@dataclass
class CandidateTarget:
    type: str                    # "direct" | "proxy"
    interface: Optional[str]     # Npcap interface name
    port: int                    # Port for BPF filter
    process: Optional[str]       # Proxy exe name
    process_pid: Optional[str]   # Proxy PID
    connections: int             # Number of matching connections
    proxy_name: Optional[str]    # Human-readable proxy name
```

## How It Works (Under the Hood)

sniffbridge calls Windows APIs directly via ctypes — no subprocess, no text parsing:

| API | DLL | Replaces |
|-----|-----|----------|
| `GetExtendedTcpTable` | iphlpapi.dll | `netstat -ano` |
| `CreateToolhelp32Snapshot` | kernel32.dll | `tasklist` |
| `GetBestRoute` + `GetIpAddrTable` | iphlpapi.dll | `route print` |

This makes detection fast (tens of milliseconds vs hundreds for subprocess) and dependency-free.

## License

MIT

## Credits

Born from [Aletheia DPS Meter](https://github.com/...) — a non-invasive network packet analyzer for AION2. Battle-tested across thousands of real-world gaming sessions with VPNs, accelerator proxies, PPPoE, and multi-NIC environments.
