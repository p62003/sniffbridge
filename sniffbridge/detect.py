"""
sniffbridge.detect — Connection classification engine
=====================================================
The core value: PID + target port → ranked list of sniff candidates.

This module answers: "Given a process, which Npcap interface and BPF filter
should I use to capture its traffic?"
"""

from collections import Counter
from typing import Dict, List, Optional, Tuple

from .models import TcpConnection, CandidateTarget, DetectionResult

# TCP states (re-exported from _winapi for convenience)
_TCP_STATE_LISTEN = 2
_TCP_STATE_ESTAB = 5

# Default VPN virtual NIC patterns (case-insensitive substring matching)
DEFAULT_VPN_PATTERNS = [
    'hyper-v', 'vethernet', 'wireguard', 'wg-',
    'openvpn', 'tap-windows', 'tailscale', 'zerotier',
]


# ── Utility functions ────────────────────────────────────────────────

def is_localhost(ip: str) -> bool:
    """Check if an IP string is localhost (IPv4 or IPv6)."""
    return ip == '127.0.0.1' or ip == '::1' or ip.startswith('127.')


def _get_npcap_interfaces(scapy_conf) -> Tuple[Dict[str, str], Optional[str]]:
    """Enumerate Npcap interfaces from scapy config.

    Returns (ip_to_name, loopback_name).
    """
    ip_to_name = {}
    loopback_name = None

    for key, iface_obj in scapy_conf.ifaces.items():
        name = getattr(iface_obj, 'name', '') or ''
        ip = getattr(iface_obj, 'ip', '') or ''
        if 'loopback' in name.lower() or 'loopback' in key.lower():
            loopback_name = name
        elif ip and ip != '0.0.0.0' and ip != '127.0.0.1':
            ip_to_name[ip] = name

    return ip_to_name, loopback_name


def _find_vpn_interface(scapy_conf, game_ip: str,
                        vpn_patterns: List[str] = None) -> Optional[str]:
    """Fallback interface search: match VPN NIC name patterns."""
    patterns = vpn_patterns or DEFAULT_VPN_PATTERNS

    for key, iface_obj in scapy_conf.ifaces.items():
        name = getattr(iface_obj, 'name', '') or ''
        ip = getattr(iface_obj, 'ip', '') or ''
        name_lower = name.lower()
        key_lower = key.lower() if isinstance(key, str) else ''

        if 'loopback' in name_lower or 'loopback' in key_lower:
            continue

        for pattern in patterns:
            if pattern in name_lower or pattern in key_lower:
                if ip and ip != '0.0.0.0' and ip != '127.0.0.1':
                    return name

    return None


def _find_listener(
    tcp_conns: List[TcpConnection],
    pid_exe_map: Dict[int, str],
    port: int,
    known_proxies: Dict[str, str] = None,
) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Find the process listening on a given port.

    Returns (pid_str, exe_name, proxy_display_name).
    """
    proxies = known_proxies or {}

    for c in tcp_conns:
        if c.state != _TCP_STATE_LISTEN or c.local_port != port:
            continue
        if not (is_localhost(c.local_ip) or c.local_ip == '0.0.0.0' or c.local_ip == '::'):
            continue
        exe = pid_exe_map.get(c.pid)
        proxy_name = proxies.get(exe.lower()) if exe else None
        return str(c.pid), exe, proxy_name

    return None, None, None


# ── Main classification ──────────────────────────────────────────────

def classify_connections(
    pid: str,
    target_port: int,
    tcp_conns: List[TcpConnection],
    pid_exe_map: Dict[int, str],
    known_proxies: Dict[str, str] = None,
    scapy_conf=None,
    vpn_patterns: List[str] = None,
) -> DetectionResult:
    """Classify a process's connections and build a ranked candidate list.

    This is the core engine. It analyzes TCP connections to determine how
    the target process reaches the network:
    - Direct: app → physical NIC → server:target_port
    - Proxy: app → localhost:X → proxy process → relay
    - Fallback: default route interface

    Args:
        pid: Target process PID (string).
        target_port: The port the target connects to (e.g. 13328).
        tcp_conns: TCP connection list from get_tcp_table().
        pid_exe_map: PID→exe map from get_pid_exe_map().
        known_proxies: Optional {"exe.exe": "Display Name"} dict.
        scapy_conf: Optional scapy.config.conf for Npcap interface names.
        vpn_patterns: Optional VPN NIC name patterns (default: common VPNs).

    Returns:
        DetectionResult with ALL candidates ranked by priority.
    """
    result = DetectionResult(pid=pid)

    if not tcp_conns:
        return result

    try:
        pid_int = int(pid)
    except (ValueError, TypeError):
        return result

    # Npcap interfaces (optional)
    npcap_ifaces = {}
    if scapy_conf:
        npcap_ifaces, result.loopback_name = _get_npcap_interfaces(scapy_conf)
        # Fallback: default route interface
        from ._winapi import get_default_route_ip
        route_ip = get_default_route_ip()
        if route_ip and route_ip in npcap_ifaces:
            result.fallback_iface = npcap_ifaces[route_ip]
        elif npcap_ifaces:
            result.fallback_iface = next(iter(npcap_ifaces.values()))

    # Pass 1: Collect all local ports for self-connection filtering
    target_local_ports = {c.local_port for c in tcp_conns if c.pid == pid_int}

    # Pass 2: Classify ESTABLISHED connections
    direct_conns = []
    localhost_conns = []

    for c in tcp_conns:
        if c.pid != pid_int or c.state != _TCP_STATE_ESTAB:
            continue

        # Direct: remote is target_port on a non-localhost address
        if c.remote_port == target_port and not is_localhost(c.remote_ip):
            direct_conns.append(c)

        # Proxy: remote is localhost (excluding self-connections)
        elif is_localhost(c.remote_ip):
            if c.remote_port in target_local_ports:
                continue
            localhost_conns.append(c)

    # Build candidates — direct first
    if direct_conns:
        local_ip = direct_conns[0].local_ip
        iface = npcap_ifaces.get(local_ip) if npcap_ifaces else None

        if not iface and scapy_conf:
            iface = _find_vpn_interface(scapy_conf, local_ip, vpn_patterns)

        result.candidates.append(CandidateTarget(
            type="direct",
            interface=iface or result.fallback_iface,
            port=target_port,
            connections=len(direct_conns),
        ))

    # Build candidates — proxy (all ports, ranked by connection count)
    if localhost_conns:
        proxy_ports = Counter(c.remote_port for c in localhost_conns)

        for port, count in proxy_ports.most_common():
            pid_str, exe_name, proxy_name = _find_listener(
                tcp_conns, pid_exe_map, port, known_proxies)
            result.candidates.append(CandidateTarget(
                type="proxy",
                interface=result.loopback_name,
                port=port,
                process=exe_name,
                process_pid=pid_str,
                connections=count,
                proxy_name=proxy_name,
            ))

    # Fallback
    if not result.candidates and result.fallback_iface:
        result.candidates.append(CandidateTarget(
            type="direct",
            interface=result.fallback_iface,
            port=target_port,
            connections=0,
        ))

    return result
