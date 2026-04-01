"""
sniffbridge — PID to sniff interface, solved.
==============================================

You have a PID. You want to sniff its packets. Which network interface
should you use? No existing Python package answers this. sniffbridge does.

Quick Start::

    from sniffbridge import find_pid, classify

    pid = find_pid("MyApp.exe")
    result = classify(pid, target_port=13328)

    for c in result.candidates:
        print(f"{c.type}: {c.interface}:{c.port} ({c.proxy_name})")
"""

import sys

__version__ = "0.1.0"

if sys.platform != 'win32':
    raise EnvironmentError(
        "sniffbridge requires Windows (Npcap + Windows TCP table APIs). "
        f"Current platform: {sys.platform}"
    )

from ._winapi import get_tcp_table, get_pid_exe_map, get_default_route_ip
from .models import CandidateTarget, DetectionResult, TcpConnection
from .detect import classify_connections, is_localhost, DEFAULT_VPN_PATTERNS


def find_pid(exe_name: str):
    """Find the PID of a running process by executable name.

    Returns PID as string, or None if not found.
    """
    for pid, exe in get_pid_exe_map().items():
        if exe.lower() == exe_name.lower():
            return str(pid)
    return None


def classify(
    pid,
    target_port: int,
    known_proxies: dict = None,
    scapy_conf=None,
    vpn_patterns: list = None,
):
    """Classify a process's network path and return sniff candidates.

    This is the main entry point. Queries the OS for TCP connections
    and process info, then classifies the target's network topology.

    Args:
        pid: Target process PID (string or int).
        target_port: The port your target connects to.
        known_proxies: Optional {"exe.exe": "Display Name"} for proxy identification.
        scapy_conf: Optional scapy.config.conf for Npcap interface matching.
        vpn_patterns: Optional VPN NIC name patterns.

    Returns:
        DetectionResult with ranked candidates.
    """
    pid_str = str(pid)
    tcp_conns = get_tcp_table()
    pid_exe_map = get_pid_exe_map()

    return classify_connections(
        pid=pid_str,
        target_port=target_port,
        tcp_conns=tcp_conns,
        pid_exe_map=pid_exe_map,
        known_proxies=known_proxies,
        scapy_conf=scapy_conf,
        vpn_patterns=vpn_patterns,
    )
