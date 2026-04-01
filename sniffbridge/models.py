"""
sniffbridge.models — Data classes
=================================
Pure data containers with no logic dependencies.
"""

from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class TcpConnection:
    """A single TCP connection from the OS table."""
    state: int
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    pid: int


@dataclass
class CandidateTarget:
    """A candidate sniff target discovered by detection."""
    type: str                               # "direct" | "proxy"
    interface: Optional[str] = None         # Npcap interface name
    port: int = 0                           # Port for BPF filter
    process: Optional[str] = None           # Proxy exe name
    process_pid: Optional[str] = None       # Proxy PID
    connections: int = 0                    # Number of matching connections
    proxy_name: Optional[str] = None        # Human-readable proxy name


@dataclass
class DetectionResult:
    """Result of network detection — all candidates ranked by priority."""
    pid: Optional[str] = None
    candidates: List[CandidateTarget] = field(default_factory=list)
    loopback_name: Optional[str] = None
    fallback_iface: Optional[str] = None
