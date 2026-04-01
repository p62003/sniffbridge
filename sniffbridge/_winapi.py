"""
sniffbridge._winapi — Windows API via ctypes
=============================================
Direct calls to iphlpapi.dll and kernel32.dll.
Zero subprocess, zero external dependencies.

Provides:
    get_tcp_table()        → List of TCP connections (IPv4 + IPv6)
    get_pid_exe_map()      → {pid: exe_name} for all running processes
    get_default_route_ip() → Local IP of the default route interface
"""

import ctypes
import ctypes.wintypes as _wt
import socket
import struct
from typing import Dict, List, Optional

from .models import TcpConnection

# ── DLL handles ──────────────────────────────────────────────────────

_iphlpapi = ctypes.windll.iphlpapi
_kernel32 = ctypes.windll.kernel32

# ── Constants ────────────────────────────────────────────────────────

_AF_INET = 2
_AF_INET6 = 23
_TCP_TABLE_OWNER_PID_ALL = 5
_NO_ERROR = 0
_ERR_INSUFFICIENT_BUF = 122
_TH32CS_SNAPPROCESS = 0x02
_INVALID_HANDLE = _wt.HANDLE(-1).value
_MAX_RETRIES = 3

# TCP states
TCP_STATE_LISTEN = 2
TCP_STATE_ESTAB = 5


# ── Struct definitions ───────────────────────────────────────────────

class _MIB_TCPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ('dwState',      _wt.DWORD),
        ('dwLocalAddr',  _wt.DWORD),
        ('dwLocalPort',  _wt.DWORD),
        ('dwRemoteAddr', _wt.DWORD),
        ('dwRemotePort', _wt.DWORD),
        ('dwOwningPid',  _wt.DWORD),
    ]


class _MIB_TCP6ROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ('ucLocalAddr',     ctypes.c_ubyte * 16),
        ('dwLocalScopeId',  _wt.DWORD),
        ('dwLocalPort',     _wt.DWORD),
        ('ucRemoteAddr',    ctypes.c_ubyte * 16),
        ('dwRemoteScopeId', _wt.DWORD),
        ('dwRemotePort',    _wt.DWORD),
        ('dwState',         _wt.DWORD),
        ('dwOwningPid',     _wt.DWORD),
    ]


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ('dwSize',              _wt.DWORD),
        ('cntUsage',            _wt.DWORD),
        ('th32ProcessID',       _wt.DWORD),
        ('th32DefaultHeapID',   ctypes.c_size_t),
        ('th32ModuleID',        _wt.DWORD),
        ('cntThreads',          _wt.DWORD),
        ('th32ParentProcessID', _wt.DWORD),
        ('pcPriClassBase',      ctypes.c_long),
        ('dwFlags',             _wt.DWORD),
        ('szExeFile',           ctypes.c_wchar * 260),
    ]


class _MIB_IPFORWARDROW(ctypes.Structure):
    _fields_ = [
        ('dwForwardDest',      _wt.DWORD),
        ('dwForwardMask',      _wt.DWORD),
        ('dwForwardPolicy',    _wt.DWORD),
        ('dwForwardNextHop',   _wt.DWORD),
        ('dwForwardIfIndex',   _wt.DWORD),
        ('dwForwardType',      _wt.DWORD),
        ('dwForwardProto',     _wt.DWORD),
        ('dwForwardAge',       _wt.DWORD),
        ('dwForwardNextHopAS', _wt.DWORD),
        ('dwForwardMetric1',   _wt.DWORD),
        ('dwForwardMetric2',   _wt.DWORD),
        ('dwForwardMetric3',   _wt.DWORD),
        ('dwForwardMetric4',   _wt.DWORD),
        ('dwForwardMetric5',   _wt.DWORD),
    ]


class _MIB_IPADDRROW(ctypes.Structure):
    _fields_ = [
        ('dwAddr',      _wt.DWORD),
        ('dwIndex',     _wt.DWORD),
        ('dwMask',      _wt.DWORD),
        ('dwBCastAddr', _wt.DWORD),
        ('dwReasmSize', _wt.DWORD),
        ('unused1',     ctypes.c_ushort),
        ('wType',       ctypes.c_ushort),
    ]


# ── Private helpers ──────────────────────────────────────────────────

def _query_tcp_table(af: int, row_cls, parse_row) -> List[TcpConnection]:
    """Generic TCP table query for both IPv4 and IPv6.

    Args:
        af: Address family (_AF_INET or _AF_INET6)
        row_cls: ctypes Structure class for the row type
        parse_row: Callable(row) → TcpConnection
    """
    conns = []
    for _ in range(_MAX_RETRIES):
        size = _wt.DWORD(0)
        _iphlpapi.GetExtendedTcpTable(
            None, ctypes.byref(size), False,
            af, _TCP_TABLE_OWNER_PID_ALL, 0)
        buf = (ctypes.c_byte * size.value)()
        ret = _iphlpapi.GetExtendedTcpTable(
            buf, ctypes.byref(size), False,
            af, _TCP_TABLE_OWNER_PID_ALL, 0)
        if ret == _NO_ERROR:
            break
        if ret != _ERR_INSUFFICIENT_BUF:
            return conns
    else:
        return conns

    n = _wt.DWORD.from_buffer_copy(buf, 0).value
    off = ctypes.sizeof(_wt.DWORD)
    rsz = ctypes.sizeof(row_cls)
    for i in range(n):
        row = row_cls.from_buffer_copy(buf, off + i * rsz)
        conns.append(parse_row(row))
    return conns


def _parse_v4_row(r: _MIB_TCPROW_OWNER_PID) -> TcpConnection:
    return TcpConnection(
        state=r.dwState,
        local_ip=socket.inet_ntoa(struct.pack('<I', r.dwLocalAddr)),
        local_port=socket.ntohs(r.dwLocalPort & 0xFFFF),
        remote_ip=socket.inet_ntoa(struct.pack('<I', r.dwRemoteAddr)),
        remote_port=socket.ntohs(r.dwRemotePort & 0xFFFF),
        pid=r.dwOwningPid,
    )


def _parse_v6_row(r: _MIB_TCP6ROW_OWNER_PID) -> TcpConnection:
    return TcpConnection(
        state=r.dwState,
        local_ip=socket.inet_ntop(socket.AF_INET6, bytes(r.ucLocalAddr)),
        local_port=socket.ntohs(r.dwLocalPort & 0xFFFF),
        remote_ip=socket.inet_ntop(socket.AF_INET6, bytes(r.ucRemoteAddr)),
        remote_port=socket.ntohs(r.dwRemotePort & 0xFFFF),
        pid=r.dwOwningPid,
    )


def _query_table_with_retry(api_fn, size_arg_pos, buf_arg_pos, *args):
    """Generic buffer-retry pattern for iphlpapi table queries."""
    size = _wt.DWORD(0)
    call_args = list(args)
    call_args[size_arg_pos] = ctypes.byref(size)
    call_args[buf_arg_pos] = None
    api_fn(*call_args)

    buf = (ctypes.c_byte * size.value)()
    call_args[buf_arg_pos] = buf
    call_args[size_arg_pos] = ctypes.byref(size)
    if api_fn(*call_args) == _NO_ERROR:
        return buf
    return None


# ── Public API ───────────────────────────────────────────────────────

def get_tcp_table() -> List[TcpConnection]:
    """Get all TCP connections (IPv4 + IPv6) via GetExtendedTcpTable."""
    conns = []
    try:
        conns.extend(_query_tcp_table(_AF_INET, _MIB_TCPROW_OWNER_PID, _parse_v4_row))
    except OSError:
        pass
    try:
        conns.extend(_query_tcp_table(_AF_INET6, _MIB_TCP6ROW_OWNER_PID, _parse_v6_row))
    except OSError:
        pass
    return conns


def get_pid_exe_map() -> Dict[int, str]:
    """Get {pid: exe_name} for all running processes via CreateToolhelp32Snapshot."""
    result = {}
    snap = _kernel32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if snap == _INVALID_HANDLE:
        return result
    try:
        pe = _PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        if _kernel32.Process32FirstW(snap, ctypes.byref(pe)):
            while True:
                result[pe.th32ProcessID] = pe.szExeFile
                if not _kernel32.Process32NextW(snap, ctypes.byref(pe)):
                    break
    finally:
        _kernel32.CloseHandle(snap)
    return result


def get_default_route_ip() -> Optional[str]:
    """Get the local IP of the default route interface.

    Uses GetBestRoute (interface index) + GetIpAddrTable (index → IP).
    """
    try:
        route = _MIB_IPFORWARDROW()
        if _iphlpapi.GetBestRoute(0, 0, ctypes.byref(route)) != _NO_ERROR:
            return None
        target_idx = route.dwForwardIfIndex

        size = _wt.DWORD(0)
        _iphlpapi.GetIpAddrTable(None, ctypes.byref(size), False)
        buf = (ctypes.c_byte * size.value)()
        if _iphlpapi.GetIpAddrTable(buf, ctypes.byref(size), False) != _NO_ERROR:
            return None

        n = _wt.DWORD.from_buffer_copy(buf, 0).value
        off = ctypes.sizeof(_wt.DWORD)
        rsz = ctypes.sizeof(_MIB_IPADDRROW)
        for i in range(n):
            row = _MIB_IPADDRROW.from_buffer_copy(buf, off + i * rsz)
            if row.dwIndex == target_idx:
                ip = socket.inet_ntoa(struct.pack('<I', row.dwAddr))
                if ip != '127.0.0.1' and ip != '0.0.0.0':
                    return ip
    except OSError:
        pass
    return None
