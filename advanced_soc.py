import functools
import ipaddress
import re
import time
from typing import Any, Callable, TypeVar, cast

F = TypeVar("F", bound=Callable[..., Any])

def audit_logger(func: F) -> F:
    """Аудирует выполнение функции и безопасно возвращает False при ошибке."""
    @functools.wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        started = time.perf_counter()
        try:
            result = func(*args, **kwargs)
            elapsed = time.perf_counter() - started
            if result is True or (result is not None and result is not False):
                print(f"[AUDIT] {func.__name__}: событие обнаружено ({elapsed:.4f}s)")
            else:
                print(f"[AUDIT] {func.__name__}: угроз не обнаружено ({elapsed:.4f}s)")
            return result
        except Exception as exc:
            elapsed = time.perf_counter() - started
            print(f"[AUDIT] {func.__name__}: ошибка {exc} ({elapsed:.4f}s)")
            return False
    return cast(F, wrapper)

class SecurityEvent:
    def __init__(self, timestamp: str, source_ip: str, event_type: str, severity: int = 1) -> None:
        self.timestamp = timestamp
        self.source_ip = source_ip
        self.event_type = event_type
        self.severity = severity

    @property
    def severity(self) -> int:
        return self._severity

    @severity.setter
    def severity(self, value: int) -> None:
        if not isinstance(value, int) or not 1 <= value <= 5:
            raise ValueError("severity must be an integer from 1 to 5")
        self._severity = value

    @property
    def is_critical(self) -> bool:
        return self.severity >= 4

    @classmethod
    def from_syslog(cls, raw_line: str) -> "SecurityEvent":
        match = re.search(r"^(.*?)\s+\[([^]]+)\].*?\b((?:\d{1,3}\.){3}\d{1,3})\b", raw_line)
        if not match:
            raise ValueError("Invalid syslog line")
        timestamp, event_type, ip = match.groups()
        lower = raw_line.lower()
        severity = 5 if any(x in lower for x in ("sqli", "sql injection", "detected")) else 3 if "failed" in lower or "attack" in lower else 1
        return cls(timestamp, ip, event_type, severity)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SecurityEvent":
        return cls(str(data["timestamp"]), str(data["source_ip"]), str(data["event_type"]), int(data.get("severity", 1)))

    def __repr__(self) -> str:
        return f"SecurityEvent(ip='{self.source_ip}', type='{self.event_type}', severity={self.severity})"

class IPUtils:
    @staticmethod
    def is_private(ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
            if addr.version == 4:
                networks = (
                    ipaddress.ip_network("10.0.0.0/8"),
                    ipaddress.ip_network("172.16.0.0/12"),
                    ipaddress.ip_network("192.168.0.0/16"),
                    ipaddress.ip_network("127.0.0.0/8"),
                )
                return any(addr in network for network in networks)
            return addr.is_private or addr.is_loopback
        except ValueError:
            return False

    @staticmethod
    def mask_ip(ip: str) -> str:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError as exc:
            raise ValueError("Invalid IP address") from exc
        parts = ip.split(".")
        if addr.version == 4:
            return ".".join(parts[:3] + ["***"])
        return str(addr).rsplit(":", 1)[0] + ":***"

class BlacklistManager:
    def __init__(self, initial_ips: list[str] | None = None) -> None:
        self._blocked_ips: set[str] = set(initial_ips) if initial_ips else set()

    def add_ip(self, ip: str) -> None:
        self._blocked_ips.add(ip)

    def remove_ip(self, ip: str) -> None:
        self._blocked_ips.discard(ip)

    def __contains__(self, ip: str) -> bool:
        return ip in self._blocked_ips

    def __len__(self) -> int:
        return len(self._blocked_ips)

    def __repr__(self) -> str:
        return f"BlacklistManager(blocked_count={len(self._blocked_ips)})"
