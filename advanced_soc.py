import functools
import ipaddress
import re
import time
from typing import Any, Callable, Literal, ParamSpec, TypeVar


P = ParamSpec("P")
R = TypeVar("R")
SYSLOG = re.compile(
    r"(?P<timestamp>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})\s+"
    r"\[(?P<event_type>[^\[\]]+)\]\s+(?P<message>.+)"
)
SOURCE_IP = re.compile(r"\bfrom\s+(\d{1,3}(?:\.\d{1,3}){3})(?![\w.])", re.IGNORECASE)
PRIVATE_NETWORKS = tuple(
    ipaddress.IPv4Network(subnet)
    for subnet in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
)


def audit_logger(func: Callable[P, R]) -> Callable[P, R | Literal[False]]:
    """Логирует время и результат аудита; при ошибке возвращает False."""
    @functools.wraps(func)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> R | Literal[False]:
        start = time.perf_counter()
        try:
            result = func(*args, **kwargs)
        except Exception as error:
            elapsed = time.perf_counter() - start
            print(f"[АУДИТ] {func.__name__}: ошибка {type(error).__name__} ({elapsed:.6f} с)")
            return False

        elapsed = time.perf_counter() - start
        status = "обнаружено событие" if result is True or isinstance(result, SecurityEvent) else "выполнено"
        print(f"[АУДИТ] {func.__name__}: {status} ({elapsed:.6f} с)")
        return result

    return wrapper


class SecurityEvent:
    """Событие безопасности с уровнем угрозы от 1 до 5."""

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
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 5:
            raise ValueError("Уровень угрозы должен быть целым числом от 1 до 5")
        self._severity = value

    @property
    def is_critical(self) -> bool:
        return self.severity >= 4

    @classmethod
    def from_syslog(cls, raw_line: str) -> "SecurityEvent":
        """Разбирает строку вида `YYYY-MM-DD HH:MM:SS [ТИП] ... from IPv4`."""
        match = SYSLOG.fullmatch(raw_line.strip())
        if match is None:
            raise ValueError("Ожидается метка времени, тип события и сообщение")

        message = match["message"]
        source = SOURCE_IP.search(message)
        if source is None:
            raise ValueError("В сообщении отсутствует IPv4-адрес источника")
        source_ip = str(ipaddress.IPv4Address(source[1]))

        severity = 1
        if re.search(r"\b(?:sqli|sql injection|attack)\b", message, re.IGNORECASE):
            severity = 5
        elif re.search(r"\bfailed\b", message, re.IGNORECASE):
            severity = 3
        return cls(match["timestamp"], source_ip, match["event_type"], severity)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SecurityEvent":
        return cls(data["timestamp"], data["source_ip"], data["event_type"], data.get("severity", 1))

    def __repr__(self) -> str:
        return f"SecurityEvent(ip={self.source_ip!r}, type={self.event_type!r}, severity={self.severity})"


class IPUtils:
    """Операции с IPv4-адресами."""

    @staticmethod
    def is_private(ip: str) -> bool:
        try:
            address = ipaddress.IPv4Address(ip)
        except ValueError:
            return False
        return any(address in network for network in PRIVATE_NETWORKS)

    @staticmethod
    def mask_ip(ip: str) -> str:
        address = ipaddress.IPv4Address(ip)
        prefix, _, _ = str(address).rpartition(".")
        return f"{prefix}.***"


class BlacklistManager:
    """Хранит множество заблокированных адресов."""

    def __init__(self, initial_ips: list[str] | None = None) -> None:
        self._blocked_ips = set(initial_ips or ())

    def add_ip(self, ip: str) -> None:
        self._blocked_ips.add(ip)

    def remove_ip(self, ip: str) -> None:
        self._blocked_ips.discard(ip)

    def __contains__(self, ip: str) -> bool:
        return ip in self._blocked_ips

    def __len__(self) -> int:
        return len(self._blocked_ips)

    def __repr__(self) -> str:
        return f"BlacklistManager(blocked_count={len(self)})"
