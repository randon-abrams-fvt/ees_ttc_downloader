"""Read-only inventory of Linux CAN and Ethernet-like interfaces."""

import socket
import sys
from dataclasses import dataclass
from pathlib import Path

ARPHRD_ETHER = 1
ARPHRD_CAN = 280


@dataclass(frozen=True)
class Interface:
    name: str
    transport: str


def list_interfaces(sys_class_net: Path = Path("/sys/class/net")) -> list[Interface]:
    if sys.platform != "linux":
        raise OSError("interface inventory requires Linux")

    interfaces = []
    for _, name in socket.if_nameindex():
        try:
            link_type = int((sys_class_net / name / "type").read_text().strip())
        except (OSError, ValueError) as exc:
            raise OSError(f"cannot read link type for interface {name!r}: {exc}") from exc

        if link_type == ARPHRD_CAN:
            interfaces.append(Interface(name, "can"))
        elif link_type == ARPHRD_ETHER:
            interfaces.append(Interface(name, "ethernet"))
    return sorted(interfaces, key=lambda interface: interface.name)
