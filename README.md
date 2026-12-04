# TTC firmware downloader for Linux

Initial Python CLI for embedded Linux systems with SocketCAN and Ethernet.
This project currently **does not discover devices, transmit packets, or
update firmware**. The update protocol and target behavior still need
verification before implementing device communication.

Python 3.10 or later is required. From the repository root, without installing:

```sh
PYTHONPATH=src python3 -m ttc_downloader interfaces
PYTHONPATH=src python3 -m ttc_downloader interfaces --transport can
PYTHONPATH=src python3 -m ttc_downloader interfaces --transport ethernet
python3 -m unittest discover -s tests
```

The command reads Linux interface names and `/sys/class/net/*/type`. `can`
means Linux ARPHRD_CAN; `ethernet` means ARPHRD_ETHER, which can include
non-physical or wireless interfaces. This is an interface inventory, not
proof that an adapter, link, multicast route, or target is usable.

The separate reverse-engineering repository contains the protocol evidence;
its conclusions are static and not a verified flashing specification.
