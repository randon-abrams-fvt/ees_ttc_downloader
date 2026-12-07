# TTC firmware downloader for Linux

Early-stage Python CLI for embedded Linux systems with SocketCAN and Ethernet.
It inventories interfaces and inspects Intel HEX and S3 files offline. It currently
**does not discover devices, transmit packets, or update firmware**.

Python 3.10 or later is required. From the repository root, without installing:

```sh
PYTHONPATH=src python3 -m ttc_downloader interfaces
PYTHONPATH=src python3 -m ttc_downloader interfaces --transport can
PYTHONPATH=src python3 -m ttc_downloader interfaces --transport ethernet
PYTHONPATH=src python3 -m ttc_downloader inspect-hex path/to/image.hex
PYTHONPATH=src python3 -m ttc_downloader inspect-srec path/to/image.srec
python3 -m unittest discover -s tests
```

The command reads Linux interface names and `/sys/class/net/*/type`. `can`
means Linux ARPHRD_CAN; `ethernet` means ARPHRD_ETHER, which can include
non-physical or wireless interfaces. This is an interface inventory, not
proof that an adapter, link, multicast route, or target is usable.

`inspect-hex` accepts data, EOF, and extended-linear-address records. It
requires an EOF record and rejects malformed checksums, unsupported record
types, and data following EOF rather than silently ignoring them. Overlapping
records use the last data written. Its displayed CRC-32 is calculated
separately for each contiguous fragment with initial value zero; it is not a
device CRC or target compatibility check. `inspect-srec` accepts S3 data with
an optional S0 header and S5/S6 record count and requires an S7 termination.
Unlike the original application, it rejects S3 checksum errors rather than
warning and continuing. It reports the S7 entry point but does not validate
or execute it. Binary/CODESYS images, target-specific memory maps,
descriptors, and signatures are not yet handled. The CRC-32 and CRC-64
primitives are static reconstructions and have not been verified on a device.

`ttc_downloader.udp_protocol` provides an offline codec for selected UDP
memory read/write, flash erase/write, and memory CRC packets. It does not open
sockets or perform transfers. The decoder checks packet shape, command, node,
and applicable echoed fields, but cannot establish the sender's identity or
distinguish stale replies. The formats are based on static analysis and have
not been checked against a device or capture.

The separate reverse-engineering repository contains the protocol evidence;
its conclusions are static and not a verified flashing specification.
