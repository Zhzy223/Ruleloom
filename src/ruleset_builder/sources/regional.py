import gzip
import json
import tarfile
from io import BytesIO
from ipaddress import ip_address
from itertools import islice
from pathlib import PurePosixPath

from ..ir import ip
from .dlc import Fact

DNS = "accelerated-domains.china.conf"
FILES = {
    "dnsmasq": [DNS],
    "operator": [
        x + ".txt"
        for x in ("china", "china6", "china-rir", "china-rir6", "cernet", "cernet6")
    ],
}


def members(name, data):
    result = {}
    with tarfile.open(fileobj=BytesIO(data), mode="r:gz") as tar:
        for entry in tar:
            p = PurePosixPath(entry.name)
            if entry.isfile() and len(p.parts) == 2 and p.name in FILES[name]:
                if p.name in result:
                    raise ValueError(entry.name)
                result[p.name] = tar.extractfile(entry).read().decode()
    if result.keys() != set(FILES[name]) or not all(result.values()):
        raise ValueError(name)
    return result


def dnsmasq(text):
    for no, line in enumerate(text.splitlines(), 1):
        line = line.partition("#")[0].strip()
        if not line:
            continue
        prefix, value, addr = line.split("/")
        if prefix != "server=" or not value:
            raise ValueError(line)
        ip_address(addr)
        yield Fact("domain", value, frozenset(), DNS, no)


def ranked(path):
    with path.open() as lines:
        yield from tranco(lines)


def tranco(lines, limit=100_000):
    for rank, line in enumerate(islice(lines, limit), 1):
        number, value = line.strip().split(",")
        if number != str(rank) or not value:
            raise ValueError(line)
        yield Fact("domain", value, frozenset(), "tranco", rank)


def prefixes(lines, version):
    rows = [ip.block(line) for line in lines]
    if not rows or any(v != version for v, _, _ in rows):
        raise ValueError(f"Invalid IPv{version} list")
    return rows


TELEGRAM_ASNS = {62041, 62014, 59930, 44907, 211157}


def bgp_prefixes(data, asns, *, validate_all=False):
    # Origin AS only. Registration country is unrelated to routing.
    rows = []
    for line in BytesIO(data):
        prefix, origin = line.split()
        if not origin.isdigit() or not 0 < int(origin) < 2**32 or b"/" not in prefix:
            raise ValueError("Invalid BGP row")
        if validate_all or int(origin) in asns:
            block = ip.block(prefix.decode("ascii"))
            lower, upper = (16, 24) if block[0] == 4 else (28, 48)
            if int(origin) in asns and lower <= int(prefix.split(b"/")[1]) <= upper:
                rows.append(block)
    if not rows:
        raise ValueError("No usable BGP prefixes")
    return ip.normalize(rows)


def networks(name, data):
    if name == "bgptools":
        return bgp_prefixes(data, TELEGRAM_ASNS)
    if name in ("zoom", "zoom6", "telegram_cidr"):
        lines = data.decode("ascii").splitlines()
        if not lines or any("/" not in line for line in lines):
            raise ValueError(f"Invalid {name} prefixes")
        if name == "zoom6":
            return prefixes(lines, 6)
        if name == "telegram_cidr" and {ip.block(x)[0] for x in lines} != {4, 6}:
            raise ValueError("Incomplete Telegram address families")
        return ip.normalize(ip.block(line) for line in lines)
    if name == "fastly":
        obj = json.loads(data)
        return prefixes(obj["addresses"], 4) + prefixes(obj["ipv6_addresses"], 6)
    if name in ("cf4", "cf6"):
        return prefixes(data.decode().splitlines(), int(name[-1]))
    if name != "apnic":
        raise ValueError(name)
    rows = []
    seen = set()
    for line in gzip.decompress(data).decode().splitlines():
        if not line.startswith("apnic|") or line.endswith("|summary"):
            continue
        fields = line.split("|")
        if len(fields) < 7:
            raise ValueError(line)
        _, country, kind, start, size, _, status, *_ = fields
        if status not in ("allocated", "assigned"):
            continue
        if country in {"HK", "MO", "TW"} and kind in {"ipv4", "ipv6"}:
            seen.add((country, kind))
            rows.append(
                ip.ipv4(start, int(size))
                if kind == "ipv4"
                else ip.block(f"{start}/{size}")
            )
    if len(seen) != 6:
        raise ValueError("Incomplete APNIC data")
    return rows
