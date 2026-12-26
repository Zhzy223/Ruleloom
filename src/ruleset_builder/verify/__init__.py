import subprocess
from ipaddress import ip_address
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml
import zstandard

from ..ir import domain, ip
from ..sources.fetch import TOOL


def parse(kind, data):
    if not data.endswith(b"\n") or b"\r" in data:
        raise ValueError("Expected LF lines")
    lines = [x for x in data.decode("ascii").split("\n")[:-1] if not x.startswith("#")]
    if not lines or len(lines) != len(set(lines)):
        raise ValueError("Empty or duplicate rules")
    if kind == "domain":
        rows = set()
        for line in lines:
            value = line.removeprefix("+.")
            if domain.canonical(value) != value:
                raise ValueError(line)
            rows.add(("suffix" if line != value else "full", value))
        if len({v for _, v in rows}) != len(rows):
            raise ValueError("Redundant domain pair")
        return rows, len(lines)
    rows = ip.normalize(ip.block(x) for x in lines)
    if set(ip.cidrs(rows)) != set(lines):
        raise ValueError("Noncanonical IP rules")
    return rows, len(lines)


def convert(kind, fmt, src, dst):
    result = subprocess.run(
        [TOOL, "convert-ruleset", kind, fmt, src, dst],
        timeout=60,
        capture_output=True,
        check=True,
    )
    if result.stdout or result.stderr:
        raise ValueError(result.stdout + result.stderr)


def roundtrip(txt, kind, expected, build):
    rows, count = parse(kind, txt.read_bytes())
    if rows != expected:
        raise ValueError(txt)
    mrs = txt.with_suffix(".mrs")
    if build:
        convert(kind, "text", txt, mrs)
    with (
        mrs.open("rb") as f,
        zstandard.ZstdDecompressor(max_window_size=64 * 1024**2).stream_reader(
            f
        ) as reader,
    ):
        header = reader.read(13)
        size = len(header)
        while chunk := reader.read(1024 * 1024):
            size += len(chunk)
            if size > 64 * 1024**2:
                raise ValueError("MRS exceeds 64 MiB")
    if (
        header[:5] != b"MRS\x01" + bytes([kind == "ipcidr"])
        or len(header) != 13
        or int.from_bytes(header[5:], "big") != count
    ):
        raise ValueError(f"MRS header/count: {mrs}")
    with TemporaryDirectory(dir=".local/tmp") as tmp:
        out = Path(tmp) / "decoded"
        convert(kind, "mrs", mrs, out)
        decoded, _ = parse(kind, out.read_bytes())
    if decoded != rows:
        raise ValueError(f"MRS mismatch: {mrs}")
    return decoded, count


def probes(packages, order, optional=()):
    def matches(rows, host):
        return ("full", host) in rows or any(
            ("suffix", p) in rows for p in domain.parents(host)
        )

    def first(host):
        return next(
            (
                n
                for layer in order
                for n in layer
                if n not in optional
                and packages[n][0] == "domain"
                and matches(packages[n][1], host)
            ),
            None,
        )

    for name, (kind, rows) in packages.items():
        if kind == "ipcidr" and ip.combine(rows, [ip.MAPPED, ip.NAT64], "intersection"):
            raise ValueError(f"Forbidden translation prefix: {name}")
    checks_by_name = yaml.safe_load(Path("tests/golden/probes.yaml").read_text())
    if checks_by_name.keys() != packages.keys():
        raise ValueError(
            f"Probe inventory mismatch: {checks_by_name.keys() ^ packages.keys()}"
        )
    for name, checks in checks_by_name.items():
        kind, rows = packages[name]
        for action, values in checks.items():
            if action == "first_miss" and kind == "domain":
                earlier = set()
                for layer in order:
                    if name in layer:
                        break
                    earlier.update(layer)
                for host in values:
                    if not matches(rows, host) or first(host) not in earlier:
                        raise ValueError(f"{name}: expected earlier match for {host}")
                continue
            if action not in ("match", "miss"):
                raise ValueError(action)
            for x in values:
                if kind == "domain":
                    hit = matches(rows, x)
                else:
                    addr = ip_address(x)
                    hit = any(
                        v == addr.version and lo <= int(addr) < hi for v, lo, hi in rows
                    )
                if hit != (action == "match"):
                    raise ValueError(f"{name}: expected {action} for {x}")


def parse_shadowrocket(subdir, text):
    if isinstance(text, bytes):
        text = text.decode("ascii")
    if (
        subdir not in {"domainset", "domain", "bundle", "ip"}
        or not text.endswith("\n")
        or "\r" in text
        or "\ufeff" in text
        or "+." in text
    ):
        raise ValueError("Invalid Shadowrocket format")
    rows = []
    for line in text.split("\n")[:-1]:
        if line.startswith("#"):
            continue
        if subdir == "domainset":
            kind = "suffix" if line.startswith(".") else "full"
            value = line.removeprefix(".")
        elif subdir == "ip":
            mode, value, flag = line.split(",")
            span = ip.block(value)
            if (
                flag != "no-resolve"
                or mode != ("IP-CIDR" if span[0] == 4 else "IP-CIDR6")
                or list(ip.cidrs([span])) != [value]
            ):
                raise ValueError(line)
            rows.append(span)
            continue
        else:
            mode, value = line.split(",")
            if mode not in ("DOMAIN", "DOMAIN-SUFFIX"):
                raise ValueError(line)
            kind = "full" if mode == "DOMAIN" else "suffix"
        if domain.canonical(value) != value:
            raise ValueError(line)
        rows.append((kind, value))
    if subdir == "domainset" and len({x for _, x in rows}) != len(rows):
        raise ValueError("Redundant domain pair")
    if not rows or len(set(rows)) != len(rows):
        raise ValueError("Empty or duplicate SR rules")
    return ip.normalize(rows) if subdir == "ip" else set(rows)


def check_parts(parts, rows, count):
    seen = set()
    for part in parts:
        if len(part) > 100000 or not seen.isdisjoint(part):
            raise ValueError("Oversized or overlapping DOMAIN-SET")
        seen.update(part)
    if sum(map(len, parts)) != count or seen != rows:
        raise ValueError("Incomplete DOMAIN-SET")
