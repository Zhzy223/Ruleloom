import csv
from io import StringIO
from ipaddress import ip_network

from ..ir import domain, ip

LAN = {
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
}


def networks(text, version):
    rows = []
    for record in csv.DictReader(StringIO(text)):
        reach = record["Globally Reachable"].split("[")[0].strip()
        term = record.get("Termination Date", "").strip()
        if not reach and term and term != "N/A":
            reach = "False"
        if reach not in ("True", "False", "N/A", ""):
            raise ValueError(reach)
        for raw in record["Address Block"].split(","):
            net = ip_network(raw.split()[0])
            if net.version != version or not net.prefixlen:
                raise ValueError(net)
            rows.append((net.prefixlen, str(net), reach))
    result = {"lan": [], "reserved": []}
    seen = [ip.MAPPED, ip.NAT64] if version == 6 else []
    for _, name, reach in sorted(rows, reverse=True):
        span = [ip.block(name)]
        if reach == "False":
            key = "lan" if name in LAN else "reserved"
            result[key] += ip.combine(span, seen, "difference")
        seen = ip.normalize(seen + span)
    return {k: ip.normalize(v) for k, v in result.items()}


def private(text):
    return {
        ("suffix", domain.canonical(r["Name"].strip()))
        for r in csv.DictReader(StringIO(text))
        if r["Name"].strip().lower() != "onion." and "(DEPRECATED)" not in r["Name"]
    }
