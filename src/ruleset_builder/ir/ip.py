from heapq import merge
from ipaddress import IPv4Address, IPv6Address, ip_network, summarize_address_range

ADDRESS = {4: IPv4Address, 6: IPv6Address}


def block(value):
    net = ip_network(value)
    lo = int(net.network_address)
    return net.version, lo, lo + net.num_addresses


MAPPED = block("::ffff:0:0/96")
NAT64 = block("64:ff9b::/96")


def ipv4(start, count):
    lo = int(IPv4Address(start))
    if not 0 < count <= 2**32 - lo:
        raise ValueError(count)
    return 4, lo, lo + count


def normalize(rows):
    out = []
    for v, lo, hi in sorted(rows):
        if not 0 <= lo < hi <= 1 << (32 if v == 4 else 128) or v not in ADDRESS:
            raise ValueError((v, lo, hi))
        if out and out[-1][0] == v and out[-1][2] >= lo:
            _, lo, end = out.pop()
            hi = max(end, hi)
        out.append((v, lo, hi))
    return out


def combine(a, b, op):
    # Each normalized input toggles membership at alternating endpoints.
    def events(rows, side):
        for v, lo, hi in rows:
            yield v, lo, side
            yield v, hi, side

    start = mask = 0
    out = []
    for v, x, side in merge(events(normalize(a), 1), events(normalize(b), 2)):
        if (
            mask in {"union": (1, 2, 3), "intersection": (3,), "difference": (1,)}[op]
            and start < x
        ):
            out.append((v, start, x))
        start = x
        mask ^= side
    return normalize(out)


def cidrs(rows):
    for v, lo, hi in normalize(rows):
        addr = ADDRESS[v]
        if (lo == 0 and hi == 1 << (32 if v == 4 else 128)) or (
            v == 6 and lo < MAPPED[2] and hi > MAPPED[1]
        ):
            raise ValueError(f"Unsafe range {addr(lo)}..{addr(hi - 1)}")
        yield from map(str, summarize_address_range(addr(lo), addr(hi - 1)))
