from ..ir import ip


def render(name, kind, rows, bundle=False):
    if kind == "domain":
        ordered = sorted(rows, key=lambda r: (r[1], r[0]))
        text = [("+." if k == "suffix" else "") + x for k, x in ordered]
        ds = [("." if k == "suffix" else "") + x for k, x in ordered]
        rules = [
            ("DOMAIN-SUFFIX," if k == "suffix" else "DOMAIN,") + x for k, x in ordered
        ]
        sr = (
            {"domain": rules, "domainset": ds}
            if len(rules) <= 10000
            else {"domainset": ds}
        )
        if bundle:
            if len(rules) > 10000:
                raise ValueError("Oversized bundle")
            sr["bundle"] = rules
    else:
        text = list(ip.cidrs(rows))
        sr = {
            "ip": [
                ("IP-CIDR6," if ":" in x else "IP-CIDR,") + x + ",no-resolve"
                for x in text
            ]
        }
    if not text:
        raise ValueError(f"Empty package: {name}")
    if sum(len(x) + 1 for x in text) > 10_000_000:
        raise ValueError(f"Invalid package size: {name}")
    files = {f"mihomo/{kind}/{name}.txt": text}
    for key, lines in sr.items():
        limit = 100_000 if key == "domainset" else len(lines)
        for start in range(0, len(lines), limit):
            part = f"-{start // limit + 1}" if start else ""
            files[f"shadowrocket/{key}/{name}{part}.list"] = lines[
                start : start + limit
            ]
    return {
        path: ("\n".join(lines) + "\n").encode("ascii") for path, lines in files.items()
    }
