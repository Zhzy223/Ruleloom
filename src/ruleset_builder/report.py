import json
from pathlib import Path


def package_license(name, specs):
    pending = [name]
    seen = set()
    inputs = set()
    while pending:
        ref = pending.pop()
        if ref in seen:
            continue
        seen.add(ref)
        if ref in specs:
            for op in ("union", "intersection", "difference"):
                pending.extend(specs[ref].get(op, []))
        else:
            inputs.add(ref)
    if inputs & {"block:hagezi_multi", "block:anti_ad"}:
        return "GPL-3.0-only"
    terms = {
        "dlc": "MIT",
        "operator": "MIT",
        "dnsmasq": "WTFPL",
        "custom": "LicenseRef-MITNC-1.1",
        "iana": "LicenseRef-IANA",
        "net": "LicenseRef-NetworkData",
        "tranco": "LicenseRef-Tranco",
    }
    return " AND ".join(sorted({terms[r.split(":")[0]] for r in inputs}))


def report(args, probes):
    out = args.out.resolve()
    for root in (
        Path("dist").resolve(),
        *[d for d in args.manifest.resolve().parents if d.name == "dist"],
    ):
        if out.is_relative_to(root):
            raise ValueError("Keep reports outside dist")
    data = json.loads(args.manifest.read_text())
    pkgs = data["packages"]
    old = (
        json.loads(args.previous.read_text())["packages"]
        if args.previous and args.previous.exists()
        else {}
    )
    catalog = [
        "# Ruleloom · Catalog",
        "",
        "MRS for Mihomo / Concord. For Shadowrocket load **all** linked parts in each row.",
        "",
    ]
    truth = [
        "# Ruleloom · Routing probes",
        "",
        "match = included · miss = excluded · first_miss = included, but an earlier layer wins",
        "",
        "| Package | Assertion | Inputs |",
        "|---|---|---|",
    ]

    def links(path, label):
        return f"[{label}](https://raw.githubusercontent.com/{args.repo}/release/dist/{path}) · [CDN](https://cdn.jsdelivr.net/gh/{args.repo}@release/dist/{path})"

    for i, group in enumerate(data["order_contract"], 1):
        catalog.extend(
            [
                f"## Layer {i}",
                "",
                "| Package | Rules | MRS bytes | License | Raw / jsDelivr | Shadowrocket | Mobile |",
                "|---|---:|---:|---|---|---|---|",
            ]
        )
        for name in group:
            p = pkgs[name]
            m = p["clients"]["mihomo"]
            parts = p.get("required_files") or [p["recommended"]]
            sr = " · ".join(
                links(
                    f,
                    f"{'DOMAIN-SET' if '/domainset/' in f else 'RULE-SET'} {j}/{len(parts)}",
                )
                for j, f in enumerate(parts, 1)
            )
            catalog.append(
                f"| `{name}` | {p['count']} | {p['bytes'][m]} | {p['license']} | {links(m, 'MRS')} | {sr} | {p.get('mobile_alternative', '—')} |"
            )
            for key, values in probes.get(name, {}).items():
                truth.append(
                    f"| `{name}` | {key} | "
                    + ", ".join(f"`{v}`" for v in values)
                    + " |"
                )
        catalog.append("")
    deltas = []
    for name in sorted(pkgs.keys() | old.keys()):
        count = pkgs.get(name, {}).get("count", 0)
        delta = count - old.get(name, {}).get("count", 0)
        if delta:
            deltas.append(f"| {name} | {count} | {delta:+d} |")
    notes = [
        "# Ruleloom",
        "",
        f"Mihomo {data['mihomo']} · DLC `{data['dlc_commit']}`",
        "",
        "Added: " + (", ".join(sorted(pkgs.keys() - old.keys())) or "—"),
        "",
        "Removed: " + (", ".join(sorted(old.keys() - pkgs.keys())) or "—"),
        "",
        *(
            ["| Package | Rules | Δ |", "|---|---:|---:|", *deltas]
            if deltas
            else ["No rule count changes."]
        ),
    ]
    notes.extend(
        [
            "",
            "Verify after extraction: `(cd dist && sha256sum -c SHA256SUMS)`",
            "",
            "## Snapshots (SHA-256)",
            "",
        ]
    )
    notes.extend(
        f"- [{k}]({s['url']}) `{s['sha256']}`" for k, s in data["sources"].items()
    )
    out.mkdir(exist_ok=True, parents=True)
    for filename, lines in [
        ("CATALOG.md", catalog),
        ("PROBES.md", truth),
        ("release-notes.md", notes),
    ]:
        (out / filename).write_text("\n".join(lines).rstrip() + "\n")


def validate_licenses(packages, specs):
    for name, pkg in packages.items():
        if pkg.get("license") != package_license(name, specs):
            raise ValueError(f"Incorrect package license: {name}")
