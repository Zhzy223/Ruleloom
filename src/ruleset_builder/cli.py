import argparse
import json
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml

from .emit import render
from .report import package_license, report, validate_licenses
from .resolve import plan, resolve
from .sources.fetch import (
    SOURCES,
    TOOL,
    URLS,
    VERSION,
    digest,
    fetch,
    install,
    source_url,
)
from .sources.update import update
from .verify import check_parts, parse_shadowrocket, probes, roundtrip

DIST = Path("dist")
ALLOWANCES = Path("shrink-allowances.yaml")


BASELINE = Path(".local/cache/previous-manifest.json")


def verify_checksums(root, expected):
    sums = root / "SHA256SUMS"
    if not sums.exists():
        raise ValueError("Missing SHA256SUMS")
    seen = set()
    for line in sums.read_text(encoding="utf-8").splitlines():
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ValueError(f"Invalid SHA256SUMS row: {line}")
        want, rel = parts[0], parts[1].removeprefix("./")
        if rel in seen or rel not in expected or digest(root / rel) != want:
            raise ValueError(f"SHA256SUMS mismatch: {rel}")
        seen.add(rel)
    if seen != expected:
        raise ValueError(f"Incomplete SHA256SUMS: {expected ^ seen}")


def load_allowances(path=ALLOWANCES):
    if not path.exists():
        return {}
    data = yaml.safe_load(path.read_text()) or {}
    if not isinstance(data, dict):
        raise TypeError(path)
    for name, item in data.items():
        if (
            not isinstance(name, str)
            or not isinstance(item, dict)
            or type(item.get("from")) is not int
            or type(item.get("to")) is not int
            or item["from"] < item["to"]
        ):
            raise ValueError(f"Invalid shrink allowance: {name}")
    return data


def check_shrink(previous, current, allowances=None):
    allowances = allowances or {}
    for name, pkg in previous["packages"].items():
        if name not in current["packages"]:
            raise ValueError(f"Removed package: {name}")
        current_count = current["packages"][name]["count"]
        previous_count = pkg["count"]
        if current_count * 10 < previous_count * 9:
            allowed = allowances.get(name)
            if (
                isinstance(allowed, dict)
                and allowed.get("from") == previous_count
                and current_count >= allowed["to"]
            ):
                continue
            raise ValueError(f"{name} shrank >10%, review before --skip-shrink-check")


def run(root, paths, build, skip=False, sources=SOURCES):
    specs = plan(Path("recipes"))
    counts = Counter()
    packages, audit, overrides = resolve(paths, specs, counts)
    all_specs = specs
    specs = {k: specs[k] for k in packages}
    for rule in overrides:
        if specs[rule["package"]]["layer"] >= specs[rule["overrides"]]["layer"]:
            raise ValueError(rule)
    order = [
        # Route to individual products before their optional aggregate.
        sorted(
            (n for n, s in specs.items() if s["layer"] == layer),
            key=lambda n: (bool(specs[n]["members"]), n),
        )
        for layer in sorted({s["layer"] for s in specs.values()})
    ]
    if {n for group in order for n in group} != packages.keys():
        raise ValueError("Incomplete order contract")
    for item in audit:
        counts[item["package"], item["reason"], item["source"]] += 1
    totals = Counter()
    for (_, reason, _), count in counts.items():
        totals[reason] += count
    manifest = {
        "mihomo": VERSION,
        "dlc_commit": sources["dlc"]["snapshot"],
        "sources": {
            k: {"url": source_url(sources[k]), "sha256": digest(p)}
            for k, p in paths.items()
        },
        "schema_version": 1,
        "tool_sha256": digest(TOOL),
        "overrides": overrides,
        "order_contract": order,
        "optional": sorted(n for n, s in specs.items() if s.get("optional")),
        "excluded_rules": audit,
        "exclusion_counts": totals,
        "exclusion_summary": [
            {"package": pkg, "reason": reason, "source": source, "count": count}
            for (pkg, reason, source), count in sorted(counts.items())
            if count
        ],
        "packages": {},
    }
    decoded = {}
    for name, (kind, rows) in sorted(packages.items()):
        spec = specs[name]
        files = render(name, kind, rows, spec.get("bundle", False))
        parts = []
        for path, data in files.items():
            dest = root / path
            if build:
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data)
            actual_data = dest.read_bytes()
            if path.startswith("shadowrocket/domainset/"):
                parts.append(parse_shadowrocket("domainset", actual_data))
            elif (
                path.startswith("shadowrocket/")
                and parse_shadowrocket(path.split("/")[1], actual_data) != rows
            ):
                raise ValueError(f"SR mismatch: {path}")
            if actual_data != data:
                raise ValueError(dest)
        txt = root / f"mihomo/{kind}/{name}.txt"
        result, count = roundtrip(txt, kind, rows, build)
        if kind == "domain":
            check_parts(parts, rows, count)
        decoded[name] = (kind, result)
        sr = "ip" if kind == "ipcidr" else "domain"
        manifest["packages"][name] = {
            "license": package_license(name, all_specs),
            "type": kind,
            "behavior": kind,
            "format": "mrs",
            "composed_of": spec["members"],
            "layer": spec["layer"],
            "polarity": spec.get("polarity", "direct"),
            "tags": spec.get("tags", []),
            "optional": spec.get("optional", False),
            "clients": {
                "concord": f"mihomo/{kind}/{name}.mrs",
                "mihomo": f"mihomo/{kind}/{name}.mrs",
                "shadowrocket": [p for p in files if p.startswith("shadowrocket/")],
            },
            "count": count,
            "mrs_count": count,
            "recommended": f"shadowrocket/{sr}/{name}.list",
            "files": [*files, f"mihomo/{kind}/{name}.mrs"],
        }
        pkg = manifest["packages"][name]
        if "subset_of" in spec:
            pkg["subset_of"] = spec["subset_of"]
        if name in ("cn-lite", "reject-ads-lite") and count > 15000:
            raise ValueError(f"{name} exceeds mobile budget")
        if txt.with_suffix(".mrs").stat().st_size > 10_000_000:
            raise ValueError(name)
        if kind == "domain" and count > 10000:
            pkg["recommended"] = f"shadowrocket/domainset/{name}.list"
            if name in ("cn", "reject-ads"):
                pkg["mobile_alternative"] = name + "-lite"
            pkg["domainset_parts"] = [
                f for f in files if f.startswith("shadowrocket/domainset/")
            ]
            pkg["required_files"] = pkg["domainset_parts"]
            pkg["warning"] = (
                "RULE-SET omitted above 10000 rules. Load all domainset_parts together."
            )
        pkg["bytes"] = {f: (root / f).stat().st_size for f in pkg["files"]}
        if pkg["recommended"] not in pkg["files"]:
            raise ValueError(name)
        print(name, count)
    validate_licenses(manifest["packages"], all_specs)
    probes(decoded, order, set(manifest["optional"]))
    expected = {f for pkg in manifest["packages"].values() for f in pkg["files"]}
    actual = {
        p.relative_to(root).as_posix()
        for p in root.rglob("*")
        if p.is_file() and p not in (root / "manifest.json", root / "SHA256SUMS")
    }
    if actual != expected:
        raise ValueError(f"Unexpected inventory: {actual ^ expected}")
    baseline = DIST / "manifest.json" if build else BASELINE
    if baseline.exists() and not skip:
        check_shrink(json.loads(baseline.read_text()), manifest, load_allowances())
    data = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    path = root / "manifest.json"
    if build:
        path.write_bytes(data)
    if path.read_bytes() != data:
        raise ValueError(path)
    expected.add("manifest.json")
    if build:
        (root / "SHA256SUMS").write_text(
            "".join(f"{digest(root / rel)}  ./{rel}\n" for rel in sorted(expected)),
            encoding="utf-8",
        )
    verify_checksums(root, expected)
    print("MRS roundtrips and golden probes passed")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "command", choices=["fetch-tools", "build", "verify", "update", "report"]
    )
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--skip-shrink-check", action="store_true")
    parser.add_argument("--manifest", type=Path, default=DIST / "manifest.json")
    parser.add_argument("--previous", type=Path)
    parser.add_argument("--repo", default="Zhzy223/Ruleloom")
    parser.add_argument("--out", type=Path, default=Path("release-docs"))
    args = parser.parse_args()
    if args.command == "report":
        report(args, yaml.safe_load(Path("tests/golden/probes.yaml").read_text()))
        return
    Path(".local/tmp").mkdir(parents=True, exist_ok=True)
    if args.command == "update" and (args.offline or args.skip_shrink_check):
        parser.error("update requires online access and shrink checks")
    install(args.offline)
    if args.command == "update":
        update(run)
        return
    if args.command == "fetch-tools":
        return
    paths = {k: fetch(k, url, args.offline) for k, url in URLS.items()}
    if args.command == "verify":
        run(DIST, paths, False, args.skip_shrink_check)
        return
    with TemporaryDirectory(dir=".local/tmp") as tmp:
        stage = Path(tmp) / "dist"
        run(stage, paths, True, args.skip_shrink_check)
        old = Path(tmp) / "previous"
        if DIST.exists():
            if (DIST / "manifest.json").exists():
                BASELINE.write_bytes((DIST / "manifest.json").read_bytes())
            DIST.rename(old)
        try:
            stage.rename(DIST)
        except OSError:
            if old.exists():
                old.rename(DIST)
            raise
