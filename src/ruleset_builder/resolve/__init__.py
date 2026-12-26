import re
from graphlib import TopologicalSorter
from pathlib import Path

import yaml

from ..ir import domain, ip
from ..sources import fetch, iana, regional
from ..sources.dlc import DLC, archive

OPS = ("union", "intersection", "difference")


def protected_packages(specs, policy):
    return {
        name
        for name, spec in specs.items()
        if spec["type"] == "domain"
        and spec.get("publish", True)
        and spec.get("polarity") != "reject"
        and (spec.get("layer", 0) <= 4 or name not in policy.get("allow_overrides", ()))
    }


def plan(folder):
    specs = {
        p.stem: yaml.safe_load(p.read_text()) for p in sorted(folder.glob("*.yaml"))
    }
    flags = {"optional", "composite", "bundle", "publish", "filter_unsafe"}
    lists = {"allow_overrides", "exclude_attrs", "tags", "exclude_dlc", "require_attrs"}
    graph = {}
    for name, s in specs.items():
        if (
            not isinstance(s, dict)
            or set(s) - {"type", *OPS, *flags, *lists, "subset_of", "layer", "polarity"}
            or s.get("type") not in ("domain", "ipcidr")
            or not s.get("union")
        ):
            raise ValueError(name)
        if (
            type(s.setdefault("layer", 0)) is not int
            or s["layer"] < 0
            or s.get("polarity", "direct")
            not in ("direct", "proxy", "reject", "neutral")
        ):
            raise ValueError(name)
        for k in flags:
            if type(s.get(k, False)) is not bool:
                raise ValueError(k)
        if s.get("bundle") and s["type"] != "domain":
            raise ValueError(name)
        for k in lists:
            if not isinstance(s.get(k, []), list) or not all(
                isinstance(x, str) and x for x in s.get(k, [])
            ):
                raise ValueError(k)
        if set(s.get("allow_overrides", [])) - specs.keys():
            raise ValueError(name)
        graph[name] = set()
        if s.get("polarity") == "reject":
            if s["type"] != "domain":
                raise ValueError(name)
            graph[name].update(protected_packages(specs, s))
        if "subset_of" in s:
            parent = s["subset_of"]
            if (
                not isinstance(parent, str)
                or parent not in specs
                or specs[parent]["type"] != s["type"]
            ):
                raise ValueError(name)
            graph[name].add(parent)
        for op in OPS:
            refs = s.get(op, [])
            if not isinstance(refs, list):
                raise TypeError(name)
            for ref in refs:
                if not isinstance(ref, str) or not re.fullmatch(
                    r"(?:(?:block|iana|dlc|custom|net|operator|dnsmasq|tranco):)?[a-z0-9!_-]+",
                    ref,
                ):
                    raise ValueError(ref)
                if ref.startswith("block:") and (
                    s["type"] != "domain" or ref[6:] not in fetch.BLOCKS
                ):
                    raise ValueError(ref)
                if ":" not in ref:
                    if ref not in specs or specs[ref]["type"] != s["type"]:
                        raise ValueError(ref)
                    graph[name].add(ref)
    ordered = {k: specs[k] for k in TopologicalSorter(graph).static_order()}
    for n, s in ordered.items():
        if parent := s.get("subset_of"):
            target = specs[parent]
            if (
                s.get("polarity", "direct") != target.get("polarity", "direct")
                or s["layer"] > target["layer"]
            ):
                raise ValueError(f"Invalid subset policy: {n}")
        s["members"] = sorted(
            {r for r in s["union"] if r in specs} if s.get("composite") else set()
        )
        if s.get("composite") and not s["members"]:
            raise ValueError(n)
    return ordered


def custom(name, kind):
    for line in Path(f"custom/{name}.txt").read_text().splitlines():
        text = line.partition("#")[0].strip()
        if not text:
            continue
        mode, _, value = text.partition(":")
        if mode == "cidr" and kind == "ipcidr":
            yield ip.block(value)
        elif mode in ("suffix", "full") and kind == "domain":
            yield mode, domain.canonical(value)
        else:
            raise ValueError(line)


def resolve(paths, specs=None, counts=None):
    specs = specs or plan(Path("recipes"))
    allow = {x for _, x in custom("psl-first-party-allow", "domain")}
    excluded = {x for _, x in custom("ai-exclude", "domain")}
    psl = domain.PSL(paths["psl"].read_text(), allow)
    cn_sld = set(custom("psl-cn-sld-allow", "domain")) if "cn" in specs else set()
    if not cn_sld <= {("suffix", x) for x in ("edu.cn", "gov.cn", "mil.cn")}:
        raise ValueError("Invalid CN SLD")
    dlc = DLC(archive(paths["dlc"]))
    special = iana.private(paths["special"].read_text())
    registry = {"private-domain": special}
    for v in (4, 6):
        for key, rows in iana.networks(paths[f"v{v}"].read_text(), v).items():
            registry.setdefault(key, []).extend(rows)
    registry["reserved"] += [ip.block("224.0.0.0/4"), ip.block("ff00::/8")]
    exact = set(custom("psl-exact", "domain"))
    packages = {}
    audit = []
    original = {}

    archives = {}

    def member(group, key):
        if group not in archives:
            archives[group] = regional.members(group, paths[group].read_bytes())
        return archives[group][key]

    def source(ref, kind):
        prefix, _, key = ref.partition(":")
        if prefix == "block" and kind == "domain":
            rows = []
            for value in fetch.block_domains(key, paths[key].read_bytes()):
                try:
                    psl.check("suffix", value)
                except ValueError:
                    if counts is not None and s.get("publish", True):
                        counts[name, "unsafe-suffix", ref] += 1
                else:
                    rows.append(("suffix", value))
            return rows
        if prefix == "custom":
            return list(custom(key, kind))
        if prefix == "iana":
            if (key == "private-domain") != (kind == "domain"):
                raise ValueError(ref)
            return registry[key]
        if prefix in ("operator", "net"):
            if kind != "ipcidr":
                raise ValueError(ref)
            if prefix == "net":
                return regional.networks(key, paths[key].read_bytes())
            return regional.prefixes(
                member(prefix, key + ".txt").splitlines(), 6 if key.endswith("6") else 4
            )
        if prefix == "dlc" or ref in ("dnsmasq:accelerated-domains", "tranco:top"):
            if kind != "domain":
                raise ValueError(ref)
            rows = []
            bulk = prefix != "dlc" or key in ("geolocation-cn", "category-cn-expat")
            if prefix == "dnsmasq":
                facts = regional.dnsmasq(member(prefix, regional.DNS))
            elif prefix == "tranco":
                facts = regional.ranked(paths[prefix])
            else:
                facts = dlc.expand(key)
            for f in facts:
                reason = None
                if (f.kind, f.value) in excluded_dlc:
                    reason = "excluded-dlc"
                elif not f.attrs.issuperset(
                    s.get("require_attrs", [])
                ) or f.attrs.intersection(s.get("exclude_attrs", [])):
                    reason = "attribute"
                elif f.kind in ("regexp", "keyword"):
                    reason = f.kind
                else:
                    mode = "full" if f.kind == "full" else "suffix"
                    try:
                        value = domain.canonical(f.value)
                        if prefix == "dlc" and value in excluded:
                            reason = "excluded"
                        elif (
                            prefix == "dlc"
                            and mode == "suffix"
                            and ("full", value) in exact
                        ):
                            reason = "psl-exact"
                            mode = "full"
                        if (bulk or s.get("filter_unsafe")) and reason != "excluded":
                            psl.check(mode, value)
                    except ValueError as error:
                        if not bulk and not s.get("filter_unsafe"):
                            raise
                        reason = (
                            "unsafe-suffix"
                            if str(error).startswith("Unsafe suffix")
                            else "invalid-domain"
                        )
                    else:
                        if reason != "excluded":
                            rows.append((mode, value))
                if reason and s.get("publish", True):
                    audit.append(
                        {
                            "package": name,
                            "reason": reason,
                            "source": f.source,
                            "line": f.line,
                            "kind": f.kind,
                            "value": f.value,
                            "attrs": sorted(f.attrs),
                        }
                    )
            return rows
        return packages[ref][1]

    for name, s in specs.items():
        excluded_dlc = {
            (f.kind, f.value)
            for key in s.get("exclude_dlc", [])
            for f in dlc.expand(key)
        }
        kind = s["type"]
        is_domain = kind == "domain"
        reject = s.get("polarity") == "reject"
        engine = domain if is_domain else ip
        rows = set() if is_domain else []
        raw = set()
        for op in OPS:
            if is_domain and op == "intersection" and not reject:
                rows = domain.prune(rows)
            for ref in s.get(op, []):
                values = source(ref, kind)
                if is_domain:
                    if reject and op == "difference":
                        before = len(rows)
                        rows = domain.disjoint(rows, values)
                        if counts is not None and s.get("publish", True):
                            counts[name, "reject-priority", ref] += before - len(rows)
                        continue
                    for mode, value in values:
                        psl.check(
                            mode,
                            value,
                            (
                                (
                                    name in ("cn", "cn-lite", "cn-tranco")
                                    or (ref == "cn" and op == "intersection")
                                )
                                and (mode, value) in cn_sld
                            )
                            or ref == "iana:private-domain"
                            or (ref in packages and (mode, value) in special),
                        )
                    if op == "union":
                        raw.update(values)
                        rows.update(values)
                        continue
                    if op == "difference" and name in specs.get(ref, {}).get(
                        "allow_overrides", ()
                    ):
                        if (
                            not specs[ref].get("publish", True)
                            or specs[ref]["layer"] >= s["layer"]
                        ):
                            raise ValueError(f"Invalid override: {ref}")
                        # The higher layer handles holes under retained suffixes.
                        rows -= domain.covered(rows, values)
                        raw -= domain.covered(raw, values)
                        continue
                    # Rank only listed ad domains, never all children of a popular site.
                    if reject and op == "intersection" and ref == "tranco:top":
                        rows.intersection_update(values)
                        continue
                    values = domain.prune(values)
                else:
                    values = ip.normalize(values)
                    list(ip.cidrs(values))
                rows = engine.combine(rows, values, op)
        if reject and s.get("publish", True):
            protected = set(custom("reject-must-not-block", "domain"))
            for mode, value in protected:
                psl.check(mode, value)
            before = len(rows)
            rows = domain.disjoint(rows, protected)
            if counts is not None and s.get("publish", True):
                counts[name, "protected", "custom:reject-must-not-block"] += (
                    before - len(rows)
                )
            protected.clear()
            for other in protected_packages(specs, s):
                protected.update(packages[other][1])
            before = len(rows)
            rows = domain.disjoint(rows, protected)
            if counts is not None and s.get("publish", True):
                counts[name, "protected", "functional-packages"] += before - len(rows)
        if is_domain:
            rows = domain.prune(rows)
        parent = s.get("subset_of")
        if parent:
            check_subset(rows, packages[parent][1], engine)
        packages[name] = (kind, rows)
        if not s.get("publish", True):
            continue
        if is_domain:
            original[name] = domain.covered(raw, rows) | rows
        else:
            list(ip.cidrs(rows))
            if ip.combine(rows, [ip.MAPPED, ip.NAT64], "intersection"):
                raise ValueError(f"Forbidden translation prefix: {name}")
            ancestors = domain.subset_ancestors(name, specs)
            for other, (typ, values) in packages.items():
                if (
                    other != name
                    and specs[other].get("publish", True)
                    and other not in ancestors
                    and typ == kind
                    and other not in s.get("members", ())
                    and ip.combine(rows, values, "intersection")
                ):
                    raise ValueError(f"IP overlap: {name}, {other}")
    overrides = domain.conflicts(original, specs)
    audit.sort(key=lambda x: (x["package"], x["source"], x["line"]))
    return (
        {k: v for k, v in packages.items() if specs[k].get("publish", True)},
        audit,
        overrides,
    )


def check_subset(rows, parent, engine):
    normalize = domain.prune if engine is domain else ip.normalize
    rows, parent = normalize(rows), normalize(parent)
    if (
        not rows
        or rows == parent
        or engine.combine(rows, parent, "intersection") != rows
    ):
        raise ValueError("Expected a proper subset")
