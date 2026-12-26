import re
from functools import lru_cache

import idna

SHARED = {
    "core.windows.net",
    "cloudflarestorage.com",
    "r2.cloudflarestorage.com",
    "storage.googleapis.com",
    "s3.amazonaws.com",
    "blob.core.windows.net",
    "cloudflareanycast.net",
    "cloudflareglobal.net",
    "cloudflarecn.net",
    "cloudflarestaging.com",
    "cloudflareprod.com",
    "cloudflareip.com",
    "livekit.cloud",
    "cloudfront.net",
    "amazonaws.com",
    "akamai.net",
    "akamaized.net",
    "akamaihd.net",
    "edgesuite.net",
    "fastly.net",
    "cloudflare.net",
    "workers.dev",
    "pages.dev",
    "github.io",
    "blogspot.com",
    "vercel.app",
    "netlify.app",
    "azureedge.net",
    "gstatic.com",
    "run.app",
    "gateway.dev",
    "0emm.com",
    "azurecontainer.io",
    "kaggleusercontent.com",
    "dropboxusercontent.com",
    "notionusercontent.com",
    "azureedge.us",
    "googleapis.com",
    "googleusercontent.com",
}


LDH = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


@lru_cache(maxsize=250000)
def canonical(value):
    if len(value) <= 253 and all(
        LDH.fullmatch(x) and x[2:4] != "--" for x in value.split(".")
    ):
        return value
    name = (
        idna.encode(value, uts46=True, std3_rules=True, transitional=False)
        .decode()
        .removesuffix(".")
    )
    if not name or len(name) > 253:
        raise ValueError(value)
    return name


class PSL:
    def __init__(self, text, allow=()):
        self.allow = set(allow)
        self.private = set()
        private = False
        self.rules = set()
        self.exceptions = set()
        self.wild = set()
        for line in text.splitlines():
            if "BEGIN PRIVATE DOMAINS" in line:
                private = True
            elif "END PRIVATE DOMAINS" in line:
                private = False
            rule = line.partition("//")[0].strip()
            if rule:
                dest = (
                    self.exceptions
                    if rule.startswith("!")
                    else self.wild
                    if rule.startswith("*.")
                    else self.rules
                )
                key = canonical(rule.lstrip("!*."))
                dest.add(key)
                if private:
                    self.private.add(("*." if rule.startswith("*.") else "") + key)

    def public(self, name):
        return name not in self.exceptions and (
            "." not in name or name in self.rules or name.partition(".")[2] in self.wild
        )

    def check(self, kind, name, private=False):
        if kind not in ("full", "suffix") or canonical(name) != name:
            raise ValueError(name)
        if kind == "suffix" and (
            any(x in SHARED for x in parents(name))
            or (
                (self.public(name) or name in self.wild)
                and not private
                and not (
                    name in self.allow
                    and (
                        name in self.private
                        or "*." + name in self.private
                        or "*." + name.partition(".")[2] in self.private
                    )
                )
            )
        ):
            raise ValueError(f"Unsafe suffix: {name}")


def covers(a, b):
    kind, x = a
    return a == b or kind == "suffix" and (b[1] == x or b[1].endswith("." + x))


def prune(rows):
    trie = {}
    out = set()
    for kind, name in sorted(rows, key=lambda r: (r[1].count("."), r[0] != "suffix")):
        node = trie
        for label in reversed(name.split(".")):
            node = node.setdefault(label, {})
            if None in node:
                break
        else:
            if kind == "suffix":
                node[None] = True
            out.add((kind, name))
    return out


def parents(name):
    while name:
        yield name
        name = name.partition(".")[2]


def covered(rows, by):
    suffix = {x for k, x in by if k == "suffix"}
    return {r for r in rows if r in by or any(x in suffix for x in parents(r[1]))}


def combine(a, b, op):
    if op == "union":
        return prune(a | b)
    common = covered(a, b)
    if op == "intersection":
        return prune(common | covered(b, a))
    if op != "difference":
        raise ValueError(op)
    if blocked := covered(b, a - common):
        raise ValueError(
            f"Domain subtraction would require an exception: {sorted(blocked)[:20]}"
        )
    return a - common


def subset_ancestors(name, specs):
    seen = set()
    while parent := specs[name].get("subset_of"):
        if parent in seen:
            raise ValueError("Cyclic subset")
        seen.add(parent)
        name = parent
    return seen


def conflicts(groups, specs=None):
    specs = specs or {n: {} for n in groups}
    ancestors = {n: subset_ancestors(n, specs) for n in groups}
    index = {}
    for owner, rows in groups.items():
        for kind, name in rows:
            index.setdefault(name, []).append((kind, owner))
    overrides = set()
    invalid = []
    for owner, rows in groups.items():
        for mode, name in sorted(rows):
            chain = [specs[owner].get("polarity", "direct")]
            for parent in parents(name):
                for kind, other in sorted(
                    index.get(parent, []),
                    key=lambda item: (specs[item[1]].get("layer", 0), item[1]),
                ):
                    if kind == "full" and parent != name:
                        continue
                    high, low = specs[owner], specs[other]
                    if (
                        owner == other
                        or other in ancestors[owner]
                        or owner in ancestors[other]
                        or other in high.get("members", ())
                        or owner in low.get("members", ())
                    ):
                        continue
                    # A fallback duplicate cannot override an intervening parent
                    # when the identical rule already wins above both layers.
                    if (
                        parent != name
                        and high.get("layer", 0) > low.get("layer", 0)
                        and any(
                            k == mode
                            and not specs[first].get("optional")
                            and not specs[first].get("members")
                            and specs[first].get("layer", 0) < low.get("layer", 0)
                            and specs[first].get("polarity", "direct")
                            == high.get("polarity", "direct")
                            and {owner, other}
                            <= set(specs[first].get("allow_overrides", ()))
                            for k, first in index[name]
                        )
                    ):
                        continue
                    # Check every enclosing suffix before accepting pairwise overrides.
                    polarity = low.get("polarity", "direct")
                    if polarity != chain[-1]:
                        if polarity in chain:
                            raise ValueError(f"A/B/A reversal at {name}")
                        chain.append(polarity)
                    if high.get("polarity", "direct") == low.get("polarity", "direct"):
                        if (
                            other in high.get("allow_overrides", ())
                            and high["layer"] < low["layer"]
                        ):
                            overrides.add((owner, other, name))
                            continue
                        if (
                            owner in low.get("allow_overrides", ())
                            and low["layer"] < high["layer"]
                        ):
                            if parent != name:
                                overrides.add((other, owner, name))
                            continue
                    if parent == name:
                        invalid.append((owner, other, name))
                        continue
                    if high.get("layer", 0) >= low.get(
                        "layer", 0
                    ) or other not in high.get("allow_overrides", []):
                        invalid.append((owner, other, name))
                    else:
                        overrides.add((owner, other, name))
    if invalid:
        raise ValueError(f"Domain overlap: {invalid[0]}")
    return [
        {"package": a, "overrides": b, "witness": x} for a, b, x in sorted(overrides)
    ]


def disjoint(rows, protected):
    """Drop both covered rules and suffixes containing protected hosts."""
    enclosing = {
        ("suffix", parent) for _, host in protected for parent in parents(host)
    }
    return rows - enclosing - covered(rows, protected)
