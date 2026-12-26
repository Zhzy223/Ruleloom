import tarfile
from dataclasses import dataclass
from pathlib import PurePosixPath


@dataclass(frozen=True)
class Fact:
    kind: str
    value: str
    attrs: frozenset[str]
    source: str
    line: int


def archive(path):
    with tarfile.open(path) as tar:
        files = {}
        for m in tar:
            p = PurePosixPath(m.name)
            if not m.isfile() or p.parent.name != "data":
                continue
            if p.name in files:
                raise ValueError(f"Duplicate DLC member: {p.name}")
            files[p.name] = tar.extractfile(m).read().decode()
        return files


class DLC:
    def __init__(self, files):
        self.lists = {name.lower(): [] for name in files}
        for name, text in files.items():
            name = name.lower()
            for no, line in enumerate(text.splitlines(), 1):
                fields = line.partition("#")[0].split()
                if not fields:
                    continue
                item, *tags = fields
                kind, sep, value = item.partition(":")
                if not sep:
                    kind, value = "domain", item
                if (
                    kind not in {"include", "domain", "keyword", "regexp", "full"}
                    or not value
                    or any(len(t) < 2 or t[0] not in "@&" for t in tags)
                ):
                    raise ValueError(f"{name}:{no}: {line}")
                attrs = frozenset(t[1:] for t in tags if t.startswith("@"))
                fact = Fact(kind, value, attrs, name, no)
                self.lists[name].append(fact)
                for tag in tags:
                    if tag.startswith("&"):
                        if kind == "include":
                            raise ValueError(f"Affiliated include: {name}:{no}")
                        self.lists.setdefault(tag[1:].lower(), []).append(fact)

    def expand(self, name, stack=()):
        name = name.lower()
        seen = set()
        if name in stack or name not in self.lists:
            raise ValueError(f"Invalid include: {stack} -> {name}")
        for fact in self.lists[name]:
            if fact.kind != "include":
                if fact not in seen:
                    seen.add(fact)
                    yield fact
                continue
            for child in self.expand(fact.value, stack + (name,)):
                if (
                    all(
                        (a.removeprefix("-") in child.attrs) != a.startswith("-")
                        for a in fact.attrs
                    )
                    and child not in seen
                ):
                    seen.add(child)
                    yield child
