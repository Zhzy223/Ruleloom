import re
from hashlib import sha256
from itertools import islice
from pathlib import Path

import yaml

from .ir import domain, ip
from .verify import parse

ALLOWANCES = Path("shrink-allowances.yaml")
SHRINK_REPORT = Path(".local/reports/shrink-diff.md")
SHA256_RE = re.compile(r"[a-f0-9]{64}")
SAMPLE_LIMIT = 20


def load_allowances(path=ALLOWANCES):
    if not path.exists():
        return {}
    data = yaml.safe_load(path.read_text()) or {}
    if not isinstance(data, dict):
        raise TypeError(path)
    for name, item in data.items():
        if not isinstance(name, str) or not isinstance(item, dict):
            raise TypeError(f"Invalid shrink allowance: {name}")
        keys = set(item)
        if keys == {"old_sha256", "new_sha256", "reason"}:
            old_sha, new_sha, reason = (
                item["old_sha256"],
                item["new_sha256"],
                item["reason"],
            )
            if (
                not isinstance(old_sha, str)
                or not SHA256_RE.fullmatch(old_sha)
                or not isinstance(new_sha, str)
                or not SHA256_RE.fullmatch(new_sha)
                or not isinstance(reason, str)
                or not reason.strip()
            ):
                raise ValueError(f"Invalid shrink allowance: {name}")
        elif keys == {"from", "to"}:
            if (
                type(item["from"]) is not int
                or type(item["to"]) is not int
                or item["from"] < item["to"]
            ):
                raise ValueError(f"Invalid shrink allowance: {name}")
        else:
            raise ValueError(f"Invalid shrink allowance: {name}")
    return data


def ip_loss(old_rows, new_rows):
    old_norm = ip.normalize(old_rows)
    new_norm = ip.normalize(new_rows)
    lost = ip.combine(old_norm, new_norm, "difference")
    if not lost:
        return None
    failures = []
    for version in (4, 6):
        old_f = [r for r in old_norm if r[0] == version]
        lost_f = [r for r in lost if r[0] == version]
        if not old_f or not lost_f:
            continue
        old_addrs = sum(hi - lo for _, lo, hi in old_f)
        lost_addrs = sum(hi - lo for _, lo, hi in lost_f)
        old_cidrs = [ip.block(c) for c in ip.cidrs(old_f)]
        affected = i = j = 0
        while i < len(old_cidrs) and j < len(lost_f):
            _, clo, chi = old_cidrs[i]
            _, llo, lhi = lost_f[j]
            if chi <= llo:
                i += 1
            elif lhi <= clo:
                j += 1
            else:
                affected += 1
                i += 1
        if lost_addrs * 10 > old_addrs or affected * 10 > len(old_cidrs):
            failures.append(
                {
                    "family": version,
                    "old_addrs": old_addrs,
                    "lost_addrs": lost_addrs,
                    "old_cidrs": len(old_cidrs),
                    "affected_cidrs": affected,
                    "sample": list(islice(ip.cidrs(lost_f), SAMPLE_LIMIT)),
                }
            )
    return failures or None


def _suffix_creditable(name, psl=None):
    if "." not in name or any(p in domain.SHARED for p in domain.parents(name)):
        return False
    if psl is not None and (psl.public(name) or name in psl.wild):
        try:
            psl.check("suffix", name)
        except ValueError:
            return False
    return True


def domain_loss(old_rows, new_rows, psl=None):
    if not old_rows:
        return None
    credited_suffixes = {
        r for r in new_rows if r[0] == "suffix" and _suffix_creditable(r[1], psl)
    }
    retained = (old_rows & new_rows) | domain.covered(old_rows, credited_suffixes)
    lost = old_rows - retained
    if len(lost) * 10 > len(old_rows):
        return {
            "old_count": len(old_rows),
            "new_count": len(new_rows),
            "lost_count": len(lost),
            "sample": [
                f"+.{host}" if kind == "suffix" else host
                for kind, host in sorted(lost)[:SAMPLE_LIMIT]
            ],
        }
    return None


def _load_checksums(root):
    sums_path = root / "SHA256SUMS"
    if not sums_path.exists():
        return None
    sums = {}
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ValueError(f"Invalid SHA256SUMS row: {line}")
        want, rel = parts[0], parts[1].removeprefix("./")
        if rel in sums:
            raise ValueError(f"Duplicate SHA256SUMS row: {rel}")
        sums[rel] = want
    manifest_path = root / "manifest.json"
    if "manifest.json" in sums and manifest_path.exists():
        actual = sha256(manifest_path.read_bytes()).hexdigest()
        if actual != sums["manifest.json"]:
            raise ValueError("Baseline SHA256SUMS mismatch: manifest.json")
    return sums


def _format_ip_section(name, old_n, new_n, losses, old_sha=None, new_sha=None):
    summary = ", ".join(
        f"v{item['family']} addrs {item['lost_addrs']}/{item['old_addrs']} "
        f"cidrs {item['affected_cidrs']}/{item['old_cidrs']}"
        for item in losses
    )
    msg = f"{name} semantic shrink ({old_n} -> {new_n}: {summary})"
    lines = [f"## `{name}` (ipcidr)", "", f"- Counts: {old_n} -> {new_n}"]
    if old_sha:
        lines.append(f"- `old_sha256`: `{old_sha}`")
    if new_sha:
        lines.append(f"- `new_sha256`: `{new_sha}`")
    for item in losses:
        lines.append(
            f"- IPv{item['family']}: lost {item['lost_addrs']}/{item['old_addrs']} addresses; "
            f"affected {item['affected_cidrs']}/{item['old_cidrs']} old CIDRs"
        )
        lines.extend(f"  - `{entry}`" for entry in item["sample"])
    return msg, "\n".join(lines)


def _format_domain_section(name, old_n, new_n, loss, old_sha=None, new_sha=None):
    msg = (
        f"{name} semantic shrink ({old_n} -> {new_n}: "
        f"lost {loss['lost_count']}/{loss['old_count']})"
    )
    lines = [
        f"## `{name}` (domain)",
        "",
        f"- Counts: {old_n} -> {new_n}",
        f"- Uncovered: {loss['lost_count']}/{loss['old_count']}",
    ]
    if old_sha:
        lines.append(f"- `old_sha256`: `{old_sha}`")
    if new_sha:
        lines.append(f"- `new_sha256`: `{new_sha}`")
    lines.extend(f"  - `{entry}`" for entry in loss["sample"])
    return msg, "\n".join(lines)


def _write_report(report_path, sections):
    report_path.parent.mkdir(parents=True, exist_ok=True)
    header = (
        "# Shrink check failed\n\n"
        "Publication was skipped. Review each affected package below, fix the recipe "
        "or source, or record an exact `old_sha256`/`new_sha256` entry in "
        "`shrink-allowances.yaml`.\n\n"
    )
    report_path.write_text(header + "\n\n".join(sections) + "\n", encoding="utf-8")


def _exact_allowed(allowed, old_sha, new_sha):
    return (
        isinstance(allowed, dict)
        and new_sha is not None
        and allowed.get("old_sha256") == old_sha
        and allowed.get("new_sha256") == new_sha
    )


def check_shrink(
    previous,
    current,
    allowances=None,
    *,
    previous_root=None,
    current_root=None,
    current_rows=None,
    previous_rows=None,
    psl=None,
    report_path=None,
):
    allowances = allowances or {}
    prev_sums = _load_checksums(previous_root) if previous_root is not None else None
    messages = []
    sections = []
    for name, pkg in sorted(previous["packages"].items()):
        if name not in current["packages"]:
            msg = f"Removed package: {name}"
            messages.append(msg)
            sections.append(f"## `{name}`\n\n- {msg}")
            continue
        curr_pkg = current["packages"][name]
        old_kind = pkg.get("type") or pkg.get("behavior")
        new_kind = curr_pkg.get("type") or curr_pkg.get("behavior")
        if old_kind and new_kind and old_kind != new_kind:
            msg = f"Package type changed: {name} ({old_kind} -> {new_kind})"
            messages.append(msg)
            sections.append(f"## `{name}`\n\n- {msg}")
            continue
        previous_count = pkg["count"]
        current_count = curr_pkg["count"]
        if type(previous_count) is not int or type(current_count) is not int:
            raise ValueError(f"Invalid package count: {name}")
        rel = f"mihomo/{old_kind}/{name}.txt"
        has_listed_text = (
            previous_root is not None
            and old_kind in ("domain", "ipcidr")
            and rel in pkg.get("files", ())
        )
        allowed = allowances.get(name)
        if has_listed_text:
            old_path = previous_root / rel
            if not old_path.is_file():
                raise ValueError(f"Missing baseline rule file: {rel}")
            old_bytes = old_path.read_bytes()
            old_sha = sha256(old_bytes).hexdigest()
            if prev_sums is not None and prev_sums.get(rel) != old_sha:
                raise ValueError(f"Baseline SHA256SUMS mismatch: {rel}")
            curr_bytes = (
                (current_root / rel).read_bytes() if current_root is not None else None
            )
            curr_sha = (
                sha256(curr_bytes).hexdigest() if curr_bytes is not None else None
            )
            if curr_bytes is not None and old_bytes == curr_bytes:
                if previous_count != current_count:
                    raise ValueError(
                        f"Baseline count mismatch: {name} ({previous_count} != {current_count})"
                    )
                continue
            old_parsed, parsed_count = parse(old_kind, old_bytes)
            if parsed_count != previous_count:
                raise ValueError(
                    f"Baseline count mismatch: {name} ({parsed_count} != {previous_count})"
                )
            if current_rows and name in current_rows:
                new_parsed = current_rows[name][1]
            elif curr_bytes is not None:
                new_parsed, _ = parse(old_kind, curr_bytes)
            else:
                raise ValueError(f"Missing candidate rule data: {name}")
            if old_kind == "ipcidr":
                losses = ip_loss(old_parsed, new_parsed)
                if losses and not _exact_allowed(allowed, old_sha, curr_sha):
                    msg, section = _format_ip_section(
                        name, previous_count, current_count, losses, old_sha, curr_sha
                    )
                    messages.append(msg)
                    sections.append(section)
            else:
                loss = domain_loss(old_parsed, new_parsed, psl=psl)
                if loss and not _exact_allowed(allowed, old_sha, curr_sha):
                    msg, section = _format_domain_section(
                        name, previous_count, current_count, loss, old_sha, curr_sha
                    )
                    messages.append(msg)
                    sections.append(section)
            continue
        if (
            previous_root is None
            and previous_rows is not None
            and current_rows is not None
            and name in previous_rows
            and name in current_rows
        ):
            row_kind, old_parsed = previous_rows[name]
            new_kind_row, new_parsed = current_rows[name]
            if row_kind != new_kind_row:
                msg = f"Package type changed: {name} ({row_kind} -> {new_kind_row})"
                messages.append(msg)
                sections.append(f"## `{name}`\n\n- {msg}")
                continue
            if row_kind == "ipcidr":
                losses = ip_loss(old_parsed, new_parsed)
                if losses:
                    msg, section = _format_ip_section(
                        name, previous_count, current_count, losses
                    )
                    messages.append(msg)
                    sections.append(section)
            else:
                loss = domain_loss(old_parsed, new_parsed, psl=psl)
                if loss:
                    msg, section = _format_domain_section(
                        name, previous_count, current_count, loss
                    )
                    messages.append(msg)
                    sections.append(section)
            continue
        if current_count * 10 < previous_count * 9:
            if (
                isinstance(allowed, dict)
                and "from" in allowed
                and "to" in allowed
                and allowed["from"] == previous_count
                and current_count >= allowed["to"]
            ):
                continue
            msg = (
                f"{name} shrank >10% ({previous_count} -> {current_count}), "
                "review before --skip-shrink-check"
            )
            messages.append(msg)
            sections.append(f"## `{name}`\n\n- {msg}")
    if messages:
        if report_path is not None:
            _write_report(report_path, sections)
        raise ValueError("; ".join(messages))
    if report_path is not None:
        report_path.unlink(missing_ok=True)
