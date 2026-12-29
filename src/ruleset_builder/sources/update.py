import re
import subprocess
import time
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml

from . import fetch


def latest(name, entry, scratch):
    if "repo" in entry:
        result = subprocess.run(
            ["git", "ls-remote", "--exit-code", entry["repo"], entry["ref"]],
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        )
        (value,) = [
            sha
            for sha, ref in (line.split() for line in result.stdout.splitlines())
            if ref == entry["ref"]
        ]
        if not re.fullmatch("[a-f0-9]{40}", value):
            raise ValueError(name)
        return value
    fetch.download(entry["latest"], scratch, entry.get("user_agent"))
    text = scratch.read_text().strip()
    if name == "tranco" and re.fullmatch("[A-Z0-9]+", text):
        return text
    if name == "apnic":
        year = max(re.findall(r'href="(\d{4})/"', text))
        fetch.download(entry["latest"] + year + "/", scratch, entry.get("user_agent"))
        return max(
            re.findall(r'href="delegated-apnic-(\d{8})\.gz"', scratch.read_text())
        )
    raise ValueError(name)


def _within_interval(name, cached, interval):
    return any(
        p.exists() and time.time() - p.stat().st_mtime < interval
        for p in (cached, fetch.CACHE / f"{name}.request")
    )


def update(run):
    candidate = deepcopy(fetch.LOCK)
    with TemporaryDirectory(dir=".local/tmp") as tmp:
        root = Path(tmp)
        paths = {}
        for name, entry in candidate["sources"].items():
            if "snapshot" in entry and entry.get("min_interval_sec"):
                raise ValueError(f"Invalid source config: {name}")
            cached = fetch.CACHE / name
            if (
                entry.get("min_interval_sec")
                and "snapshot" not in entry
                and cached.exists()
                and _within_interval(name, cached, entry["min_interval_sec"])
                and fetch.digest(cached) == entry["sha256"]
            ):
                paths[name] = fetch.fetch(
                    name, fetch.source_url(entry), True, entry["sha256"]
                )
                continue
            if "snapshot" in entry:
                entry["snapshot"] = latest(name, entry, root / "index")
                if entry["snapshot"] == fetch.SOURCES[name]["snapshot"]:
                    paths[name] = fetch.fetch(name, fetch.URLS[name], False)
                    continue
            stage = root / name
            fetch.download(fetch.source_url(entry), stage, entry.get("user_agent"))
            data = stage.read_bytes()
            fetch.validate(name, data, entry, refresh=True)
            entry["sha256"] = sha256(data).hexdigest()
            paths[name] = stage
        run(root / "dist", paths, True, sources=candidate["sources"])
        lock = root / "sources.lock.yaml"
        lock.write_text(yaml.safe_dump(candidate, sort_keys=False))
        # Keep the previous cache recoverable until the lock swap succeeds.
        fetch.CACHE.mkdir(parents=True, exist_ok=True)
        previous = {}
        try:
            for name, stage in paths.items():
                dest = fetch.CACHE / name
                if stage == dest:
                    continue
                backup = root / (name + ".old")
                if dest.exists():
                    backup.hardlink_to(dest)
                previous[dest] = backup
                stage.replace(dest)
            lock.replace(fetch.LOCK_PATH)
        except OSError:
            for dest, backup in previous.items():
                if backup.exists():
                    backup.replace(dest)
                else:
                    dest.unlink(missing_ok=True)
            raise
