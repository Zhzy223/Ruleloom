import fcntl
import gzip
import os
import platform
import subprocess
import tarfile
import time
import zlib
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from tempfile import NamedTemporaryFile

import idna
import yaml

from ..ir import domain
from . import regional

CACHE = Path(".local/cache")
TOOL = Path(".local/bin/mihomo")
LOCK_PATH = Path("sources.lock.yaml")
LOCK = yaml.safe_load(LOCK_PATH.read_text())
SOURCES = LOCK["sources"]
VERSION = LOCK["mihomo"]["version"]
TOOLS = LOCK["mihomo"]["sha256"]


def source_url(entry):
    snapshot = entry.get("snapshot", "")
    return entry["url"].format(snapshot=snapshot, year=snapshot[:4])


URLS = {k: source_url(v) for k, v in SOURCES.items()}
PINS = {k: v["sha256"] for k, v in SOURCES.items()}


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def validate(name, data, entry=None, *, refresh=False):
    try:
        _validate(
            name, data, entry if entry is not None else SOURCES.get(name, {}), refresh
        )
    except (
        OSError,
        EOFError,
        zlib.error,
        tarfile.TarError,
        KeyError,
        TypeError,
    ) as exc:
        raise ValueError(f"Invalid {name}") from exc


BLOCKS = {
    "hagezi_multi": ("# Number of entries: ", 100000),
    "anti_ad": ("#TOTAL_LINES=", 50000),
}


def block_domains(name, data):
    if data.startswith(b"\xef\xbb\xbf"):
        raise ValueError(f"Invalid {name} domain list")
    try:
        return _block_domains(name, data.decode())
    except (UnicodeError, idna.IDNAError, ValueError) as exc:
        raise ValueError(f"Invalid {name} domain list") from exc


def _block_domains(name, text):
    marker, minimum = BLOCKS[name]
    lines = text.splitlines()
    (declared,) = [
        int(line.removeprefix(marker)) for line in lines if line.startswith(marker)
    ]
    values = [
        domain.canonical(line) for line in lines if line and not line.startswith("#")
    ]
    if (
        declared != len(values)
        or len(set(values)) < minimum
        or any("." not in v for v in values)
    ):
        raise ValueError(f"Invalid {name} domain list")
    return values


def _validate(name, data, entry, refresh):
    if name in ("operator", "dnsmasq", "apnic", "dlc") or name.endswith(".gz"):
        if not data.startswith(b"\x1f\x8b"):
            raise ValueError("Invalid gzip")
        if name == "dlc":
            with tarfile.open(fileobj=BytesIO(gzip.decompress(data)), mode="r:") as tar:
                if not any(
                    m.isfile() and m.name.endswith("/data/geolocation-cn") for m in tar
                ):
                    raise ValueError("Invalid DLC archive")
        elif name.endswith(".gz"):
            gzip.decompress(data)
    if not data:
        raise ValueError("Empty cache")
    if name in BLOCKS:
        block_domains(name, data)
    if name in regional.FILES:
        for key, text in regional.members(name, data).items():
            actual = sha256(text.encode()).hexdigest()
            if refresh:
                entry["members"][key] = actual
            elif actual != entry["members"][key]:
                raise ValueError(f"SHA256 mismatch: {key}")
            if name == "operator":
                regional.prefixes(text.splitlines(), 6 if key.endswith("6.txt") else 4)
            elif not list(regional.dnsmasq(text)):
                raise ValueError(key)
    if name == "zoom6" and len(data.splitlines()) < 2:
        raise ValueError("Incomplete Zoom IPv6 list")
    if name == "zoom" and len(data.splitlines()) < 30:
        raise ValueError("Incomplete Zoom list")
    if name == "bgptools":
        if data.count(b"\n") < 1_000_000:
            raise ValueError("Incomplete BGP table")
        regional.bgp_prefixes(data, regional.TELEGRAM_ASNS, validate_all=True)
    if name in ("cf4", "cf6", "fastly", "apnic", "zoom", "zoom6", "telegram_cidr"):
        regional.networks(name, data)
    if name == "tranco" and (
        not data.startswith(b"1,")
        or not data.rstrip().rsplit(b"\n", 1)[-1].startswith(b"1000000,")
    ):
        raise ValueError("Invalid Tranco snapshot")
    if name == "psl":
        text = data.decode("utf-8")
        if (
            "===BEGIN ICANN DOMAINS===" not in text
            or "===BEGIN PRIVATE DOMAINS===" not in text
        ):
            raise ValueError("Invalid PSL")
        parsed = domain.PSL(text)
        if not {"com", "co.uk", "com.cn", "github.io"} <= parsed.rules or (
            len(parsed.rules) + len(parsed.wild) < 8000
        ):
            raise ValueError("Invalid PSL")
    if name in ("special", "v4", "v6"):
        required = (
            {b"Name", b"Reference"}
            if name == "special"
            else {b"Address Block", b"Globally Reachable", b"Termination Date"}
        )
        if not required.issubset(data.splitlines()[0].split(b",")):
            raise ValueError("Invalid CSV header")


def bgp_recent():
    return any(
        path.exists()
        and time.time() - path.stat().st_mtime < SOURCES["bgptools"]["min_interval_sec"]
        for path in (CACHE / "bgptools", CACHE / "bgptools.request")
    )


def download(url, stage, user_agent=None):
    bgp = url == URLS.get("bgptools")
    if bgp:
        contact = os.environ.get("BGPTOOLS_CONTACT", "").strip()
        if not contact or not user_agent or not contact.isprintable():
            raise ValueError("Set BGPTOOLS_CONTACT to a public contact for bgp.tools")
        user_agent = (
            user_agent.replace("{BGPTOOLS_CONTACT}", contact)
            if "{BGPTOOLS_CONTACT}" in user_agent
            else f"{user_agent} ({contact})"
        )
        CACHE.mkdir(parents=True, exist_ok=True)
        with (CACHE / "bgptools.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if bgp_recent():
                raise ValueError("bgp.tools request within 30 minutes")
            (CACHE / "bgptools.request").touch()

    subprocess.run(
        [
            "curl",
            "-q",
            "-fsSL",
            *(["--user-agent", user_agent] if user_agent else []),
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "15",
            "--max-redirs",
            "5",
            "--retry-delay",
            "2",
            "--retry-all-errors",
            "--retry",
            "0" if bgp else "3",
            "--max-filesize",
            "104857600",
            "--max-time",
            "120",
            "-o",
            stage,
            url,
        ],
        timeout=510,
        check=True,
    )


def fetch(name, url, offline, expected=None):
    CACHE.mkdir(parents=True, exist_ok=True)
    path = CACHE / name
    expected = expected or PINS.get(name)
    if not expected:
        raise ValueError(f"Missing SHA256: {url}")
    if path.exists():
        if digest(path) == expected:
            validate(name, path.read_bytes())
            return path
        if offline:
            raise ValueError(f"SHA256 mismatch: {url}")
    if offline:
        raise FileNotFoundError(url)
    with NamedTemporaryFile(dir=CACHE, delete=False) as tmp:
        stage = Path(tmp.name)
    try:
        download(url, stage, SOURCES.get(name, {}).get("user_agent"))
        if digest(stage) != expected:
            raise ValueError(f"SHA256 mismatch: {url}")
        try:
            validate(name, stage.read_bytes())
        except ValueError as exc:
            raise ValueError(f"{url}: {exc}") from exc
        stage.replace(path)
    finally:
        stage.unlink(missing_ok=True)
    return path


def install(offline):
    machine = platform.machine().lower()
    target = (
        platform.system().lower()
        + "-"
        + {"aarch64": "arm64", "x86_64": "amd64"}.get(machine, machine)
    )
    if target not in TOOLS:
        raise ValueError(f"Unsupported Mihomo platform: {target}")
    url = LOCK["mihomo"]["url"].format(version=VERSION, target=target)
    archive = fetch(target + ".gz", url, offline, TOOLS[target])
    binary = gzip.decompress(archive.read_bytes())
    if not TOOL.exists() or TOOL.read_bytes() != binary:
        TOOL.parent.mkdir(parents=True, exist_ok=True)
        TOOL.write_bytes(binary)
    TOOL.chmod(0o755)
    print(TOOL, VERSION, "SHA256", digest(TOOL))
