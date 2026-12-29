from graphlib import CycleError

import pytest

from ruleset_builder.emit import render
from ruleset_builder.ir import domain, ip
from ruleset_builder.resolve import plan
from ruleset_builder.sources import fetch
from ruleset_builder.sources.dlc import DLC
from ruleset_builder.sources.iana import networks
from ruleset_builder.verify import parse


def test_rir():
    assert list(ip.cidrs([ip.ipv4("10.0.0.1", 6)])) == [
        "10.0.0.1/32",
        "10.0.0.2/31",
        "10.0.0.4/31",
        "10.0.0.6/32",
    ]
    with pytest.raises(ValueError):
        ip.ipv4("255.255.255.255", 2)


@pytest.mark.parametrize(
    "value", ["::ffff:0:0/96", "::ffff:1:2/128", "::/80", "::/0", "0.0.0.0/0"]
)
def test_forbidden(value):
    with pytest.raises(ValueError):
        list(ip.cidrs([ip.block(value)]))


def test_ip_math():
    a = [(4, 0, 8), (6, 0, 4)]
    b = [(4, 2, 6), (6, 4, 7)]
    assert ip.combine(a, b, "union") == [(4, 0, 8), (6, 0, 7)]
    assert ip.combine(a, b, "intersection") == [(4, 2, 6)]
    assert ip.combine(a, b, "difference") == [(4, 0, 2), (4, 6, 8), (6, 0, 4)]


@pytest.mark.parametrize(
    "v,parent,child",
    [(4, "192.0.0.0/24", "192.0.0.9/32"), (6, "2001::/23", "2001:3::/32")],
)
def test_longest(v, parent, child):
    text = f"Address Block,Globally Reachable\n{child},True\n{parent} [2],False [1]\n"
    assert networks(text, v)["reserved"] == ip.combine(
        [ip.block(parent)], [ip.block(child)], "difference"
    )


def test_psl():
    p = domain.PSL("com\nco.uk\n*.ck\n!www.ck\n")
    for x in [
        "com",
        "co.uk",
        "a.ck",
        "cloudfront.net",
        "github.io",
        "x.googleapis.com",
        "r2.cloudflarestorage.com",
        "bucket.r2.cloudflarestorage.com",
        "storage.googleapis.com",
        "s3.amazonaws.com",
        "blob.core.windows.net",
        "core.windows.net",
        "account.file.core.windows.net",
        "cloudflarestorage.com",
        "other.cloudflarestorage.com",
    ]:
        with pytest.raises(ValueError):
            p.check("suffix", x)
        p.check("full", x)
    p.check("suffix", "www.ck")
    p.check("suffix", "b.a.ck")
    assert domain.canonical("Faß.DE.") == "xn--fa-hia.de"


def test_trie():
    a = {("suffix", "a.com"), ("full", "x.b.a.com"), ("suffix", "y.a.com")}
    b = {("suffix", "b.a.com")}
    assert domain.prune(a) == {("suffix", "a.com")}
    with pytest.raises(ValueError, match="Domain overlap"):
        domain.conflicts({"A": a, "B": b}, {"A": {}, "B": {"polarity": "proxy"}})
    with pytest.raises(ValueError, match="overlap"):
        domain.conflicts({"A": {("full", "a.com")}, "B": {("full", "a.com")}})
    assert domain.combine(domain.prune(a), b, "intersection") == b
    with pytest.raises(ValueError):
        domain.combine(domain.prune(a), b, "difference")


def test_dlc():
    d = DLC(
        {
            "a": "example.org @x &t # hello\nfull:x.org @x @ads &t\ndomain:y.org &t\nkeyword:hi\nregexp:^foo$",
            "b": "include:t @x @-ads",
            "c": "include:b",
        }
    )
    assert [x.kind for x in d.expand("a")] == [
        "domain",
        "full",
        "domain",
        "keyword",
        "regexp",
    ]
    assert [x.value for x in d.expand("c")] == ["example.org"]
    assert len(list(d.expand("t"))) == 3


@pytest.mark.parametrize(
    "files", [{"a": "include:a"}, {"a": "include:b"}, {"a": "include:b &t"}]
)
def test_invalid_dlc(files):
    with pytest.raises(ValueError):
        list(DLC(files).expand("a"))


def test_cycle(tmp_path):
    for x, y in [("a", "b"), ("b", "a")]:
        (tmp_path / f"{x}.yaml").write_text(f"type: domain\nunion: [{y}]")
    with pytest.raises(CycleError):
        plan(tmp_path)


def test_formats():
    rows = {("full", "a.org"), ("suffix", "b.org")}
    files = render("x", "domain", rows)
    assert files["mihomo/domain/x.txt"] == b"a.org\n+.b.org\n"
    assert files["shadowrocket/domainset/x.list"] == b"a.org\n.b.org\n"
    assert files["shadowrocket/domain/x.list"] == b"DOMAIN,a.org\nDOMAIN-SUFFIX,b.org\n"


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b".x.org\n",
        b"*.x.org\n",
        b"X.org\n",
        b"x.org.\n",
        b"x.org\r\n",
        b"\xef\xbb\xbfx.org\n",
        b"x.org\nx.org\n",
    ],
)
def test_invalid_text(data):
    with pytest.raises(ValueError):
        parse("domain", data)


def test_corrupt_cache(tmp_path, monkeypatch):
    monkeypatch.setattr(fetch, "CACHE", tmp_path)
    (tmp_path / "test").write_bytes(b"changed")
    with pytest.raises(ValueError, match="SHA256"):
        fetch.fetch("test", "", True, "bad")


@pytest.mark.parametrize(
    ("folder", "data"),
    [
        ("domainset", "+.abc.com\n"),
        ("domain", "DOMAIN,x.com,DIRECT\n"),
        ("bundle", "DOMAIN,x.com\r\n"),
        ("domainset", "\ufeffx.com\n"),
        ("ip", "IP-CIDR6,10.0.0.0/8,no-resolve\n"),
        ("ip", "IP-CIDR,10.0.0.0/8\n"),
        ("ip", "IP-CIDR,10.0.0.0/8,DIRECT\n"),
    ],
)
def test_sr(folder, data):
    from ruleset_builder.verify import parse_shadowrocket

    with pytest.raises(ValueError):
        parse_shadowrocket(folder, data)


def test_cache_retry(monkeypatch, tmp_path):
    from hashlib import sha256

    monkeypatch.setattr(fetch, "CACHE", tmp_path)
    path = tmp_path / "cf4"
    path.write_bytes(b"")
    good = b"1.1.1.0/24\n"
    pin = sha256(good).hexdigest()
    with pytest.raises(ValueError):
        fetch.fetch("cf4", "url", True, pin)

    def download(args, **kwargs):
        args[-2].write_bytes(good)

    monkeypatch.setattr(fetch.subprocess, "run", download)
    assert fetch.fetch("cf4", "url", False, pin).read_bytes() == good
    with pytest.raises(ValueError):
        fetch.fetch("cf4", "url", False, "bad")
    assert path.read_bytes() == good


def test_empty():
    with pytest.raises(ValueError, match="Empty"):
        render("x", "domain", set())
    with pytest.raises(ValueError):
        parse("domain", b"x.com\n+.x.com\n")


@pytest.mark.parametrize(
    "field", ["optional: 1", "tags: abc", "unknown: true", "layer: -1", "polarity: bad"]
)
def test_schema(tmp_path, field):
    (tmp_path / "x.yaml").write_text(f"type: domain\nunion: [custom:x]\n{field}")
    with pytest.raises(ValueError):
        plan(tmp_path)


def test_psl_private():
    p = domain.PSL(
        "*.test.org\nco.uk\n// ===BEGIN PRIVATE DOMAINS===\nx.org\ngstatic.com",
        {"x.org", "co.uk", "gstatic.com"},
    )
    assert not p.public("test.org")
    assert p.public("x.test.org")
    p.check("suffix", "x.org")
    for value in ("co.uk", "gstatic.com", "x.gstatic.com"):
        with pytest.raises(ValueError):
            p.check("suffix", value)


def test_google_cn_noncn_play_split():
    cn, noncn = "vendor-google-cn", "vendor-google-noncn"
    groups = {
        cn: {("full", "www.googleapis.cn")},
        noncn: {("suffix", "googleapis.cn")},
    }
    specs = {
        cn: {"layer": 5, "polarity": "direct", "allow_overrides": [noncn]},
        noncn: {"layer": 6, "polarity": "proxy"},
    }
    assert domain.conflicts(groups, specs) == [
        {"package": cn, "overrides": noncn, "witness": "www.googleapis.cn"}
    ]
    for change in ({"allow_overrides": []}, {"layer": 6}):
        with pytest.raises(ValueError, match="overlap"):
            domain.conflicts(groups, {**specs, cn: {**specs[cn], **change}})


def test_google_play_services_cannot_sit_only_in_noncn():
    groups = {
        "vendor-google-cn": {("suffix", "googleapis.cn")},
        "vendor-google-noncn": {("full", "services.googleapis.cn")},
    }
    specs = {
        "vendor-google-cn": {"layer": 5, "polarity": "direct"},
        "vendor-google-noncn": {"layer": 6, "polarity": "proxy"},
    }
    with pytest.raises(ValueError, match="Domain overlap"):
        domain.conflicts(groups, specs)


def test_overrides():
    groups = {"a": {("suffix", "x.org")}, "b": {("full", "y.x.org")}}
    specs = {"a": {"layer": 2}, "b": {"layer": 1, "allow_overrides": ["a"]}}
    assert domain.conflicts(groups, specs)[0]["witness"] == "y.x.org"
    specs["b"]["layer"] = 2
    with pytest.raises(ValueError):
        domain.conflicts(groups, specs)
    specs["b"] = {"layer": 1}
    with pytest.raises(ValueError):
        domain.conflicts(groups, specs)


def test_deprecated():
    text = (
        "Address Block,Globally Reachable,Termination Date\n192.88.99.0/24,,2015-03\n"
    )
    assert networks(text, 4)["reserved"] == [ip.block("192.88.99.0/24")]


def test_diamond():
    d = DLC(
        {
            "A": "x.com &Target",
            "b": "include:a",
            "c": "include:TARGET",
            "root": "include:B\ninclude:c",
        }
    )
    assert len(list(d.expand("ROOT"))) == 1


def test_reject_combined_zero(monkeypatch, tmp_path):
    import ruleset_builder.resolve as resolver

    (tmp_path / "custom").mkdir()
    for n, v in [("a", "0.0.0.0"), ("b", "128.0.0.0")]:
        (tmp_path / f"custom/{n}.txt").write_text(f"cidr:{v}/1")
    for n in ("ai-exclude", "psl-exact", "psl-first-party-allow"):
        (tmp_path / f"custom/{n}.txt").touch()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(resolver, "archive", lambda _: {})
    empty = tmp_path / "empty"
    empty.touch()
    with pytest.raises(ValueError, match="Unsafe range"):
        resolver.resolve(
            dict.fromkeys(fetch.URLS, empty),
            {"x": {"type": "ipcidr", "union": ["custom:a", "custom:b"]}},
        )


def test_shrink():
    from ruleset_builder.cli import check_shrink

    def snapshot(n):
        return {"packages": {"x": {"count": n}}}

    check_shrink(snapshot(10), snapshot(9))
    with pytest.raises(ValueError):
        check_shrink(snapshot(10), snapshot(8))
    allowance = {"x": {"from": 10, "to": 5}}
    check_shrink(snapshot(10), snapshot(5), allowance)
    with pytest.raises(ValueError):
        check_shrink(snapshot(10), snapshot(4), allowance)
    with pytest.raises(ValueError):
        check_shrink(snapshot(5), snapshot(4), allowance)


def test_regional_lists():
    from ruleset_builder.sources import regional

    facts = list(regional.dnsmasq("# comment\n\nserver=/abc.cn/1.2.3.4\n"))
    assert [(f.line, f.value) for f in facts] == [(3, "abc.cn")]
    with pytest.raises(ValueError):
        list(regional.dnsmasq("address=/apple.com/1.2.3.4"))
    assert [f.value for f in regional.tranco(["1,x.com", "2,y.com"], 1)] == ["x.com"]
    with pytest.raises(ValueError):
        list(regional.tranco(["2,x.com"]))
    assert regional.prefixes(["166.111.0.0/16"], 4) == [ip.block("166.111.0.0/16")]
    with pytest.raises(ValueError):
        regional.prefixes(["2001:da8::/32"], 4)
    assert regional.networks("cf4", b"104.16.0.0/13\n") == [ip.block("104.16.0.0/13")]
    assert regional.networks("cf6", b"2606:4700::/32") == [ip.block("2606:4700::/32")]
    assert regional.networks(
        "fastly",
        b'{"addresses":["151.101.0.0/16"],"ipv6_addresses":["2a04:4e40::/32"]}',
    ) == [ip.block("151.101.0.0/16"), ip.block("2a04:4e40::/32")]


@pytest.mark.parametrize(
    "engine,parent,child,bad",
    [
        (
            domain,
            {("suffix", "example.org")},
            {("full", "a.example.org")},
            {("suffix", "org")},
        ),
        (
            ip,
            [ip.block("1.2.0.0/16")],
            [ip.block("1.2.3.0/24")],
            [ip.block("1.0.0.0/8")],
        ),
    ],
)
def test_proper_subset(engine, parent, child, bad):
    from ruleset_builder.resolve import check_subset

    check_subset(child, parent, engine)
    for value in (bad, parent, type(parent)()):
        with pytest.raises(ValueError, match="proper subset"):
            check_subset(value, parent, engine)


def test_internal_and_bulk(monkeypatch, tmp_path):
    import ruleset_builder.resolve as resolver

    monkeypatch.chdir(tmp_path)
    folder = tmp_path / "recipes"
    folder.mkdir()
    custom = tmp_path / "custom"
    custom.mkdir()
    for name in ("ai-exclude", "psl-exact", "psl-first-party-allow"):
        (custom / f"{name}.txt").touch()
    empty = tmp_path / "empty"
    empty.touch()
    paths = dict.fromkeys(fetch.URLS, empty)
    monkeypatch.setattr(
        resolver,
        "archive",
        lambda _: {
            "geolocation-cn": "x.org\ncloudfront.net\ncom\nx_y.org\nxn--e28h.com\nfull:pdf.cloudfront.net"
        },
    )
    (folder / "inner.yaml").write_text(
        "type: domain\nunion: [dlc:geolocation-cn]\npublish: false"
    )
    (folder / "parent.yaml").write_text("type: domain\nunion: [inner]")
    (folder / "child.yaml").write_text(
        "type: domain\nunion: [custom:child]\nsubset_of: parent"
    )
    file = custom / "child.txt"
    file.write_text("full:www.x.org")
    packages, audit, _ = resolver.resolve(paths)
    assert set(packages) == {"parent", "child"}
    assert packages["parent"][1] == {
        ("suffix", "x.org"),
        ("full", "pdf.cloudfront.net"),
    }
    assert audit == []
    (folder / "parent.yaml").write_text(
        "type: domain\nunion: [inner, dlc:geolocation-cn]"
    )
    _, audit, _ = resolver.resolve(paths)
    assert len(audit) == 4 and all(item["package"] == "parent" for item in audit)
    (folder / "other.yaml").write_text("type: domain\nunion: [custom:child]")
    with pytest.raises(ValueError, match="overlap"):
        resolver.resolve(paths)
    for value in ("suffix:cloudfront.net", "suffix:x_y.org"):
        file.write_text(value)
        with pytest.raises(ValueError):
            resolver.resolve(paths)


def test_domainset_split():
    rows = {("full", f"{n}.org") for n in range(200001)}
    files = render("cn", "domain", rows)
    assert files["shadowrocket/domainset/cn.list"].count(b"\n") == 100000
    assert files["shadowrocket/domainset/cn-2.list"].count(b"\n") == 100000
    assert files["shadowrocket/domainset/cn-3.list"].count(b"\n") == 1


def test_apnic_status():
    import gzip

    from ruleset_builder.sources.regional import networks

    rows = []
    for i, country in enumerate(("HK", "MO", "TW")):
        rows.extend(
            [
                f"apnic|{country}|ipv4|1.2.{i}.1|6|20200101|allocated",
                f"apnic|{country}|ipv6|2001:{i}::|32|20200101|assigned",
            ]
        )
    rows.extend(
        [
            "apnic|HK|ipv4|1.2.3.4|4|20200101|available",
            "apnic|MO|ipv6|2001:5::|32|20200101|reserved",
        ]
    )
    data = "\n".join(rows).encode()
    result = networks("apnic", gzip.compress(data))
    assert len(result) == 6 and result[0] == ip.ipv4("1.2.0.1", 6)
    with pytest.raises(ValueError):
        networks("apnic", gzip.compress(data + b"\napnic|HK|ipv4|1.2.3.4|4|20200101"))


@pytest.mark.parametrize("name", ["operator", "apnic", "dnsmasq", "dlc"])
@pytest.mark.parametrize("data", [b"bad", b"\x1f\x8btruncated"])
def test_bad_archives(name, data):
    with pytest.raises(ValueError):
        fetch.validate(name, data)


def test_shadowrocket_parts():
    from ruleset_builder.verify import check_parts, parse_shadowrocket

    with pytest.raises(ValueError):
        parse_shadowrocket("domainset", "a.com\n.a.com\n")
    a = {("full", "a.com")}
    with pytest.raises(ValueError, match="overlapping"):
        check_parts([a, a], a, 2)
    with pytest.raises(ValueError, match="Incomplete"):
        check_parts([a], a, 2)


def test_subset_ancestors_and_default():
    from ruleset_builder.resolve import check_subset

    a = {("suffix", "a.com")}
    b = {("suffix", "b.a.com")}
    c = {("full", "c.b.a.com")}
    specs = {"a": {}, "b": {"subset_of": "a"}, "c": {"subset_of": "b"}}
    assert domain.conflicts({"a": a, "b": b, "c": c}, specs) == []
    with pytest.raises(ValueError, match="proper subset"):
        check_subset(a | b, a, domain)
    assert domain.conflicts(
        {"a": a, "b": a},
        {
            "a": {"layer": 1, "allow_overrides": ["b"]},
            "b": {"layer": 2, "polarity": "direct"},
        },
    )


@pytest.mark.parametrize("field", ["layer: 3", "polarity: proxy"])
def test_subset_policy(tmp_path, field):
    (tmp_path / "a.yaml").write_text("type: domain\nunion: [custom:a]\nlayer: 2")
    (tmp_path / "b.yaml").write_text(
        "type: domain\nunion: [custom:b]\nsubset_of: a\n" + field
    )
    with pytest.raises(ValueError, match="subset policy"):
        plan(tmp_path)


def test_removed_package():
    from ruleset_builder.cli import check_shrink

    with pytest.raises(ValueError, match="Removed"):
        check_shrink({"packages": {"x": {"count": 0}}}, {"packages": {}})


def test_update_failure(tmp_path, monkeypatch):
    from ruleset_builder.sources.update import update

    monkeypatch.chdir(tmp_path)
    (tmp_path / ".local/tmp").mkdir(parents=True)
    fetch.CACHE.mkdir()
    old = fetch.CACHE / "cf4"
    old.write_bytes(b"old")
    fetch.LOCK_PATH.write_bytes(b"original")
    monkeypatch.setattr(
        fetch, "LOCK", {"sources": {"cf4": {"url": "https://example.org"}}}
    )
    monkeypatch.setattr(
        fetch,
        "download",
        lambda url, path, user_agent=None: path.write_bytes(b"1.1.1.0/24\n"),
    )

    def fail(*args, **kwargs):
        raise ValueError("probe")

    with pytest.raises(ValueError, match="probe"):
        update(fail)
    assert old.read_bytes() == b"old"
    assert fetch.LOCK_PATH.read_bytes() == b"original"


@pytest.mark.parametrize("outer,middle", [("direct", "proxy"), ("proxy", "direct")])
def test_allowed_outer_pair_cannot_hide_reversal(outer, middle):
    groups = {
        "leaf": {("full", "x.b.a.org")},
        "mid": {("suffix", "b.a.org")},
        "root": {("suffix", "a.org")},
    }
    specs = {
        "leaf": {"layer": 2, "polarity": outer, "allow_overrides": ["mid", "root"]},
        "mid": {"layer": 3, "polarity": middle, "allow_overrides": ["root"]},
        "root": {"layer": 6, "polarity": outer},
    }
    with pytest.raises(ValueError, match="A/B/A"):
        domain.conflicts(groups, specs)


def test_proxy_exception_requires_permission_and_priority():
    groups = {
        "proxy-exceptions": {("full", "wetv.qq.com")},
        "cn": {("suffix", "qq.com")},
    }
    high = {"layer": 3, "polarity": "proxy", "allow_overrides": ["cn"]}
    specs = {"proxy-exceptions": high, "cn": {"layer": 6, "polarity": "direct"}}
    assert domain.conflicts(groups, specs) == [
        {"package": "proxy-exceptions", "overrides": "cn", "witness": "wetv.qq.com"}
    ]
    for change in ({"allow_overrides": []}, {"layer": 7}):
        with pytest.raises(ValueError, match="overlap"):
            domain.conflicts(groups, {**specs, "proxy-exceptions": high | change})


def test_override_difference(tmp_path, monkeypatch):
    import ruleset_builder.resolve as resolver

    monkeypatch.chdir(tmp_path)
    custom = tmp_path / "custom"
    custom.mkdir()
    for name in ("psl-first-party-allow", "ai-exclude", "psl-exact"):
        (custom / f"{name}.txt").touch()
    (custom / "high.txt").write_text("full:x.a.org\nsuffix:b.org\n")
    (custom / "low.txt").write_text("suffix:a.org\nfull:y.b.org\n")
    empty = tmp_path / "empty"
    empty.touch()
    paths = dict.fromkeys(fetch.URLS, empty)
    monkeypatch.setattr(resolver, "archive", lambda _: {})
    high = {
        "type": "domain",
        "union": ["custom:high"],
        "layer": 3,
        "polarity": "proxy",
        "allow_overrides": ["low"],
    }
    low = {
        "type": "domain",
        "union": ["custom:low"],
        "layer": 6,
        "difference": ["high"],
    }
    packages, _, overrides = resolver.resolve(paths, {"high": high, "low": low})
    assert packages["low"][1] == {("suffix", "a.org")}
    assert overrides == [{"package": "high", "overrides": "low", "witness": "x.a.org"}]
    for change in ({"layer": 6}, {"publish": False}):
        with pytest.raises(ValueError, match="Invalid override: high"):
            resolver.resolve(paths, {"high": high | change, "low": low})


def test_origin_asn_filter_and_aggregation():
    from ruleset_builder.sources import regional

    data = b"""91.108.56.0/24 62041
91.108.57.0/24 62014
91.108.58.0/25 59930
2001:67c:4e8::/48 44907
2001:67c:4e9::/49 211157
8.8.8.0/24 15169
"""
    assert list(ip.cidrs(regional.networks("bgptools", data))) == [
        "91.108.56.0/23",
        "2001:67c:4e8::/48",
    ]
    assert regional.bgp_prefixes(data, {15169}) == [ip.block("8.8.8.0/24")]
    for bad in (b"", b"bad 62041", b"1.2.3.0/24 VG", b"1.2.3.0/24 62041 VG"):
        with pytest.raises(ValueError):
            fetch.validate("bgptools", bad)


def test_zoom_dual_stack():
    from ruleset_builder.sources import regional

    assert regional.networks("zoom", b"3.7.35.0/25\r\n2001:db8::/52") == [
        ip.block("3.7.35.0/25"),
        ip.block("2001:db8::/52"),
    ]
    for bad in (b"", b"3.7.35.0", b"3.7.35.1/25", b"<html>"):
        with pytest.raises(ValueError):
            fetch.validate("zoom", bad)


def test_duplicate_fallback_requires_identical_protection():
    groups = {
        "direct": {("suffix", "cn.bing.com")},
        "vendor": {("suffix", "bing.com")},
        "fallback": {("suffix", "cn.bing.com")},
    }
    specs = {
        "direct": {"layer": 5, "allow_overrides": ["vendor", "fallback"]},
        "vendor": {"layer": 6, "polarity": "proxy"},
        "fallback": {"layer": 7},
    }
    assert len(domain.conflicts(groups, specs)) == 2
    groups["direct"] = {("full", "cn.bing.com")}
    with pytest.raises(ValueError, match="overlap"):
        domain.conflicts(groups, specs)


@pytest.mark.parametrize(
    "change",
    [
        {"optional": True},
        {"members": ["child"]},
        {"allow_overrides": ["vendor"]},
        {"allow_overrides": ["fallback"]},
        {"layer": 6},
        {"polarity": "proxy"},
    ],
)
def test_invalid_fallback_protection(change):
    rule = {("suffix", "login.example.org")}
    groups = {"direct": rule, "vendor": {("suffix", "example.org")}, "fallback": rule}
    specs = {
        "direct": {"layer": 5, "allow_overrides": ["vendor", "fallback"]} | change,
        "vendor": {"layer": 6, "polarity": "proxy"},
        "fallback": {"layer": 7},
    }
    with pytest.raises(ValueError):
        domain.conflicts(groups, specs)


def test_bgp_request_interval_and_ua(tmp_path, monkeypatch):
    monkeypatch.setattr(fetch, "CACHE", tmp_path)
    calls = []
    monkeypatch.setattr(fetch.subprocess, "run", lambda args, **kw: calls.append(args))
    monkeypatch.delenv("BGPTOOLS_CONTACT", raising=False)
    args = (fetch.URLS["bgptools"], tmp_path / "out", "builder")
    with pytest.raises(ValueError, match="CONTACT"):
        fetch.download(*args)
    monkeypatch.setenv("BGPTOOLS_CONTACT", "ops@example.org")
    fetch.download(*args)
    with pytest.raises(ValueError, match="30 minutes"):
        fetch.download(*args)
    (cmd,) = calls
    assert cmd[cmd.index("--retry") + 1] == "0"
    assert cmd[cmd.index("--user-agent") + 1] == "builder (ops@example.org)"


def test_network_source_boundaries():
    from ruleset_builder.sources import regional

    table = b"91.108.56.0/22 62041\n2a0a:f280::/32 45820\n2a0a:f280:203::/48 211157"
    official = b"91.108.56.0/22\n2a0a:f280::/32"
    assert regional.networks("telegram_cidr", official)[1] == ip.block("2a0a:f280::/32")
    with pytest.raises(ValueError, match="Incomplete BGP"):
        fetch.validate("bgptools", table, refresh=True)
    for name, data in [
        ("zoom6", b"192.0.2.0/24"),
        ("zoom", b"# comment"),
        ("bgptools", table + b"\n\n"),
        ("telegram_cidr", b"192.0.2.0/24"),
    ]:
        with pytest.raises(ValueError):
            fetch.validate(name, data)


def test_dlc_bulk_exceptions(tmp_path, monkeypatch):
    import ruleset_builder.resolve as resolver

    monkeypatch.chdir(tmp_path)
    custom = tmp_path / "custom"
    custom.mkdir()
    (custom / "psl-first-party-allow.txt").touch()
    (custom / "ai-exclude.txt").write_text("suffix:skip.org\n")
    (custom / "psl-exact.txt").write_text("full:tenant.org\n")
    empty = tmp_path / "empty"
    empty.touch()
    files = {
        "main": "tenant.org @cn\nskip.org @cn\nkeep.org @cn\nfull:omit.org @cn\nother.org\nrun.app @cn",
        "omit": "full:omit.org\nfull:keep.org",
    }
    monkeypatch.setattr(resolver, "archive", lambda _: files)
    specs = {
        "sample": {
            "type": "domain",
            "union": ["dlc:main"],
            "require_attrs": ["cn"],
            "filter_unsafe": True,
            "exclude_dlc": ["omit"],
        }
    }
    packages, _, _ = resolver.resolve(dict.fromkeys(fetch.URLS, empty), specs)
    assert packages["sample"][1] == {("full", "tenant.org"), ("suffix", "keep.org")}


def test_update_interval_and_latest_ua(tmp_path, monkeypatch):
    import os

    from ruleset_builder.sources.update import latest, update

    monkeypatch.chdir(tmp_path)
    (tmp_path / ".local/tmp").mkdir(parents=True)
    fetch.CACHE.mkdir()
    cached = fetch.CACHE / "cf4"
    cached.write_bytes(b"1.1.1.0/24\n")
    entry = {
        "url": "https://example.org",
        "user_agent": "builder",
        "min_interval_sec": 1800,
        "sha256": fetch.digest(cached),
    }
    monkeypatch.setattr(fetch, "LOCK", {"sources": {"cf4": entry}})
    calls = []

    def download(url, path, user_agent):
        calls.append((url, user_agent))
        path.write_bytes(b"ABC" if url.endswith("latest") else b"1.1.1.0/24\n")

    monkeypatch.setattr(fetch, "download", download)
    update(lambda *args, **kwargs: None)
    assert not calls
    os.utime(cached, (0, 0))
    update(lambda *args, **kwargs: None)
    cached.write_bytes(b"corrupt")
    update(lambda *args, **kwargs: None)
    assert (
        latest(
            "tranco",
            entry | {"latest": "https://example.org/latest"},
            tmp_path / "index",
        )
        == "ABC"
    )
    assert calls == [(entry["url"], "builder")] * 2 + [
        ("https://example.org/latest", "builder")
    ]


def test_short_zoom_snapshot():
    with pytest.raises(ValueError, match="Incomplete Zoom"):
        fetch.validate("zoom", b"3.7.35.0/25", refresh=True)


def test_reject_protects_both_directions(tmp_path, monkeypatch):
    import ruleset_builder.resolve as resolver

    monkeypatch.chdir(tmp_path)
    custom = tmp_path / "custom"
    custom.mkdir()
    for key in ("psl-first-party-allow", "ai-exclude", "psl-exact"):
        (custom / f"{key}.txt").touch()
    (custom / "reject-must-not-block.txt").write_text("full:ocsp.cert.org\n")
    files = {
        "ads": "cert.org\nads.cert.org\nlogin.org\nads.login.org\ntrack.app.org\nkeep.org",
        "service": "full:sso.login.org\napp.org",
    }
    monkeypatch.setattr(resolver, "archive", lambda _: files)
    empty = tmp_path / "empty"
    empty.touch()
    (tmp_path / "ads.yaml").write_text(
        "type: domain\nlayer: 3\npolarity: reject\nunion: [dlc:ads]"
    )
    (tmp_path / "service.yaml").write_text(
        "type: domain\nlayer: 4\npolarity: proxy\nunion: [dlc:service]"
    )
    packages, _, _ = resolver.resolve(dict.fromkeys(fetch.URLS, empty), plan(tmp_path))
    assert packages["ads"][1] == {
        ("suffix", "ads.cert.org"),
        ("suffix", "ads.login.org"),
        ("suffix", "keep.org"),
    }
    (custom / "reject-must-not-block.txt").write_text("suffix:com\n")
    with pytest.raises(ValueError, match="Unsafe suffix"):
        resolver.resolve(dict.fromkeys(fetch.URLS, empty), plan(tmp_path))


@pytest.mark.parametrize("name", ["hagezi_multi", "anti_ad"])
def test_block_sources(name, monkeypatch):
    marker, _ = fetch.BLOCKS[name]
    data = f"{marker}2\n# comment\nAd.Example.org\nclick.org\n".encode()
    with pytest.raises(ValueError):
        fetch.validate(name, data)
    monkeypatch.setitem(fetch.BLOCKS, name, (marker, 2))
    fetch.validate(name, data)
    assert fetch.block_domains(name, data) == ["ad.example.org", "click.org"]
    for bad in (
        b"\xef\xbb\xbf" + data,
        data + b"\xff",
        data + b"extra.org\n",
        data.replace(b"click.org", b"https://click.org"),
        data.replace(marker.encode(), b"#bad"),
    ):
        with pytest.raises(ValueError):
            fetch.validate(name, bad)


def test_workflows():
    from pathlib import Path

    import yaml

    def workflow(name):
        return yaml.load(
            Path(f".github/workflows/{name}.yml").read_text(), Loader=yaml.BaseLoader
        )

    ci = workflow("ci")
    assert set(ci["on"]) == {"pull_request", "push"}
    commands = [s["run"] for s in ci["jobs"]["test"]["steps"] if "run" in s]
    assert commands == [
        "uv sync --locked",
        "uv run --locked ruff check src tests",
        "uv run --locked ruff format --check src tests",
        "uv run --locked pytest -q",
        "./scripts/verify",
    ]
    update = workflow("update")
    assert set(update["on"]) == {"schedule", "workflow_dispatch"}
    assert ci["on"]["push"]["branches-ignore"] == ["release"]
    assert ci["on"]["push"]["tags-ignore"] == ["latest", "v*"]
    assert "permissions" not in update
    build, publish = update["jobs"]["build"], update["jobs"]["publish"]
    assert build["permissions"] == {"contents": "read"}
    assert (
        publish["permissions"] == {"contents": "write"} and publish["needs"] == "build"
    )
    assert publish["timeout-minutes"] == "10"
    for job, timeout in [(ci["jobs"]["test"], "15"), (build, "30")]:
        assert job["timeout-minutes"] == timeout
        assert job["steps"][1]["with"]["version"] == "0.14.0"
        assert all(
            "uv run " not in s.get("run", "") or "uv run --locked " in s["run"]
            for s in job["steps"]
        )
    assert build["steps"][-1]["uses"].startswith("actions/upload-artifact@")
    assert publish["steps"][1]["uses"].startswith("actions/download-artifact@")
    assert build["steps"][-1]["with"]["name"] == publish["steps"][1]["with"]["name"]
    steps = build["steps"] + publish["steps"]
    commands = "\n".join(s.get("run", "") for s in steps)
    assert (
        build["if"]
        == "github.event_name == 'schedule' || github.ref_name == github.event.repository.default_branch"
    )
    assert "release-docs/" in build["steps"][-1]["with"]["path"]
    for token in (
        "$RUNNER_TEMP/prev-dist/manifest.json",
        "--notes-file release-docs/release-notes.md",
        "v$(date -u +%Y.%m.%d)",
        "refs/tags/$tag",
        "LICENSES NOTICE.md CATALOG.md PROBES.md",
    ):
        assert token in commands
    assert "sha256sum" not in commands
    assert "github.event.inputs.refresh_sources" not in commands
    assert "fromJSON(github.event.inputs" not in commands
    raw_update = Path(".github/workflows/update.yml").read_text()
    assert "github.event.inputs.refresh_sources" not in raw_update
    assert "fromJSON(github.event.inputs" not in raw_update
    assert "sha256sum" not in raw_update
    safe_update = yaml.safe_load(raw_update)
    refresh_input = safe_update[True]["workflow_dispatch"]["inputs"]["refresh_sources"]
    assert refresh_input["type"] == "boolean"
    assert refresh_input["default"] is True
    assert refresh_input["required"] is True
    update_base_input = update["on"]["workflow_dispatch"]["inputs"]["refresh_sources"]
    assert update_base_input["type"] == "boolean"
    assert update_base_input["default"] == "true"
    assert build["outputs"]["base_release"] == "${{ steps.baseline.outputs.oid }}"
    assert "BGPTOOLS_CONTACT" in build["env"]
    refresh_if = "github.event_name == 'schedule' || inputs.refresh_sources"
    no_refresh_if = (
        "github.event_name == 'workflow_dispatch' && !inputs.refresh_sources"
    )
    by_name = {s["name"]: s for s in build["steps"] if "name" in s}
    assert by_name["Refresh upstream snapshots"]["if"] == refresh_if
    assert by_name["Build refreshed snapshots"]["if"] == refresh_if
    assert by_name["Build locked snapshots without refreshing"]["if"] == no_refresh_if
    assert (
        by_name["Build locked snapshots without refreshing"]["run"].strip()
        == 'uv run --locked ruleset-builder build --previous "$RUNNER_TEMP/prev-dist/manifest.json"'
    )
    assert by_name["Summarize build failure"]["if"] == "failure()"
    assert "shrink-diff.md" in by_name["Summarize build failure"]["run"]
    assert "GITHUB_STEP_SUMMARY" in by_name["Summarize build failure"]["run"]

    def should_refresh(event_name, inputs):
        return event_name == "schedule" or bool(inputs.get("refresh_sources"))

    assert should_refresh("schedule", {}) is True
    assert should_refresh("workflow_dispatch", {"refresh_sources": True}) is True
    assert should_refresh("workflow_dispatch", {"refresh_sources": False}) is False

    restore_cmd = by_name["Restore shrink baseline"]["run"]
    show_ref_pos = restore_cmd.index(
        "git show-ref --verify --quiet refs/remotes/origin/release"
    )
    assert show_ref_pos < restore_cmd.index(
        "git cat-file -e origin/release:dist/manifest.json"
    )
    assert show_ref_pos < restore_cmd.index(
        "git cat-file -e origin/release:dist/SHA256SUMS"
    )
    assert show_ref_pos < restore_cmd.index(
        "git archive --format=tar origin/release:dist"
    )
    assert '"$RUNNER_TEMP/prev-dist"' in restore_cmd

    cache_restore = next(
        s
        for s in build["steps"]
        if s.get("uses", "").startswith("actions/cache/restore@")
    )
    cache_save = next(
        s for s in build["steps"] if s.get("uses", "").startswith("actions/cache/save@")
    )
    assert cache_restore["with"]["path"] == ".local/cache"
    assert cache_save["with"]["path"] == ".local/cache"
    assert cache_save["if"] == "steps.cache_check.outputs.save == 'true'"
    assert build["steps"].index(cache_save) > next(
        i
        for i, s in enumerate(build["steps"])
        if "ruleset-builder report" in s.get("run", "")
    )
    assert (
        by_name["Check source cache save"]["run"].find(
            "git diff --quiet -- sources.lock.yaml"
        )
        != -1
    )

    publish_cmd = publish["steps"][-1]["run"]
    assert 'base_release="${{ needs.build.outputs.base_release }}"' in publish_cmd
    assert "if ! git diff --cached --quiet; then" in publish_cmd
    assert "git push --atomic" in publish_cmd
    assert '"$release:refs/heads/release"' in publish_cmd
    assert "+$release:refs/heads/release" not in publish_cmd
    assert '"+$release:refs/tags/latest"' in publish_cmd
    assert 'git rev-parse "${base_release}^{tree}"' in publish_cmd
    assert "exit 0" in publish_cmd

    checkout, setup, cache_restore_pin, cache_save_pin, upload, download = [
        "actions/checkout@11d5960a326750d5838078e36cf38b85af677262",
        "astral-sh/setup-uv@d0cc045d04ccac9d8b7881df0226f9e82c39688e",
        "actions/cache/restore@0057852bfaa89a56745cba8c7296529d2fc39830",
        "actions/cache/save@0057852bfaa89a56745cba8c7296529d2fc39830",
        "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02",
        "actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093",
    ]
    for job, pins in [
        (ci["jobs"]["test"], [checkout, setup]),
        (build, [checkout, setup, cache_restore_pin, cache_save_pin, upload]),
        (publish, [checkout, download]),
    ]:
        assert [step["uses"] for step in job["steps"] if "uses" in step] == pins
    assert "--skip-shrink-check" not in commands
    assert all("continue-on-error" not in s for s in steps)
    gates = [
        "uv sync --locked",
        "ruleset-builder fetch-tools",
        "origin/release:dist/manifest.json",
        'ruleset-builder update --previous "$RUNNER_TEMP/prev-dist/manifest.json"',
        'ruleset-builder build --offline --previous "$RUNNER_TEMP/prev-dist/manifest.json"',
        'ruleset-builder build --previous "$RUNNER_TEMP/prev-dist/manifest.json"',
        'ruleset-builder verify --offline --previous "$RUNNER_TEMP/prev-dist/manifest.json"',
        "uv run --locked pytest -q",
        "uv run --locked ruff check src tests",
        "uv run --locked ruff format --check src tests",
        'ruleset-builder report --previous "$RUNNER_TEMP/prev-dist/manifest.json"',
        "git push --atomic",
        "gh release",
    ]
    positions = [commands.index(g) for g in gates]
    assert positions == sorted(positions)


@pytest.mark.parametrize(
    "kind,ref,policy",
    [
        ("domain", "block:unknown", "direct"),
        ("ipcidr", "block:anti_ad", "direct"),
        ("ipcidr", "custom:test", "reject"),
    ],
)
def test_invalid_block_policy(tmp_path, kind, ref, policy):
    (tmp_path / "bad.yaml").write_text(
        f"type: {kind}\nunion: [{ref}]\npolarity: {policy}"
    )
    with pytest.raises(ValueError):
        plan(tmp_path)


def test_ip_render_family_order():
    files = render(
        "test", "ipcidr", [ip.block("2001:db8::/32"), ip.block("10.0.0.0/8")]
    )
    assert files["mihomo/ipcidr/test.txt"].splitlines() == [
        b"10.0.0.0/8",
        b"2001:db8::/32",
    ]
    assert files["shadowrocket/ip/test.list"].startswith(b"IP-CIDR,10.")


def test_dnsmasq_invalid_second_line(monkeypatch):
    from hashlib import sha256

    text = "server=/example.org/1.1.1.1\ninvalid\n"
    monkeypatch.setattr(fetch.regional, "members", lambda *_: {"file": text})
    with pytest.raises(ValueError):
        fetch.validate(
            "dnsmasq",
            b"\x1f\x8b",
            {"members": {"file": sha256(text.encode()).hexdigest()}},
        )


def test_psl_wildcard_base_rejected_for_suffix():
    psl = domain.PSL("com\n// ===BEGIN PRIVATE DOMAINS===\n*.tenant.com\n")
    assert not psl.public("tenant.com")
    assert psl.public("a.tenant.com")
    psl.check("full", "tenant.com")
    with pytest.raises(ValueError, match="Unsafe suffix"):
        psl.check("suffix", "tenant.com")


def test_psl_validate_requires_sections_and_baseline():
    with pytest.raises(ValueError, match="Invalid PSL"):
        fetch.validate("psl", b"com\n")


def test_verify_checksums(tmp_path):
    from hashlib import sha256

    from ruleset_builder.cli import verify_checksums

    (tmp_path / "manifest.json").write_bytes(b"{}\n")
    (tmp_path / "a.txt").write_bytes(b"ok\n")
    with pytest.raises(ValueError, match="Missing SHA256SUMS"):
        verify_checksums(tmp_path, {"manifest.json", "a.txt"})
    good = (
        f"{sha256(b'{}\n').hexdigest()}  ./manifest.json\n"
        f"{sha256(b'ok\n').hexdigest()}  ./a.txt\n"
    )
    (tmp_path / "SHA256SUMS").write_text(good)
    verify_checksums(tmp_path, {"manifest.json", "a.txt"})
    (tmp_path / "SHA256SUMS").write_text(good.replace("ok", "bad") + "00  ./extra\n")
    with pytest.raises(ValueError, match="SHA256SUMS mismatch"):
        verify_checksums(tmp_path, {"manifest.json", "a.txt"})


def test_repo_recipes_and_custom_valid():
    import re
    from pathlib import Path

    import yaml

    from ruleset_builder.resolve import OPS, custom

    specs = plan(Path("recipes"))
    refs = {
        (ref[7:], s["type"])
        for s in specs.values()
        for op in OPS
        for ref in s.get(op, [])
        if ref.startswith("custom:")
    }
    refs.update(
        (k, "domain")
        for k in (
            "reject-must-not-block",
            "psl-first-party-allow",
            "psl-cn-sld-allow",
            "psl-exact",
            "ai-exclude",
        )
    )
    for key, kind in refs:
        list(custom(key, kind))
    golden = yaml.safe_load(Path("tests/golden/probes.yaml").read_text())
    assert golden.keys() == {n for n, s in specs.items() if s.get("publish", True)}
    for pin in [*(s["sha256"] for s in fetch.SOURCES.values()), *fetch.TOOLS.values()]:
        assert re.fullmatch("[a-f0-9]{64}", pin)


def test_empty_termination():
    header = "Address Block,Globally Reachable,Termination Date\n"
    for term in ("", "  ", " N/A "):
        assert not networks(header + f"192.0.2.0/24,,{term}\n", 4)["reserved"]
    assert networks(header + "192.0.2.0/24,,2025-01\n", 4)["reserved"]


def test_domain_length_and_private_end():
    with pytest.raises(ValueError):
        domain.canonical(".".join(["a" * 63] * 4))
    p = domain.PSL("// BEGIN PRIVATE DOMAINS\nx.org\n// END PRIVATE DOMAINS\ny.org")
    assert p.private == {"x.org"}


@pytest.mark.parametrize(
    "prefix", ["10.0.0.0/8", "2001::/16", "192.0.2.0/25", "2001:db8::/49"]
)
def test_bgp_limits(prefix):
    with pytest.raises(ValueError, match="No usable"):
        fetch.regional.bgp_prefixes(f"{prefix} 62041\n".encode(), {62041})


def test_duplicate_archive(tmp_path):
    import tarfile

    from ruleset_builder.sources.dlc import archive

    path = tmp_path / "data.tar"
    with tarfile.open(path, "w") as tar:
        for name in ("a/data/list", "b/data/list"):
            tar.addfile(tarfile.TarInfo(name))
    with pytest.raises(ValueError, match="Duplicate DLC member: list"):
        archive(path)


def test_bundle_ip(tmp_path):
    (tmp_path / "bad.yaml").write_text(
        "type: ipcidr\nunion: [custom:test]\nbundle: true"
    )
    with pytest.raises(ValueError, match="bad"):
        plan(tmp_path)


def test_first_miss(tmp_path, monkeypatch):
    from ruleset_builder.verify import probes

    monkeypatch.chdir(tmp_path)
    golden = tmp_path / "tests/golden"
    golden.mkdir(parents=True)
    (golden / "probes.yaml").write_text("a: {}\nb: {first_miss: [x.org]}")
    hit = ("domain", {("suffix", "x.org")})
    packages = {"a": hit, "b": hit}
    order = [["a"], ["b"]]
    probes(packages, order)
    with pytest.raises(ValueError, match="earlier match"):
        probes(packages, order, {"a"})
    packages["b"] = ("domain", set())
    with pytest.raises(ValueError, match="earlier match"):
        probes(packages, order)


def test_download_limit(monkeypatch, tmp_path):
    with pytest.raises(ValueError, match="Incomplete Zoom IPv6 list"):
        fetch.validate("zoom6", b"2001:db8::/32\n")

    def run(args, **kwargs):
        assert args[args.index("--max-filesize") + 1] == "104857600"

    monkeypatch.setattr(fetch.subprocess, "run", run)
    fetch.download("https://example.org", tmp_path / "data")


def test_mozilla_routes(tmp_path, monkeypatch):
    from pathlib import Path

    import ruleset_builder.resolve as resolver

    specs = plan(Path("recipes"))
    subset = {k: specs[k] for k in ("saas-mozilla", "saas")}
    files = {
        ref[4:]: ""
        for s in subset.values()
        for ref in s["union"]
        if ref.startswith("dlc:")
    }
    files["mozilla"] = "mozilla.org\nfull:developer.mozilla.org"
    monkeypatch.setattr(resolver, "archive", lambda _: files)
    empty = tmp_path / "empty"
    empty.touch()
    for name in subset["saas"]["difference"]:
        subset[name] = {"type": "domain", "union": ["dlc:notion"], "publish": False}
    subset["saas"] = subset.pop("saas")
    packages, _, _ = resolver.resolve(dict.fromkeys(fetch.URLS, empty), subset)
    assert {row for row in packages["saas"][1] if row[1].endswith("mozilla.org")} == {
        ("suffix", f"{host}.mozilla.org")
        for host in ("addons", "support", "wiki", "bugzilla")
    }


def test_update_empty_cache(tmp_path, monkeypatch):
    from ruleset_builder.sources.update import update

    monkeypatch.chdir(tmp_path)
    (tmp_path / ".local/tmp").mkdir(parents=True)
    monkeypatch.setattr(
        fetch, "LOCK", {"sources": {"cf4": {"url": "https://example.org"}}}
    )
    data = b"192.0.2.0/24\n"
    monkeypatch.setattr(
        fetch, "download", lambda url, path, agent: path.write_bytes(data)
    )
    update(lambda *args, **kwargs: None)
    assert (fetch.CACHE / "cf4").read_bytes() == data


def test_build_checksums(tmp_path, monkeypatch):
    from ruleset_builder import cli

    monkeypatch.chdir(tmp_path)
    root = tmp_path / "dist"
    root.mkdir()
    tool = tmp_path / "tool"
    tool.touch()
    monkeypatch.setattr(cli, "TOOL", tool)
    monkeypatch.setattr(cli, "plan", lambda _: {})
    monkeypatch.setattr(cli, "resolve", lambda *_: ({}, [], []))
    monkeypatch.setattr(cli, "probes", lambda *_: None)
    cli.run(root, {}, True)
    sums = root / "SHA256SUMS"
    assert (
        sums.read_text() == f"{fetch.digest(root / 'manifest.json')}  ./manifest.json\n"
    )
    sums.unlink()
    with pytest.raises(ValueError, match="Missing SHA256SUMS"):
        cli.run(root, {}, False)


def test_package_licenses():
    from pathlib import Path

    from ruleset_builder.report import package_license, validate_licenses
    from ruleset_builder.resolve import plan

    specs = plan(Path("recipes"))
    packages = {
        n: {"license": package_license(n, specs)}
        for n, s in specs.items()
        if s.get("publish", True)
    }
    assert len(packages) == 58
    assert {n for n, p in packages.items() if p["license"] == "GPL-3.0-only"} == {
        "reject-ads",
        "reject-ads-lite",
    }
    assert "WTFPL" in packages["cn"]["license"]
    assert packages["private-domain"]["license"] == "LicenseRef-IANA"
    validate_licenses(packages, specs)
    packages["reject-ads-lite"]["license"] = "MIT"
    with pytest.raises(ValueError, match="reject-ads-lite"):
        validate_licenses(packages, specs)


def test_reports(tmp_path, monkeypatch):
    import json
    import sys

    from ruleset_builder import cli

    root = tmp_path / "dist"
    root.mkdir()
    manifest = root / "manifest.json"
    out = tmp_path / "docs"
    prev = tmp_path / "old.json"
    pkg = {
        "clients": {"mihomo": "ai.mrs"},
        "recommended": "ai.list",
        "bytes": {"ai.mrs": 456},
        "count": 12,
        "license": "MIT",
    }
    manifest.write_text(
        json.dumps(
            {
                "packages": {"ai": pkg},
                "order_contract": [["ai"]],
                "sources": {},
                "mihomo": "v1",
                "dlc_commit": "abc",
            }
        )
    )
    monkeypatch.setattr(cli, "install", lambda *_: pytest.fail("tool installation"))
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "ruleset-builder",
            "report",
            "--manifest",
            str(manifest),
            "--previous",
            str(prev),
            "--out",
            str(out),
        ],
    )
    cli.main()
    assert "456" in (out / "CATALOG.md").read_text()
    assert "chatgpt.com" in (out / "PROBES.md").read_text()
    notes = out / "release-notes.md"
    assert "Added: ai" in notes.read_text()
    prev.write_text(json.dumps({"packages": {"ai": {"count": 9}, "old": {"count": 7}}}))
    cli.main()
    assert all(t in notes.read_text() for t in ("+3", "-7", "Removed: old"))
    sys.argv[-1] = str(root / "docs")
    with pytest.raises(ValueError, match="outside dist"):
        cli.main()
    assert list(root.iterdir()) == [manifest]


def test_issue_forms():
    from pathlib import Path

    import yaml

    directory = Path(".github/ISSUE_TEMPLATE")
    for name in ("config", "mishit", "new-service"):
        form = yaml.safe_load((directory / f"{name}.yml").read_text())
        if name == "config":
            assert form["blank_issues_enabled"] is False
        else:
            assert form["name"] and form["description"] and form["body"]


def _write_pkg(root, name, kind, lines, *, manifest=None, sums=None):
    rel = f"mihomo/{kind}/{name}.txt"
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    data = ("\n".join(lines) + "\n").encode()
    path.write_bytes(data)
    if manifest is None:
        manifest = {"packages": {}}
    manifest["packages"][name] = {
        "type": kind,
        "behavior": kind,
        "count": len(lines),
        "files": [rel],
    }
    if sums is not None:
        from hashlib import sha256

        sums[rel] = sha256(data).hexdigest()
    return manifest, data


def _finalize_root(root, manifest, sums=None):
    import json
    from hashlib import sha256

    m_data = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    (root / "manifest.json").write_bytes(m_data)
    if sums is not None:
        sums["manifest.json"] = sha256(m_data).hexdigest()
        (root / "SHA256SUMS").write_text(
            "".join(f"{h}  ./{rel}\n" for rel, h in sorted(sums.items())),
            encoding="utf-8",
        )


def test_ip_semantic_shrink_cernet_and_regressions():
    from ruleset_builder.shrink import check_shrink, ip_loss

    removed_36 = [
        "240a:a600::/23",
        "240a:ab00::/24",
        "240a:a300::/24",
        "240a:a400::/24",
        "240a:a500::/25",
        "240a:aa80::/25",
        "240a:a200::/25",
        "240a:a100::/25",
        "240a:a280::/26",
        "240a:aa00::/26",
        "240a:a180::/26",
        "240a:a580::/26",
        "240a:a2e0::/27",
        "240a:a5c0::/27",
        "240a:aa40::/27",
        "240a:a1e0::/27",
        "240a:a1c0::/28",
        "240a:a2c0::/28",
        "240a:aa70::/28",
        "240a:a5e0::/28",
        "240a:a2d0::/29",
        "240a:a1d0::/29",
        "240a:aa68::/29",
        "240a:a5f0::/29",
        "240a:aa60::/30",
        "240a:a1dc::/30",
        "240a:a2dc::/30",
        "240a:a5fc::/30",
        "240a:a5f8::/31",
        "240a:aa66::/31",
        "240a:a1d8::/31",
        "240a:a2d8::/31",
        "240a:a5fb::/32",
        "240a:aa64::/32",
        "240a:a2db::/32",
        "240a:a1db::/32",
    ]
    added_4 = ["240a:a400::/22", "240a:aa00::/23", "240a:a200::/23", "240a:a100::/24"]
    fillers = [f"192.0.2.{i}/32" for i in range(0, 256, 2)] + [
        f"198.51.100.{i}/32" for i in range(0, 152, 2)
    ]
    assert len(fillers) == 204
    old = ip.normalize([ip.block(c) for c in removed_36 + fillers])
    new = ip.normalize([ip.block(c) for c in added_4 + fillers])
    assert len(list(ip.cidrs(old))) == 240
    assert len(list(ip.cidrs(new))) == 208
    assert ip.combine(old, new, "difference") == []
    assert ip_loss(old, new) is None
    check_shrink(
        {"packages": {"cn-cernet-ip": {"count": 240, "type": "ipcidr"}}},
        {"packages": {"cn-cernet-ip": {"count": 208, "type": "ipcidr"}}},
        previous_rows={"cn-cernet-ip": ("ipcidr", old)},
        current_rows={"cn-cernet-ip": ("ipcidr", new)},
    )

    # IPv4 loss masked by IPv6 growth must fail.
    old = [ip.block("10.0.0.0/24"), ip.block("2001:db8::/32")]
    new = [
        ip.block("10.0.0.0/25"),
        ip.block("2001:db8::/32"),
        ip.block("2001:db8:1::/48"),
    ]
    assert ip_loss(old, new) is not None

    # One /48 or /64 outsider beside a /22 must fail via affected-CIDR ratio.
    for outsider in ("2001:db8::/48", "2001:db8::/64"):
        old = [ip.block("240a:a400::/22"), ip.block(outsider)]
        new = [ip.block("240a:a400::/22")]
        losses = ip_loss(old, new)
        assert losses and losses[0]["affected_cidrs"] == 1

    # Thirty disjoint non-adjacent /48 outsiders beside a /22 must fail.
    old = [ip.block("240a:a400::/22")] + [
        ip.block(f"2001:db8:{i * 2}::/48") for i in range(30)
    ]
    new = [ip.block("240a:a400::/22")]
    losses = ip_loss(old, new)
    assert losses and losses[0]["affected_cidrs"] == 30

    # Exact 10% threshold pins (IPv4 and IPv6).
    v4_100 = [ip.block(f"192.0.2.{i * 2}/32") for i in range(100)]
    assert ip_loss(v4_100, v4_100[10:]) is None
    assert ip_loss(v4_100, v4_100[11:]) is not None
    assert ip_loss(v4_100, v4_100[10:] + [ip.block("240a:a400::/22")]) is None
    v6_156 = [ip.block(f"2001:db8:{i * 2}::/48") for i in range(156)]
    assert ip_loss(v6_156, v6_156[15:]) is None
    assert ip_loss(v6_156, v6_156[16:]) is not None

    # Equal-count substitution fails with rows, passes count-only fallback.
    sub_old = [ip.block("10.0.0.0/24")]
    sub_new = [ip.block("10.0.1.0/24")]
    assert ip_loss(sub_old, sub_new) is not None
    check_shrink(
        {"packages": {"x": {"count": 1, "type": "ipcidr"}}},
        {"packages": {"x": {"count": 1, "type": "ipcidr"}}},
    )

    # Absent family: adding IPv6 passes; dropping all IPv4 fails.
    assert (
        ip_loss(
            [ip.block("10.0.0.0/24")],
            [ip.block("10.0.0.0/24"), ip.block("2001:db8::/32")],
        )
        is None
    )
    assert (
        ip_loss(
            [ip.block("10.0.0.1/32"), ip.block("2001:db8::/32")],
            [ip.block("2001:db8::/32")],
        )
        is not None
    )

    # Optional address totals never excuse a count-only failure.
    with pytest.raises(ValueError, match="shrank >10%"):
        check_shrink(
            {
                "packages": {
                    "x": {
                        "count": 240,
                        "type": "ipcidr",
                        "ipv4_addresses": "100",
                        "ipv6_addresses": "1000",
                    }
                }
            },
            {
                "packages": {
                    "x": {
                        "count": 208,
                        "type": "ipcidr",
                        "ipv4_addresses": "100",
                        "ipv6_addresses": "2000",
                    }
                }
            },
        )

    # Package type change raises even at equal count.
    with pytest.raises(ValueError, match="Package type changed"):
        check_shrink(
            {"packages": {"x": {"count": 10, "type": "ipcidr"}}},
            {"packages": {"x": {"count": 10, "type": "domain"}}},
        )


def test_domain_semantic_shrink():
    from ruleset_builder.shrink import check_shrink, domain_loss

    ten = {("full", f"h{i}.example.com") for i in range(10)}
    # Benign parent suffix consolidation (90% count drop) passes.
    assert domain_loss(ten, {("suffix", "example.com")}) is None
    # Genuine deletion: 9/10 passes, 8/10 fails.
    assert domain_loss(ten, {("full", f"h{i}.example.com") for i in range(9)}) is None
    assert (
        domain_loss(ten, {("full", f"h{i}.example.com") for i in range(8)}) is not None
    )

    # Partial cover: suffix + 2 uncovered fails; suffix + 1 uncovered passes.
    mixed = {("full", f"h{i}.example.com") for i in range(8)} | {
        ("full", "left.other.net"),
        ("full", "right.other.net"),
    }
    assert domain_loss(mixed, {("suffix", "example.com")}) is not None
    mixed_ok = {("full", f"h{i}.example.com") for i in range(9)} | {
        ("full", "left.other.net")
    }
    assert domain_loss(mixed_ok, {("suffix", "example.com")}) is None

    # Full apex does not cover children.
    assert domain_loss(ten, {("full", "example.com")}) is not None

    # Suffix narrowed to full fails cleanly without raising Domain subtraction exception.
    assert (
        domain_loss({("suffix", "a.example.org")}, {("full", "a.example.org")})
        is not None
    )

    # Unsafe consolidation refused with and without PSL.
    assert domain_loss(ten, {("suffix", "com")}) is not None
    gh = {("full", f"u{i}.github.io") for i in range(10)}
    assert domain_loss(gh, {("suffix", "github.io")}) is not None
    psl = domain.PSL("com\n*.github.io\n")
    assert domain_loss(ten, {("suffix", "com")}, psl=psl) is not None
    assert domain_loss(gh, {("suffix", "github.io")}, psl=psl) is not None
    assert domain_loss(ten, {("suffix", "example.com")}, psl=psl) is None

    # No cross-package credit.
    with pytest.raises(ValueError, match="vendor"):
        check_shrink(
            {
                "packages": {
                    "vendor": {"count": 10, "type": "domain"},
                    "cn": {"count": 1, "type": "domain"},
                }
            },
            {
                "packages": {
                    "vendor": {"count": 8, "type": "domain"},
                    "cn": {"count": 1, "type": "domain"},
                }
            },
            previous_rows={
                "vendor": ("domain", ten),
                "cn": ("domain", {("full", "a.cn")}),
            },
            current_rows={
                "vendor": (
                    "domain",
                    {("full", f"h{i}.example.com") for i in range(8)},
                ),
                "cn": ("domain", {("suffix", "example.com")}),
            },
        )


def test_shrink_allowances_integrity_and_report(tmp_path):
    from hashlib import sha256
    from pathlib import Path

    from ruleset_builder.shrink import check_shrink, load_allowances

    real = load_allowances(Path("shrink-allowances.yaml"))
    assert "vendor-google-cn" in real
    assert "cn-cernet-ip" not in real
    assert "vendor-apple-cn" not in real

    bad_path = tmp_path / "bad.yaml"
    for text in (
        "x:\n  from: 10\n  to: 5\n  reason: mixed\n",
        "x:\n  old_sha256: abc\n  new_sha256: def\n  reason: short\n",
        f"x:\n  old_sha256: {'a' * 64}\n  new_sha256: {'b' * 64}\n  reason: ' '\n",
    ):
        bad_path.write_text(text)
        with pytest.raises(ValueError, match="Invalid shrink allowance"):
            load_allowances(bad_path)

    prev_dir = tmp_path / "prev"
    curr_dir = tmp_path / "curr"
    prev_sums, curr_sums = {}, {}
    pm, p_bytes = _write_pkg(
        prev_dir, "pkg1", "domain", ["+.a.com", "+.b.com"], sums=prev_sums
    )
    pm, p2_bytes = _write_pkg(
        prev_dir, "pkg2", "domain", ["+.c.com", "+.d.com"], manifest=pm, sums=prev_sums
    )
    cm, c_bytes = _write_pkg(
        curr_dir, "pkg1", "domain", ["a.com", "+.b.com"], sums=curr_sums
    )
    cm, _ = _write_pkg(
        curr_dir, "pkg2", "domain", ["+.c.com", "+.d.com"], manifest=cm, sums=curr_sums
    )
    _finalize_root(prev_dir, pm, prev_sums)
    _finalize_root(curr_dir, cm, curr_sums)

    # Legacy count waiver must NOT clear text-backed loss.
    report = tmp_path / "shrink-diff.md"
    with pytest.raises(ValueError, match="pkg1 semantic shrink"):
        check_shrink(
            pm,
            cm,
            {"pkg1": {"from": 2, "to": 1}},
            previous_root=prev_dir,
            current_root=curr_dir,
            report_path=report,
        )
    assert report.exists() and "Publication was skipped" in report.read_text()

    # Exact hash waiver clears pkg1 only and removes stale report.
    hash_allow = {
        "pkg1": {
            "old_sha256": sha256(p_bytes).hexdigest(),
            "new_sha256": sha256(c_bytes).hexdigest(),
            "reason": "reviewed split",
        }
    }
    check_shrink(
        pm,
        cm,
        hash_allow,
        previous_root=prev_dir,
        current_root=curr_dir,
        report_path=report,
    )
    assert not report.exists()

    # Same allowance must NOT waive pkg2 when pkg2 shrinks.
    cm2, _ = _write_pkg(
        curr_dir, "pkg2", "domain", ["c.com", "+.d.com"], manifest=cm, sums=curr_sums
    )
    _finalize_root(curr_dir, cm2, curr_sums)
    with pytest.raises(ValueError, match="pkg2 semantic shrink"):
        check_shrink(
            pm,
            cm2,
            {**hash_allow, "pkg2": hash_allow["pkg1"]},
            previous_root=prev_dir,
            current_root=curr_dir,
        )

    # Report sample list is bounded to 20 entries.
    many_old = tmp_path / "many_old"
    many_new = tmp_path / "many_new"
    mm_old, _ = _write_pkg(
        many_old, "big", "domain", [f"h{i}.example.com" for i in range(40)]
    )
    mm_new, _ = _write_pkg(many_new, "big", "domain", ["h0.example.com"])
    _finalize_root(many_old, mm_old)
    _finalize_root(many_new, mm_new)
    with pytest.raises(ValueError, match="big semantic shrink"):
        check_shrink(
            mm_old,
            mm_new,
            previous_root=many_old,
            current_root=many_new,
            report_path=report,
        )
    sample_lines = [
        ln for ln in report.read_text().splitlines() if ln.startswith("  - `")
    ]
    assert len(sample_lines) == 20

    # Integrity failures (missing file, bad SHA256SUMS, count mismatch) raise even with 0 count delta.
    (prev_dir / "mihomo/domain/pkg2.txt").unlink()
    with pytest.raises(ValueError, match="Missing baseline rule file"):
        check_shrink(pm, pm, previous_root=prev_dir, current_root=prev_dir)
    (prev_dir / "mihomo/domain/pkg2.txt").write_bytes(p2_bytes)
    bad_sums = {**prev_sums, "mihomo/domain/pkg1.txt": "0" * 64}
    _finalize_root(prev_dir, pm, bad_sums)
    with pytest.raises(ValueError, match="Baseline SHA256SUMS mismatch"):
        check_shrink(pm, pm, previous_root=prev_dir, current_root=prev_dir)
    _finalize_root(prev_dir, pm, prev_sums)
    pm_bad = {
        "packages": {**pm["packages"], "pkg1": {**pm["packages"]["pkg1"], "count": 99}}
    }
    with pytest.raises(ValueError, match="Baseline count mismatch"):
        check_shrink(pm_bad, pm, previous_root=prev_dir, current_root=prev_dir)


def test_verify_skips_when_no_baseline(tmp_path, monkeypatch):
    from ruleset_builder import cli

    monkeypatch.chdir(tmp_path)
    root = tmp_path / "dist"
    root.mkdir()
    tool = tmp_path / "tool"
    tool.touch()
    monkeypatch.setattr(cli, "TOOL", tool)
    monkeypatch.setattr(cli, "plan", lambda _: {})
    monkeypatch.setattr(cli, "resolve", lambda *_: ({}, [], []))
    monkeypatch.setattr(cli, "probes", lambda *_: None)
    cli.run(root, {}, True)
    cli.run(root, {}, False, previous=None)
    assert not (tmp_path / ".local/cache/previous-manifest.json").exists()


def test_update_semantic_shrink_does_not_promote(tmp_path, monkeypatch):
    from ruleset_builder.shrink import check_shrink
    from ruleset_builder.sources.update import update

    monkeypatch.chdir(tmp_path)
    (tmp_path / ".local/tmp").mkdir(parents=True)
    fetch.CACHE.mkdir()
    old = fetch.CACHE / "cf4"
    old.write_bytes(b"old")
    fetch.LOCK_PATH.write_bytes(b"original")
    monkeypatch.setattr(
        fetch, "LOCK", {"sources": {"cf4": {"url": "https://example.org"}}}
    )
    monkeypatch.setattr(
        fetch,
        "download",
        lambda url, path, user_agent=None: path.write_bytes(b"1.1.1.0/24\n"),
    )

    def shrink_fail(*args, **kwargs):
        check_shrink(
            {"packages": {"x": {"count": 10, "type": "ipcidr"}}},
            {"packages": {"x": {"count": 8, "type": "ipcidr"}}},
        )

    with pytest.raises(ValueError, match="shrank >10%"):
        update(shrink_fail)
    assert old.read_bytes() == b"old"
    assert fetch.LOCK_PATH.read_bytes() == b"original"


def test_update_bgptools_retry_reuses_matching_cache(tmp_path, monkeypatch):
    import os

    from ruleset_builder.sources.update import update

    monkeypatch.chdir(tmp_path)
    (tmp_path / ".local/tmp").mkdir(parents=True)
    fetch.CACHE.mkdir()
    cached = fetch.CACHE / "cf4"
    cached.write_bytes(b"1.1.1.0/24\n")
    os.utime(cached, (0, 0))
    (fetch.CACHE / "cf4.request").touch()
    entry = {
        "url": "https://example.org/table.txt",
        "user_agent": "builder",
        "min_interval_sec": 1800,
        "sha256": fetch.digest(cached),
    }
    monkeypatch.setattr(fetch, "LOCK", {"sources": {"cf4": entry}})
    calls = []

    def download(url, path, user_agent=None):
        calls.append(url)
        path.write_bytes(b"bad")

    monkeypatch.setattr(fetch, "download", download)
    update(lambda *args, **kwargs: None)
    assert not calls

    # Mismatched digest must still refuse cache reuse.
    cached.write_bytes(b"corrupt")
    os.utime(cached, (0, 0))
    with pytest.raises(ValueError):
        update(lambda *args, **kwargs: None)
    assert calls == ["https://example.org/table.txt"]

    # Reject source configs combining snapshot and min_interval_sec.
    monkeypatch.setattr(
        fetch,
        "LOCK",
        {
            "sources": {
                "bad": {
                    "url": "https://example.org/{snapshot}",
                    "snapshot": "abc",
                    "min_interval_sec": 1800,
                    "sha256": "0" * 64,
                }
            }
        },
    )
    with pytest.raises(ValueError, match="Invalid source config"):
        update(lambda *args, **kwargs: None)
