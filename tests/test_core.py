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
        "prev-manifest.json",
        "--notes-file release-docs/release-notes.md",
        "v$(date -u +%Y.%m.%d)",
        "refs/tags/$tag",
        "LICENSES NOTICE.md CATALOG.md PROBES.md",
    ):
        assert token in commands
    assert "sha256sum" not in commands
    checkout, setup, upload, download = [
        "actions/checkout@11d5960a326750d5838078e36cf38b85af677262",
        "astral-sh/setup-uv@d0cc045d04ccac9d8b7881df0226f9e82c39688e",
        "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02",
        "actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093",
    ]
    for job, pins in [
        (ci["jobs"]["test"], [checkout, setup]),
        (build, [checkout, setup, upload]),
        (publish, [checkout, download]),
    ]:
        assert [step["uses"] for step in job["steps"] if "uses" in step] == pins
    assert "--skip-shrink-check" not in commands
    assert all("continue-on-error" not in s for s in steps)
    gates = [
        "uv sync --locked",
        "ruleset-builder fetch-tools",
        "origin/release:dist/manifest.json",
        "ruleset-builder update",
        "ruleset-builder build --offline",
        "ruleset-builder verify --offline",
        "uv run --locked pytest -q",
        "uv run --locked ruff check src tests",
        "uv run --locked ruff format --check src tests",
        "ruleset-builder report",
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
