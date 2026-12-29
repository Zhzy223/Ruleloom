import json

import pytest

from ruleset_builder.cli import DIST, run
from ruleset_builder.ir.domain import parents
from ruleset_builder.sources.fetch import CACHE, TOOL, URLS
from ruleset_builder.verify import parse, roundtrip


@pytest.mark.skipif(not DIST.exists(), reason="Build dist first")
def test_real_outputs():
    run(DIST, {key: CACHE / key for key in URLS}, False)
    manifest = json.loads((DIST / "manifest.json").read_text())
    packages = manifest["packages"]
    assert "overlay-ip" in packages and "overlay-ip" not in manifest["optional"]
    assert len(packages) == 58
    assert all(
        p["clients"]["concord"] == p["clients"]["mihomo"] for p in packages.values()
    )
    assert all(
        p["required_files"] == p["domainset_parts"]
        for p in packages.values()
        if p["count"] > 10000 and p["type"] == "domain"
    )
    assert any(
        r["package"] == "reject-ads" and r["reason"] == "protected" and r["count"] > 0
        for r in manifest["exclusion_summary"]
    )
    assert len(packages["media"]["composed_of"]) == 9
    ads = packages["reject-ads"]
    assert ads["mobile_alternative"] == "reject-ads-lite"
    assert ads["clients"]["shadowrocket"] == ads["domainset_parts"]
    assert packages["reject-ads-lite"]["count"] <= 15000
    assert packages["reject-ads-lite"]["subset_of"] == "reject-ads"
    assert all(item["package"] in packages for item in manifest["excluded_rules"])
    assert all(pkg["recommended"] in pkg["files"] for pkg in packages.values())
    assert "shadowrocket/domain/cn.list" not in packages["cn"]["files"]
    for name in ("cn", "cn-lite"):
        assert {
            "package": "proxy-exceptions",
            "overrides": name,
            "witness": "wetv.qq.com",
        } in manifest["overrides"]
    assert {
        "package": "vendor-google-cn",
        "overrides": "vendor-google-noncn",
        "witness": "www.googleapis.cn",
    } in manifest["overrides"]


@pytest.mark.skipif(not TOOL.exists(), reason="Requires local Mihomo")
def test_same_count_substitution(tmp_path):
    txt = tmp_path / "x.txt"
    txt.write_bytes(b"a.com\n")
    roundtrip(txt, "domain", {("full", "a.com")}, True)
    txt.write_bytes(b"b.com\n")
    with pytest.raises(ValueError, match="MRS mismatch"):
        roundtrip(txt, "domain", {("full", "b.com")}, False)


@pytest.mark.skipif(not DIST.exists(), reason="Build dist first")
def test_first_match_order():
    manifest = json.loads((DIST / "manifest.json").read_text())
    pending = {
        "services.googleapis.cn": "vendor-google-noncn",
        "other.googleapis.cn": "vendor-google-noncn",
        "www.googleapis.com": "vendor-google-noncn",
        "rr4---sn-ni5eln7e.xn--ngstr-lra8j.com": "vendor-google-noncn",
        "connectivitycheck.gstatic.com": "vendor-google-noncn",
        "android.googleapis.com": "vendor-google-noncn",
        "fcmregistrations.googleapis.com": "vendor-google-noncn",
        "update.googleapis.com": "vendor-google-noncn",
        "www.googleapis.cn": "vendor-google-cn",
        "gemini.gstatic.com": "ai-google",
        "youtubei.googleapis.com": "media-youtube",
        "cp10.cloudflare.com": "ai-apple",
        "pool.ntp.org": "connectivity-cn",
        "ocsp.digicert.cn": "connectivity-cn",
        "hw-edge-v2.solseed.cn": "cn",
        "img.teddymobile.cn": "cn",
        "crashlyticsreports-pa.googleapis.com": "reject-telemetry",
        "login.microsoft.com": "vendor-microsoft-cn",
        "login.partner.microsoftonline.cn": "vendor-microsoft-cn",
        "aadcdn.msftauthimages.net": "vendor-microsoft-cn",
        "accounts.gstatic.com": "vendor-google-noncn",
        "oauth2.googleapis.com": "vendor-google-noncn",
        "play.itunes.apple.com": "vendor-apple-cn",
        "hls.itunes.apple.com": "media-appletv",
        "wide-youtube.l.google.com": "media-youtube",
        "cn.sc.com": "cn-direct-critical",
        "dcn01.ps4.update.playstation.net": "bulk-direct",
        "alibaba.cdn.steampipe.steamcontent.com": "bulk-direct",
        "byteglb.com": "media-tiktok",
        "featuregates.org": "ai-deps",
        "www.tiktok.com": "media-tiktok",
        "play.max.com": "media-hbo",
        "www.primevideo.com": "media-primevideo",
        "store.steampowered.com": "gaming",
        "dl.steam.clngaa.com": "bulk-direct",
        "js.stripe.com": "ai-deps",
        "www.paypal.com": "finance-global",
        "doubleclick.net": "reject-ads",
        "httpdns.alicdn.com": "reject-httpdns",
        "scholar.google.com": "vendor-google-noncn",
        "gemini.google.com": "ai-google",
        "dns.google": "dns-endpoints",
        "meet.google.com": "comm-rtc",
        "login.microsoftonline.com": "vendor-microsoft-cn",
        "login.live.com": "vendor-microsoft-noncn",
        "cn.bing.com": "vendor-microsoft-cn",
        "www.bing.com": "vendor-microsoft-noncn",
        "tv.apple.com": "media-appletv",
        "tenant.ts.net": "overlay-net",
        "auth.microsoft.cn": "vendor-microsoft-cn",
        "accounts.googleapis.com": "vendor-google-noncn",
        "play.googleapis.com": "vendor-google-noncn",
        "mask.icloud.com": "proxy-exceptions",
        "mask-api.icloud.com": "proxy-exceptions",
        "www.icloud.com": "vendor-icloud",
        "gateway.icloud.com": "vendor-icloud",
        "icloud.apple.com": "vendor-icloud",
        "api.apple-cloudkit.com": "vendor-icloud",
        "p217-contacts.icloud.com.cn": "vendor-icloud-cn",
        "gs-loc-cn.apple.com": "vendor-icloud-cn",
        "guzzoni.apple.com": "ai-apple",
        "guzzoni.smoot.apple.com": "ai-apple",
        "apple-relay.cloudflare.com": "ai-apple",
        "icloud-content.com": "vendor-icloud",
        "icloud-content.com.cn": "vendor-icloud-cn",
        "icloud.com.cn": "vendor-icloud-cn",
        "imap.mail.me.com": "vendor-icloud",
        "apple-relay.apple.com": "ai-apple",
        "apple-relay.fastly-edge.com": "ai-apple",
        "cp4.cloudflare.com": "ai-apple",
        "mask-h2.icloud.com": "proxy-exceptions",
        "apple.cn": "connectivity-cn",
        "time.apple.com": "connectivity-cn",
        "ocsp2.apple.com": "connectivity-cn",
        "www.apple.com": "vendor-apple-cn",
        "mzstatic.com": "vendor-apple-cn",
        "swcdn.apple.com": "bulk-direct",
        "dl.google.com": "bulk-proxy",
        "teams.microsoft.com": "comm-rtc",
        "grok.x.com": "ai-xai",
        "wetv.qq.com": "proxy-exceptions",
        "codeload.github.com": "bulk-proxy",
        "msedge.b.tlu.dl.delivery.mp.microsoft.com": "bulk-direct",
        "r6---sn-o097znl6.gvt1.com": "bulk-proxy",
        "uploads.github.com": "dev",
        "registry.ollama.ai": "dev",
        "cas-server.xethub.hf.co": "dev",
    }
    for layer in manifest["order_contract"]:
        for name in layer:
            if manifest["packages"][name]["behavior"] != "domain":
                continue
            path = DIST / "mihomo" / "domain" / f"{name}.txt"
            rows, _ = parse("domain", path.read_bytes())
            for host in list(pending):
                if ("full", host) in rows or any(
                    ("suffix", parent) in rows for parent in parents(host)
                ):
                    assert name == pending.pop(host), host
            if not pending:
                return
    assert not pending
