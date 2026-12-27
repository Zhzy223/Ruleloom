# Ruleloom · Routing probes

match = included · miss = excluded · first_miss = included, but an earlier layer wins

| Package | Assertion | Inputs |
|---|---|---|
| `dns-endpoints` | match | `dns11.quad9.net`, `dns.mullvad.net`, `dns.google`, `cloudflare-dns.com`, `doh.pub`, `dns.alidns.com`, `mozilla.cloudflare-dns.com` |
| `dns-endpoints` | miss | `www.google.com`, `www.cloudflare.com`, `child.dns.google` |
| `lan` | match | `192.168.1.1`, `10.0.0.1`, `::1`, `fc00::1`, `fe80::1` |
| `lan` | miss | `8.8.8.8`, `100.64.0.1`, `2001:3::1` |
| `overlay-ip` | match | `100.64.0.1`, `100.100.100.100` |
| `overlay-ip` | miss | `192.168.1.1`, `198.18.0.1`, `8.8.8.8` |
| `overlay-net` | match | `tenant.ts.net`, `login.tailscale.com`, `my.zerotier.com`, `rustdesk.com`, `parsec.app`, `cfargotunnel.com` |
| `overlay-net` | miss | `example.org` |
| `private-domain` | match | `localhost`, `printer.local`, `home.arpa`, `invalid`, `test` |
| `private-domain` | miss | `onion`, `example.onion` |
| `reserved` | match | `192.88.99.1`, `2001:10::1`, `224.0.0.251`, `ff02::1`, `198.18.0.1`, `100.64.0.1`, `2001:db8::1` |
| `reserved` | miss | `2001:20::1`, `2001:30::1`, `64:ff9b::1`, `::ffff:8.8.8.8`, `2001::1`, `2002::1`, `2001:1::1`, `2001:1::2`, `2001:1::3`, `192.0.0.9`, `192.0.0.10`, `2001:3::1`, `10.0.0.1`, `::1` |
| `academic-institutional` | match | `ieeexplore.ieee.org`, `www.sciencedirect.com`, `pdf.sciencedirectassets.com`, `link.springer.com`, `static-content.springer.com`, `www.nature.com`, `dl.acm.org`, `watermark.silverchair.com`, `auth.openathens.net`, `www.taylorfrancis.com`, `research.ebsco.com`, `www.clinicalkey.com` |
| `academic-institutional` | miss | `arxiv.org`, `scholar.google.com`, `cloudfront.net`, `www.jhu.edu` |
| `bulk-direct` | match | `swcdn.apple.com`, `officecdn.microsoft.com`, `msedge.b.tlu.dl.delivery.mp.microsoft.com`, `dl.steam.clngaa.com`, `trts.baishancdnx.cn`, `download-cdn.jetbrains.com.cn`, `cn.download.nvidia.com`, `emdl.ws.microsoft.com`, `vscode.download.prss.microsoft.com`, `dcn01.ps4.update.playstation.net`, `dcn01.ps5.update.playstation.net`, `gs2.ww.prod.dl.playstation.net`, `gst.prod.dl.playstation.net`, `sgst.prod.dl.playstation.net`, `vulcan.dl.playstation.net`, `alibaba.cdn.steampipe.steamcontent.com`, `client-update.queniuqe.com`, `steampowered.com.8686c.com`, `steamstatic.com.8686c.com`, `lv.queniujq.cn`, `gstore.val.manlaxy.com` |
| `bulk-direct` | miss | `store.steampowered.com`, `steamcommunity.com`, `www.google.com`, `mesu.apple.com`, `windowsupdate.com`, `update.microsoft.com`, `sub.dl.google.com`, `gvt1.com`, `dl.google.com`, `steamcontent.com`, `cache1.steamcontent.com`, `updates-http.cdn-apple.com`, `auth.playstation.net` |
| `cn-direct-critical` | match | `www.12306.cn`, `www.alipay.com`, `www.icbc.com.cn`, `www.gov.cn` |
| `cn-direct-critical` | miss | `www.google.com` |
| `cn-mirror` | match | `mirrors.tuna.tsinghua.edu.cn`, `mirrors.ustc.edu.cn`, `registry.npmmirror.com`, `hf-mirror.com`, `goproxy.cn` |
| `cn-mirror` | miss | `www.google.com` |
| `connectivity-cn` | match | `www.apple.com.cn`, `apple.cn`, `www.apple.cn`, `ocsp2.apple.com`, `time.apple.com`, `update.microsoft.com`, `ipv6.msftconnecttest.com`, `captive.apple.com`, `www.msftconnecttest.com` |
| `connectivity-cn` | miss | `mask-h2.icloud.com`, `mask.icloud.com`, `mask-api.icloud.com` |
| `ai-anthropic` | match | `demo.frame.claudeusercontent.com`, `demo.claudeusercontent.com` |
| `ai-anthropic` | miss | `antspace.dev`, `x.claude.app`, `x.claude.site`, `x.claudepages.dev` |
| `ai-apple` | match | `guzzoni.apple.com`, `guzzoni.smoot.apple.com`, `apple-relay.apple.com`, `apple-relay.cloudflare.com`, `apple-relay.fastly-edge.com`, `cp4.cloudflare.com` |
| `ai-apple` | miss | `www.apple.com`, `gateway.icloud.com`, `api.smoot.apple.cn` |
| `ai-coding` | match | `cursor.com`, `githubcopilot.com`, `copilot-proxy.githubusercontent.com`, `copilot-workspace.githubnext.com` |
| `ai-coding` | miss | `x.windsurf.build` |
| `ai-deps` | match | `challenges.cloudflare.com`, `js.stripe.com`, `featuregates.org`, `statsigapi.net`, `assetsconfigcdn.org`, `featureassets.org`, `prodregistryv2.org` |
| `ai-google` | match | `aiplatform.googleapis.com`, `us-central1-aiplatform.googleapis.com`, `gemini.gstatic.com` |
| `ai-google` | miss | `googleapis.com`, `x.gemini.gstatic.com`, `x.ai.studio` |
| `ai-openai` | match | `files.oaiusercontent.com`, `chatgpt.livekit.cloud` |
| `ai-openai` | miss | `host.livekit.cloud`, `turn.livekit.cloud`, `x.chatgpt.site`, `x.openai.com.cdn.cloudflare.net` |
| `ai-other` | match | `demo.metaaiusercontent.com`, `poe.com` |
| `ai-other` | miss | `llama.com` |
| `ai-xai` | match | `grok.com` |
| `ai-xai` | miss | `x.com` |
| `bulk-proxy` | match | `objects.githubusercontent.com`, `release-assets.githubusercontent.com`, `codeload.github.com`, `files.pythonhosted.org`, `static.crates.io`, `us.aws.cdn.hf.co`, `cdn-lfs.huggingface.co`, `cdn-lfs-us-1.hf.co`, `production.cloudflare.docker.com`, `dd20bb891979d25aebc8bec07b2b3bbc.r2.cloudflarestorage.com`, `docker-images-prod.6aa30f8b08e16409b46e0173d6de2f56.r2.cloudflarestorage.com`, `dl.google.com`, `r6---sn-o097znl6.gvt1.com`, `transfer.xethub-eu.hf.co`, `us.gcp.cdn.hf.co`, `production.cloudfront.docker.com`, `cdn01.quay.io`, `pkg-containers.githubusercontent.com`, `download.jetbrains.com`, `repo.anaconda.com`, `conda.anaconda.org`, `ms-python.gallerycdn.vsassets.io`, `civitai-delivery-worker-prod.5ac0637cfd0766c97916cefa3764fbdf.r2.cloudflarestorage.com` |
| `bulk-proxy` | miss | `github.com`, `raw.githubusercontent.com`, `huggingface.co`, `hf.co`, `pypi.org`, `crates.io`, `registry.npmjs.org`, `proxy.golang.org`, `googlevideo.com`, `pdf.sciencedirectassets.com`, `r2.cloudflarestorage.com`, `other.r2.cloudflarestorage.com`, `chatgpt.com`, `hub.docker.com`, `registry-1.docker.io`, `auth.docker.io`, `ollama.com`, `civitai.com`, `ghcr.io`, `formulae.brew.sh`, `uploads.github.com`, `registry.ollama.ai`, `cdn.civitai.com`, `cas-server.xethub.hf.co`, `cas-bridge.xethub.hf.co`, `xethub.hf.co` |
| `proxy-exceptions` | match | `wetv.qq.com`, `us.weibo.com`, `community.oneplus.com`, `mask.icloud.com`, `mask-h2.icloud.com`, `mask-api.icloud.com`, `larksuite.com`, `voovmeeting.com`, `oss-ap-southeast-1.aliyuncs.com` |
| `proxy-exceptions` | miss | `mp.weixin.qq.com`, `www.weibo.com`, `sts.aliyuncs.com`, `byteglb.com`, `byteoversea.com`, `byteoversea.net`, `ibytedtos.com`, `ibyteimg.com` |
| `reject-ads` | match | `doubleclick.net`, `googleadservices.com`, `pagead2.googlesyndication.com`, `adchina.com` |
| `reject-ads` | miss | `chatgpt.com`, `api.openai.com`, `claude.ai`, `challenges.cloudflare.com`, `js.stripe.com`, `login.microsoftonline.com`, `accounts.google.com`, `appleid.apple.com`, `ocsp.apple.com`, `ocsp2.apple.com`, `ocsp.digicert.com`, `www.alipay.com`, `pay.weixin.qq.com`, `www.paypal.com`, `ieeexplore.ieee.org`, `ds.carsi.edu.cn`, `www.cnki.net`, `dns.google`, `cloudflare-dns.com`, `dns.alidns.com`, `doh.pub`, `dot.pub`, `www.youtube.com`, `www.netflix.com`, `github.com`, `meet.google.com`, `httpdns.alicdn.com`, `httpdns.n.netease.com`, `httpdns.bilivideo.com`, `httpdns.baidubce.com`, `httpdns.meituan.com`, `httpdns.push.oppomobile.com`, `browser-intake-datadoghq.com`, `telemetry.mozilla.org`, `featuregates.org`, `statsigapi.net`, `assetsconfigcdn.org`, `featureassets.org`, `prodregistryv2.org`, `xapi.ozon.ru`, `xapi.ozon.com`, `xapi.ozon.kz`, `xapi.ozon.by`, `xapi.ozon.com.kz`, `xapi.ozon.com.by`, `xapi.ozonru.me`, `api.us-east-1.aiv-delivery.net`, `api.eu-west-1.aiv-delivery.net`, `api.us-west-2.aiv-delivery.net`, `s.youtube.com`, `sentry-cdn.com`, `getsentry.com`, `sentry.dev`, `app.segment.com`, `segment.io`, `datadoghq.eu` |
| `reject-ads-lite` | match | `doubleclick.net`, `googleadservices.com`, `pagead2.googlesyndication.com`, `adchina.com` |
| `reject-ads-lite` | miss | `chatgpt.com`, `api.openai.com`, `claude.ai`, `challenges.cloudflare.com`, `js.stripe.com`, `login.microsoftonline.com`, `accounts.google.com`, `appleid.apple.com`, `ocsp.apple.com`, `ocsp2.apple.com`, `ocsp.digicert.com`, `www.alipay.com`, `pay.weixin.qq.com`, `www.paypal.com`, `ieeexplore.ieee.org`, `ds.carsi.edu.cn`, `www.cnki.net`, `dns.google`, `cloudflare-dns.com`, `dns.alidns.com`, `doh.pub`, `dot.pub`, `www.youtube.com`, `www.netflix.com`, `github.com`, `meet.google.com`, `httpdns.alicdn.com`, `httpdns.n.netease.com`, `httpdns.bilivideo.com`, `httpdns.baidubce.com`, `httpdns.meituan.com`, `httpdns.push.oppomobile.com`, `browser-intake-datadoghq.com`, `telemetry.mozilla.org`, `featuregates.org`, `statsigapi.net`, `assetsconfigcdn.org`, `featureassets.org`, `prodregistryv2.org`, `xapi.ozon.ru`, `xapi.ozon.com`, `xapi.ozon.kz`, `xapi.ozon.by`, `xapi.ozon.com.kz`, `xapi.ozon.com.by`, `xapi.ozonru.me`, `api.us-east-1.aiv-delivery.net`, `api.eu-west-1.aiv-delivery.net`, `api.us-west-2.aiv-delivery.net`, `s.youtube.com`, `sentry-cdn.com`, `getsentry.com`, `sentry.dev`, `app.segment.com`, `segment.io`, `datadoghq.eu` |
| `reject-httpdns` | match | `httpdns.alicdn.com`, `httpdns.n.netease.com`, `httpdns.bilivideo.com`, `httpdns.baidubce.com`, `httpdns.meituan.com`, `httpdns.push.oppomobile.com`, `dig.zjurl.cn`, `dig.bdurl.net`, `httpdns.qq.com`, `resolvers-cn.httpdns.aliyuncs.com`, `resolvers-hk.httpdns.aliyuncs.com`, `resolvers-sg.httpdns.aliyuncs.com`, `resolvers-us.httpdns.aliyuncs.com`, `resolvers-de.httpdns.aliyuncs.com` |
| `reject-httpdns` | miss | `chatgpt.com`, `api.openai.com`, `claude.ai`, `challenges.cloudflare.com`, `js.stripe.com`, `login.microsoftonline.com`, `accounts.google.com`, `appleid.apple.com`, `ocsp.apple.com`, `ocsp2.apple.com`, `ocsp.digicert.com`, `www.alipay.com`, `pay.weixin.qq.com`, `www.paypal.com`, `ieeexplore.ieee.org`, `ds.carsi.edu.cn`, `www.cnki.net`, `dns.google`, `cloudflare-dns.com`, `dns.alidns.com`, `doh.pub`, `dot.pub`, `www.youtube.com`, `www.netflix.com`, `github.com`, `meet.google.com`, `doubleclick.net`, `googleadservices.com`, `pagead2.googlesyndication.com`, `adchina.com`, `browser-intake-datadoghq.com`, `telemetry.mozilla.org` |
| `reject-telemetry` | match | `browser-intake-datadoghq.com`, `telemetry.mozilla.org`, `cdn.segment.com`, `browser-intake-datadoghq.eu`, `logs.datadoghq.com`, `metrics.agent.datadoghq.com`, `iam-rum-intake.datadoghq.com`, `webops-gtm.datadoghq.com`, `session-replay-datadoghq.com`, `datadoghq-browser-agent.com` |
| `reject-telemetry` | miss | `chatgpt.com`, `api.openai.com`, `claude.ai`, `challenges.cloudflare.com`, `js.stripe.com`, `login.microsoftonline.com`, `accounts.google.com`, `appleid.apple.com`, `ocsp.apple.com`, `ocsp2.apple.com`, `ocsp.digicert.com`, `www.alipay.com`, `pay.weixin.qq.com`, `www.paypal.com`, `ieeexplore.ieee.org`, `ds.carsi.edu.cn`, `www.cnki.net`, `dns.google`, `cloudflare-dns.com`, `dns.alidns.com`, `doh.pub`, `dot.pub`, `www.youtube.com`, `www.netflix.com`, `github.com`, `meet.google.com`, `doubleclick.net`, `googleadservices.com`, `pagead2.googlesyndication.com`, `adchina.com`, `httpdns.alicdn.com`, `httpdns.n.netease.com`, `httpdns.bilivideo.com`, `httpdns.baidubce.com`, `httpdns.meituan.com`, `httpdns.push.oppomobile.com`, `app.segment.com`, `datadoghq.eu` |
| `ai` | match | `files.oaiusercontent.com`, `demo.frame.claudeusercontent.com`, `aiplatform.googleapis.com`, `chatgpt.com`, `api.openai.com`, `claude.ai`, `api.anthropic.com`, `antigravity.google`, `generativelanguage.googleapis.com`, `grok.com`, `cursor.com`, `githubcopilot.com`, `windsurf.com`, `jetbrains.ai`, `opencode.ai`, `openrouter.ai`, `cline.bot`, `devin.ai`, `perplexity.ai`, `poe.com`, `mistral.ai`, `groq.com`, `cerebras.ai`, `elevenlabs.io`, `midjourney.com`, `suno.com`, `meta.ai` |
| `ai` | miss | `acme.turn.livekit.cloud`, `acme.host.livekit.cloud`, `antspace.dev`, `hf.co`, `cdn-lfs-us-1.hf.co`, `api.deepseek.com`, `chat.qwen.ai`, `deepseek.com`, `kimi.ai`, `qwen.ai`, `minimax.io`, `doubao.com`, `huggingface.co`, `cdn-lfs.hf.co`, `ollama.com`, `llama.com`, `browser-intake-datadoghq.com`, `googleapis.com`, `maps.googleapis.com`, `x.generativelanguage.googleapis.com`, `envato.com`, `liveperson.com`, `challenges.cloudflare.com`, `js.stripe.com`, `copilot-telemetry.githubusercontent.com` |
| `academic-open` | match | `arxiv.org`, `www.semanticscholar.org`, `openreview.net`, `www.overleaf.com`, `pubmed.ncbi.nlm.nih.gov`, `zenodo.org` |
| `academic-open` | miss | `ieeexplore.ieee.org`, `www.sciencedirect.com`, `chatgpt.com` |
| `comm-rtc` | match | `lync.com`, `teams.cloud.microsoft`, `us02web.zoom.us`, `meet.google.com`, `teams.microsoft.com`, `www.webex.com` |
| `comm-rtc` | miss | `meeting.tencent.com`, `www.dingtalk.com`, `www.feishu.cn`, `discord.com` |
| `comm-rtc-ip` | match | `2407:30c0::1`, `2620:123:2000::1`, `3.7.35.1`, `206.247.0.1` |
| `comm-rtc-ip` | miss | `1.1.1.1`, `91.108.56.1`, `166.111.4.100`, `192.168.1.1` |
| `comm-social` | match | `web.telegram.org`, `t.me`, `discord.com`, `x.com`, `www.reddit.com`, `web.whatsapp.com`, `signal.org` |
| `comm-social` | miss | `github.com`, `chatgpt.com`, `us02web.zoom.us` |
| `comm-telegram-ip` | match | `2a0a:f280::1`, `2a0a:f280:203::1`, `91.108.56.1`, `149.154.167.50`, `2001:67c:4e8::1` |
| `comm-telegram-ip` | miss | `1.1.1.1`, `8.8.8.8`, `192.168.1.1`, `166.111.4.100` |
| `dev` | match | `github.com`, `api.github.com`, `raw.githubusercontent.com`, `gitlab.com`, `pypi.org`, `registry.npmjs.org`, `crates.io`, `proxy.golang.org`, `huggingface.co`, `hf.co`, `ollama.com`, `stackoverflow.com`, `developer.mozilla.org`, `marketplace.visualstudio.com`, `console.aws.amazon.com`, `dash.cloudflare.com`, `vercel.com`, `ghcr.io`, `formulae.brew.sh`, `registry-1.docker.io`, `auth.docker.io`, `pkg.go.dev`, `registry.k8s.io`, `uploads.github.com`, `registry.ollama.ai`, `cdn.civitai.com`, `cas-server.xethub.hf.co`, `gist.githubusercontent.com`, `us.gcr.io`, `repo1.maven.org`, `pub.dev`, `sentry-cdn.com` |
| `dev` | miss | `user.github.io`, `demo.vercel.app`, `demo.netlify.app`, `demo.pages.dev`, `demo.workers.dev`, `chatgpt.com`, `claude.ai`, `arxiv.org`, `ieeexplore.ieee.org`, `copilot-proxy.githubusercontent.com`, `copilot-telemetry.githubusercontent.com`, `objects.githubusercontent.com`, `repo.anaconda.com`, `conda.anaconda.org`, `githubusercontent.com` |
| `finance-global` | match | `www.paypal.com`, `wise.com`, `ibkr.com`, `stripe.com`, `chase.com`, `citi.com`, `bankofamerica.com`, `wellsfargo.com`, `capitalone.com`, `sc.com`, `robinhood.com`, `adyen.com`, `checkout.com` |
| `finance-global` | miss | `www.alipay.com`, `pay.weixin.qq.com`, `anfutong.com`, `beibao.com` |
| `gaming` | match | `store.steampowered.com`, `epicgames.com`, `xbox.com`, `ubisoft.com`, `origin.com`, `ubi.com`, `ubisoftconnect.com`, `uplay.com`, `auth.playstation.net` |
| `gaming` | miss | `dl.steam.clngaa.com`, `login.live.com`, `github.com` |
| `media-appletv` | match | `tv.apple.com`, `hls.itunes.apple.com`, `hls-amt.itunes.apple.com`, `uts-api.itunes.apple.com`, `play-edge.itunes.apple.com`, `np-edge.itunes.apple.com` |
| `media-appletv` | miss | `chatgpt.com`, `dl.google.com`, `www.youtube.com` |
| `media-disney` | match | `www.disneyplus.com`, `bamgrid.com`, `dssott.com` |
| `media-disney` | miss | `chatgpt.com`, `dl.google.com`, `www.youtube.com` |
| `media-hbo` | match | `www.max.com`, `play.max.com`, `www.hbomax.com`, `discomax.com`, `hbomaxcdn.com`, `cdn.warnermediacdn.com`, `api.wbd.com`, `hbo.com.edgesuite.net`, `hbo.map.fastly.net` |
| `media-hbo` | miss | `hbo`, `www.primevideo.com`, `www.tiktok.com` |
| `media-netflix` | match | `www.netflix.com`, `nflxvideo.net`, `nflximg.net`, `nflxso.net`, `fast.com` |
| `media-netflix` | miss | `chatgpt.com`, `dl.google.com`, `www.youtube.com` |
| `media-other` | match | `www.twitch.tv`, `vimeo.com`, `soundcloud.com`, `nicovideo.jp`, `abema.tv`, `dazn.com`, `ani.gamer.com.tw` |
| `media-other` | miss | `chatgpt.com`, `dl.google.com`, `www.youtube.com`, `www.max.com`, `www.primevideo.com`, `www.tiktok.com` |
| `media-primevideo` | match | `www.primevideo.com`, `aiv-cdn.net`, `api.us-east-1.aiv-delivery.net`, `api.eu-west-1.aiv-delivery.net`, `api.us-west-2.aiv-delivery.net` |
| `media-primevideo` | miss | `amazonprimevideo.cn`, `amazonprimevideo.com.cn`, `www.max.com` |
| `media-spotify` | match | `open.spotify.com`, `scdn.co`, `spotifycdn.com` |
| `media-spotify` | miss | `chatgpt.com`, `dl.google.com`, `www.youtube.com` |
| `media-tiktok` | match | `www.tiktok.com`, `tiktokv.com`, `tiktokcdn.com`, `byteglb.com`, `byteoversea.com`, `byteoversea.net`, `ibytedtos.com`, `ibyteimg.com`, `tiktokcdn.com.edgesuite.net` |
| `media-tiktok` | miss | `bytedapm.com`, `roovza.inapps.appsflyersdk.com`, `www.douyin.com` |
| `media-youtube` | match | `www.youtube.com`, `googlevideo.com`, `wide-youtube.l.google.com`, `youtubei.googleapis.com`, `yt3.ggpht.com`, `ytimg.com`, `youtubeembeddedplayer.googleapis.com` |
| `media-youtube` | miss | `chatgpt.com`, `dl.google.com`, `www.netflix.com` |
| `saas` | match | `addons.mozilla.org`, `support.mozilla.org`, `www.notion.so`, `app.slack.com`, `www.figma.com`, `linear.app`, `obsidian.md`, `my.1password.com`, `vault.bitwarden.com`, `www.deepl.com`, `www.dropbox.com`, `segment.io` |
| `saas` | miss | `mozilla.cloudflare-dns.com`, `github.com`, `chatgpt.com`, `dropboxusercontent.com`, `notionusercontent.com`, `tenant.notion.site`, `developer.mozilla.org` |
| `vendor-apple-noncn` | match | `apple.news`, `books.apple.com`, `testflight.apple.com` |
| `vendor-apple-noncn` | miss | `tv.apple.com`, `www.apple.com`, `mask.icloud.com`, `apple-cloudkit.com`, `gateway.icloud.com` |
| `vendor-icloud` | match | `gateway.icloud.com`, `www.icloud.com`, `icloud-content.com`, `icloud.apple.com`, `apple-cloudkit.com`, `apple-livephotoskit.com`, `imap.mail.me.com`, `www.mac.com` |
| `vendor-icloud` | miss | `icloud.com.cn`, `p217-contacts.icloud.com.cn`, `gs-loc-cn.apple.com`, `www.apple.com` |
| `vendor-icloud` | first_miss | `mask.icloud.com`, `mask-h2.icloud.com`, `mask-api.icloud.com` |
| `vendor-icloud-cn` | match | `icloud.com.cn`, `icloud-content.com.cn`, `p217-contacts.icloud.com.cn`, `gs-loc-cn.apple.com` |
| `vendor-icloud-cn` | miss | `gateway.icloud.com`, `www.icloud.com`, `icloud.apple.com` |
| `media` | match | `www.max.com`, `play.max.com`, `www.primevideo.com`, `www.tiktok.com`, `www.youtube.com`, `googlevideo.com`, `wide-youtube.l.google.com`, `youtubei.googleapis.com`, `yt3.ggpht.com`, `ytimg.com`, `www.netflix.com`, `nflxvideo.net`, `nflximg.net`, `nflxso.net`, `fast.com`, `open.spotify.com`, `scdn.co`, `spotifycdn.com`, `www.disneyplus.com`, `bamgrid.com`, `dssott.com`, `tv.apple.com`, `hls.itunes.apple.com`, `hls-amt.itunes.apple.com`, `uts-api.itunes.apple.com`, `play-edge.itunes.apple.com`, `np-edge.itunes.apple.com`, `www.twitch.tv`, `vimeo.com`, `soundcloud.com`, `nicovideo.jp`, `abema.tv`, `dazn.com`, `ani.gamer.com.tw` |
| `media` | miss | `chatgpt.com`, `dl.google.com`, `play.itunes.apple.com` |
| `vendor-apple-cn` | match | `play.itunes.apple.com`, `www.apple.com`, `mzstatic.com`, `cdn-apple.com`, `aaplimg.com`, `apple-dns.net` |
| `vendor-apple-cn` | miss | `www.apple.com.cn`, `www.icloud.com`, `icloud.com.cn`, `gateway.icloud.com` |
| `vendor-apple-cn` | first_miss | `swcdn.apple.com`, `guzzoni.apple.com`, `guzzoni.smoot.apple.com`, `apple-relay.apple.com`, `icloud.apple.com`, `gs-loc-cn.apple.com`, `ocsp2.apple.com` |
| `vendor-google-cn` | match | `www.google.cn`, `g.cn`, `googleapis.cn` |
| `vendor-google-cn` | miss | `www.google.com`, `google-analytics.com` |
| `vendor-microsoft-cn` | match | `login.windows.net`, `auth.microsoft.cn`, `aadcdn.msftauthimages.net`, `aadcdn.msauthimages.net`, `login.microsoft.com`, `login.microsoftonline.com`, `cn.bing.com`, `portal.partner.microsoftonline.cn`, `aadcdn.msauth.net`, `aadcdn.msftauth.net` |
| `vendor-microsoft-cn` | miss | `login.live.com`, `r.bing.com`, `th.bing.com`, `statics.teams.cdn.office.net`, `shell.cdn.office.net`, `www.bing.com`, `www.microsoft.com` |
| `vendor-google-noncn` | match | `accounts.googleapis.com`, `accounts.gstatic.com`, `oauth2.googleapis.com`, `play.googleapis.com`, `play-lh.googleusercontent.com`, `www.google.com`, `scholar.google.com`, `mail.google.com`, `gmail.com`, `withgoogle.com`, `google.dev` |
| `vendor-google-noncn` | miss | `run.app`, `gateway.dev`, `kaggleusercontent.com`, `www.youtube.com`, `googlevideo.com`, `dns.google`, `ggpht.com`, `www.google.cn` |
| `vendor-google-noncn` | first_miss | `gemini.google.com`, `dl.google.com`, `meet.google.com` |
| `vendor-microsoft-noncn` | match | `login.live.com`, `www.microsoft.com`, `www.bing.com`, `onedrive.live.com`, `office.com`, `office365.com`, `sharepoint.com`, `msn.com`, `xbox.com` |
| `vendor-microsoft-noncn` | miss | `aadcdn.msftauthimages.net`, `aadcdn.msauthimages.net`, `azurecontainer.io`, `azureedge.us`, `0emm.com`, `copilot-stg.com`, `github.com`, `windowsupdate.com` |
| `vendor-microsoft-noncn` | first_miss | `teams.microsoft.com`, `login.microsoftonline.com`, `cn.bing.com` |
| `cn` | match | `www.baidu.com`, `api.deepseek.com`, `www.chaoxing.com`, `www.zhihuishu.com`, `www.icourse163.org`, `meeting.tencent.com`, `www.dingtalk.com`, `www.feishu.cn`, `www.cnki.net`, `ds.carsi.edu.cn`, `kimi.moonshot.cn`, `qwen.aliyun.com`, `hunyuan.tencent.com`, `mirrors.tuna.tsinghua.edu.cn`, `www.12306.cn`, `qq.com`, `www.qq.com`, `mp.weixin.qq.com`, `login.weixin.qq.com`, `docs.qq.com`, `www.weibo.com`, `www.mi.com`, `www.xiaomi.com`, `cos.ap-beijing.myqcloud.com`, `cn-hangzhou.log.aliyuncs.com`, `sts.aliyuncs.com`, `www.tsinghua.edu.cn`, `jwxt.tsinghua.edu.cn`, `www.gov.cn`, `stepfun.com`, `baichuan-ai.com`, `siliconflow.cn`, `neea.cn`, `www.taobao.com`, `www.jd.com`, `www.bilibili.com` |
| `cn` | miss | `chatgpt.com`, `claude.ai`, `www.google.com`, `mask.icloud.com`, `mask-api.icloud.com`, `cloudfront.net`, `www.sciencedirect.com`, `arxiv.org`, `larksuite.com`, `voovmeeting.com`, `cloudflareanycast.net`, `cloudflareglobal.net` |
| `cn-lite` | match | `www.baidu.com`, `api.deepseek.com`, `www.chaoxing.com`, `www.zhihuishu.com`, `www.icourse163.org`, `meeting.tencent.com`, `www.dingtalk.com`, `www.feishu.cn`, `www.cnki.net`, `ds.carsi.edu.cn`, `kimi.moonshot.cn`, `qwen.aliyun.com`, `hunyuan.tencent.com`, `mirrors.tuna.tsinghua.edu.cn`, `www.12306.cn`, `qq.com`, `www.qq.com`, `mp.weixin.qq.com`, `login.weixin.qq.com`, `docs.qq.com`, `www.weibo.com`, `www.mi.com`, `www.xiaomi.com`, `cos.ap-beijing.myqcloud.com`, `cn-hangzhou.log.aliyuncs.com`, `sts.aliyuncs.com`, `www.tsinghua.edu.cn`, `jwxt.tsinghua.edu.cn`, `www.gov.cn`, `stepfun.com`, `baichuan-ai.com`, `siliconflow.cn`, `neea.cn`, `www.taobao.com`, `www.jd.com`, `www.bilibili.com` |
| `cn-lite` | miss | `chatgpt.com`, `claude.ai`, `www.google.com`, `mask.icloud.com`, `mask-api.icloud.com`, `cloudfront.net`, `www.sciencedirect.com`, `arxiv.org`, `larksuite.com`, `voovmeeting.com`, `cloudflareanycast.net`, `cloudflareglobal.net` |
| `cn-cernet-ip` | match | `166.111.4.100`, `2001:da8:200::1`, `2001:250::1` |
| `cn-cernet-ip` | miss | `1.1.1.1`, `104.16.0.1`, `151.101.1.1`, `8.8.8.8`, `192.168.1.1`, `198.18.0.1`, `::ffff:8.8.8.8`, `64:ff9b::1`, `168.95.1.1`, `203.198.7.66`, `202.175.3.3`, `2001:288::1`, `2001:2e0::1`, `2001:df5:900::1`, `202.96.128.86`, `211.136.192.6` |
| `cn-ip` | match | `202.96.128.86`, `202.106.0.20`, `211.136.192.6`, `166.111.4.100`, `2001:da8:200::1` |
| `cn-ip` | miss | `1.1.1.1`, `104.16.0.1`, `151.101.1.1`, `8.8.8.8`, `192.168.1.1`, `198.18.0.1`, `::ffff:8.8.8.8`, `64:ff9b::1`, `168.95.1.1`, `203.198.7.66`, `202.175.3.3`, `2001:288::1`, `2001:2e0::1`, `2001:df5:900::1` |
| `geo-hkmotw` | match | `168.95.1.1`, `203.198.7.66`, `202.175.3.3`, `2001:288::1`, `2001:2e0::1`, `2001:df5:900::1` |
| `geo-hkmotw` | miss | `202.96.128.86`, `192.168.1.1`, `1.1.1.1`, `104.16.0.1`, `151.101.1.1`, `149.154.167.51`, `::ffff:8.8.8.8`, `64:ff9b::1` |
