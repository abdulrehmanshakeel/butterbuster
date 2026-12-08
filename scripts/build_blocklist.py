#!/usr/bin/env python3
"""Compile ButterBuster's starter ad/tracker/malware domain list into a compact BBBL binary."""

from __future__ import annotations

import struct
import sys
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = REPO_ROOT / "assets" / "blocklists" / "starter.bbbl"

# Category codes matching core/src/blocker/mod.rs
CAT_AD = 0
CAT_TRACKER = 1
CAT_MALWARE = 2

STARTER_DOMAINS: list[tuple[int, str]] = [
    # --- Ads ---
    (CAT_AD, "2mdn.net"),
    (CAT_AD, "ad.atdmt.com"),
    (CAT_AD, "adcolony.com"),
    (CAT_AD, "adform.net"),
    (CAT_AD, "admob.com"),
    (CAT_AD, "adnxs.com"),
    (CAT_AD, "adroll.com"),
    (CAT_AD, "ads-twitter.com"),
    (CAT_AD, "ads.linkedin.com"),
    (CAT_AD, "ads.pinterest.com"),
    (CAT_AD, "ads.reddit.com"),
    (CAT_AD, "ads.tiktok.com"),
    (CAT_AD, "ads.yahoo.com"),
    (CAT_AD, "adsafeprotected.com"),
    (CAT_AD, "adservice.google.com"),
    (CAT_AD, "adsymptotic.com"),
    (CAT_AD, "advertising.com"),
    (CAT_AD, "amazon-adsystem.com"),
    (CAT_AD, "applovin.com"),
    (CAT_AD, "appnexus.com"),
    (CAT_AD, "bidswitch.net"),
    (CAT_AD, "casalemedia.com"),
    (CAT_AD, "chartboost.com"),
    (CAT_AD, "contextweb.com"),
    (CAT_AD, "criteo.com"),
    (CAT_AD, "criteo.net"),
    (CAT_AD, "doubleclick.net"),
    (CAT_AD, "doubleverify.com"),
    (CAT_AD, "flashtalking.com"),
    (CAT_AD, "googleadservices.com"),
    (CAT_AD, "googlesyndication.com"),
    (CAT_AD, "gumgum.com"),
    (CAT_AD, "indexww.com"),
    (CAT_AD, "inmobi.com"),
    (CAT_AD, "innovid.com"),
    (CAT_AD, "ironsrc.com"),
    (CAT_AD, "liadm.com"),
    (CAT_AD, "lijit.com"),
    (CAT_AD, "media.net"),
    (CAT_AD, "mediavine.com"),
    (CAT_AD, "mgid.com"),
    (CAT_AD, "moatads.com"),
    (CAT_AD, "mopub.com"),
    (CAT_AD, "openx.net"),
    (CAT_AD, "outbrain.com"),
    (CAT_AD, "pubmatic.com"),
    (CAT_AD, "quantserve.com"),
    (CAT_AD, "revcontent.com"),
    (CAT_AD, "rubiconproject.com"),
    (CAT_AD, "serving-sys.com"),
    (CAT_AD, "sharethrough.com"),
    (CAT_AD, "smaato.net"),
    (CAT_AD, "smartadserver.com"),
    (CAT_AD, "spotxchange.com"),
    (CAT_AD, "taboola.com"),
    (CAT_AD, "tapjoy.com"),
    (CAT_AD, "teads.tv"),
    (CAT_AD, "tradedesk.com"),
    (CAT_AD, "trackersimulator.org"),
    (CAT_AD, "triplelift.com"),
    (CAT_AD, "turn.com"),
    (CAT_AD, "unityads.unity3d.com"),
    (CAT_AD, "vungle.com"),
    (CAT_AD, "yieldmo.com"),
    (CAT_AD, "zemanta.com"),
    # --- Trackers & Telemetry ---
    (CAT_TRACKER, "2o7.net"),
    (CAT_TRACKER, "addthis.com"),
    (CAT_TRACKER, "adjust.com"),
    (CAT_TRACKER, "agkn.com"),
    (CAT_TRACKER, "amplitude.com"),
    (CAT_TRACKER, "analytics.tiktok.com"),
    (CAT_TRACKER, "analytics.twitter.com"),
    (CAT_TRACKER, "app-measurement.com"),
    (CAT_TRACKER, "appsflyer.com"),
    (CAT_TRACKER, "atdmt.com"),
    (CAT_TRACKER, "bkrtx.com"),
    (CAT_TRACKER, "bluekai.com"),
    (CAT_TRACKER, "branch.io"),
    (CAT_TRACKER, "braze.com"),
    (CAT_TRACKER, "bugsnag.com"),
    (CAT_TRACKER, "chartbeat.com"),
    (CAT_TRACKER, "chartbeat.net"),
    (CAT_TRACKER, "clarity.ms"),
    (CAT_TRACKER, "clicktale.net"),
    (CAT_TRACKER, "comscore.com"),
    (CAT_TRACKER, "connect.facebook.net"),
    (CAT_TRACKER, "crazyegg.com"),
    (CAT_TRACKER, "crwdcntrl.net"),
    (CAT_TRACKER, "datadoghq-browser-agent.com"),
    (CAT_TRACKER, "demdex.net"),
    (CAT_TRACKER, "dotomi.com"),
    (CAT_TRACKER, "dynatrace.com"),
    (CAT_TRACKER, "everesttech.net"),
    (CAT_TRACKER, "eviltracker.net"),
    (CAT_TRACKER, "exelator.com"),
    (CAT_TRACKER, "eyeota.net"),
    (CAT_TRACKER, "facebook.net"),
    (CAT_TRACKER, "fullstory.com"),
    (CAT_TRACKER, "google-analytics.com"),
    (CAT_TRACKER, "googletagmanager.com"),
    (CAT_TRACKER, "googletagservices.com"),
    (CAT_TRACKER, "heapanalytics.com"),
    (CAT_TRACKER, "hotjar.com"),
    (CAT_TRACKER, "hotjar.io"),
    (CAT_TRACKER, "hs-analytics.net"),
    (CAT_TRACKER, "hubspot.com"),
    (CAT_TRACKER, "imrworldwide.com"),
    (CAT_TRACKER, "inspectlet.com"),
    (CAT_TRACKER, "intercom.io"),
    (CAT_TRACKER, "kissmetrics.com"),
    (CAT_TRACKER, "kochava.com"),
    (CAT_TRACKER, "krxd.net"),
    (CAT_TRACKER, "loggly.com"),
    (CAT_TRACKER, "logrocket.com"),
    (CAT_TRACKER, "marketo.net"),
    (CAT_TRACKER, "mathtag.com"),
    (CAT_TRACKER, "mixpanel.com"),
    (CAT_TRACKER, "mouseflow.com"),
    (CAT_TRACKER, "mxpnl.com"),
    (CAT_TRACKER, "newrelic.com"),
    (CAT_TRACKER, "nr-data.net"),
    (CAT_TRACKER, "omtrdc.net"),
    (CAT_TRACKER, "onesignal.com"),
    (CAT_TRACKER, "optimizely.com"),
    (CAT_TRACKER, "pardot.com"),
    (CAT_TRACKER, "parsely.com"),
    (CAT_TRACKER, "pendo.io"),
    (CAT_TRACKER, "permutive.com"),
    (CAT_TRACKER, "pixel.facebook.com"),
    (CAT_TRACKER, "pixel.wp.com"),
    (CAT_TRACKER, "posthog.com"),
    (CAT_TRACKER, "quantcount.com"),
    (CAT_TRACKER, "rlcdn.com"),
    (CAT_TRACKER, "rudderlabs.com"),
    (CAT_TRACKER, "scorecardresearch.com"),
    (CAT_TRACKER, "segment.com"),
    (CAT_TRACKER, "segment.io"),
    (CAT_TRACKER, "sentry.io"),
    (CAT_TRACKER, "sharethis.com"),
    (CAT_TRACKER, "singular.net"),
    (CAT_TRACKER, "smartlook.com"),
    (CAT_TRACKER, "snapchat.com"),
    (CAT_TRACKER, "sc-static.net"),
    (CAT_TRACKER, "stats.wp.com"),
    (CAT_TRACKER, "tapad.com"),
    (CAT_TRACKER, "tealiumiq.com"),
    (CAT_TRACKER, "telemetry.mozilla.org"),
    (CAT_TRACKER, "tiqcdn.com"),
    (CAT_TRACKER, "tr.snapchat.com"),
    (CAT_TRACKER, "vortex.data.microsoft.com"),
    (CAT_TRACKER, "watson.telemetry.microsoft.com"),
    (CAT_TRACKER, "woopra.com"),
    (CAT_TRACKER, "yandex.ru"),
    (CAT_TRACKER, "mc.yandex.ru"),
    # --- Malware / Phishing / Cryptojacking ---
    (CAT_MALWARE, "authedmine.com"),
    (CAT_MALWARE, "coinhive.com"),
    (CAT_MALWARE, "coin-hive.com"),
    (CAT_MALWARE, "crypto-loot.com"),
    (CAT_MALWARE, "cryptoloot.pro"),
    (CAT_MALWARE, "jsecoin.com"),
    (CAT_MALWARE, "minero.cc"),
    (CAT_MALWARE, "webmine.cz"),
    (CAT_MALWARE, "webminerpool.com"),
    (CAT_MALWARE, "ppoi.org"),
    (CAT_MALWARE, "malwaredomainlist.com"),
    (CAT_MALWARE, "phishing.test.invalid"),
    (CAT_MALWARE, "malware.test.invalid"),
]


def build_bbbl(entries: list[tuple[int, str]]) -> bytes:
    dedup: dict[str, int] = {}
    for cat, dom in entries:
        clean = dom.strip().strip(".").lower()
        if not clean or len(clean) > 253:
            continue
        # Keep highest severity if duplicated (Malware > Tracker > Ad)
        dedup[clean] = max(cat, dedup.get(clean, cat))

    sorted_items = sorted(dedup.items(), key=lambda kv: kv[0])
    payload = bytearray()
    for dom, cat in sorted_items:
        b = dom.encode("ascii")
        payload.append(cat)
        payload.append(len(b))
        payload.extend(b)

    compressed = zlib.compress(bytes(payload), level=9)
    header = b"BBBL" + struct.pack("<BI", 1, len(sorted_items))
    return header + compressed


def main() -> int:
    blob = build_bbbl(STARTER_DOMAINS)
    if len(blob) >= 500 * 1024:
        raise ValueError(f"Blocklist exceeds 500 KB MVP limit: {len(blob)} bytes")

    DEFAULT_OUT.parent.mkdir(parents=True, exist_ok=True)
    DEFAULT_OUT.write_bytes(blob)
    print(f"Wrote {DEFAULT_OUT.relative_to(REPO_ROOT)}: {len(blob):,} bytes ({len(STARTER_DOMAINS)} source entries)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
