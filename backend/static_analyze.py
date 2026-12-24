import subprocess
import sys
import json
import os

from common import base_env, termux_env

SDK_PATTERNS = {
    "Google Firebase": b"com/google/firebase",
    "Google Analytics": b"com/google/android/gms/analytics",
    "Google Ads": b"com/google/android/gms/ads",
    "Facebook SDK": b"com/facebook/appevents",
    "Facebook Login": b"com/facebook/login",
    "AppsFlyer": b"com/appsflyer",
    "Adjust": b"com/adjust/sdk",
    "Amplitude": b"com/amplitude/api",
    "Mixpanel": b"com/mixpanel/android",
    "Sentry": b"io/sentry",
    "Crashlytics": b"com/crashlytics",
    "Bugsnag": b"com/bugsnag",
    "AppLovin": b"com/applovin",
    "Unity Ads": b"com/unity3d/ads",
    "AdColony": b"com/adcolony",
    "Vungle": b"com/vungle",
    "IronSource": b"com/ironsource",
    "InMobi": b"com/inmobi",
    "OneSignal": b"com/onesignal",
    "Braze": b"com/appboy",
    "Leanplum": b"com/leanplum",
    "Segment": b"com/segment/analytics",
    "Datadog": b"com/datadog",
    "New Relic": b"com/newrelic",
    "Branch": b"io/branch/referral",
    "TikTok SDK": b"com/tiktok",
    "Huawei HMS": b"com/huawei/hms",
}


def _run(cmd, timeout=60, env=None):
    try:
        return subprocess.run(cmd, capture_output=True, timeout=timeout, env=env)
    except Exception:
        return None


def apk_paths(pkg):
    r = _run(["pm", "path", pkg], env=base_env())
    if not r or r.returncode != 0:
        return []
    out = r.stdout.decode("utf-8", "ignore")
    return [line.split(":", 1)[1].strip() for line in out.splitlines() if line.startswith("package:")]


def _search(path, needle):
    try:
        with open(path, "rb") as f:
            prev = b""
            while True:
                chunk = f.read(1 << 20)
                if not chunk:
                    return False
                buf = prev + chunk
                if needle in buf:
                    return True
                prev = buf[-len(needle):]
    except Exception:
        return False


def analyze(pkg):
    report = {"pkg": pkg, "label": None, "version": None,
              "trackers": [], "permissions": [], "splits": 0, "error": None}
    paths = apk_paths(pkg)
    if not paths:
        report["error"] = "APK не найден"
        return report
    report["splits"] = len(paths)
    base = paths[0]

    r = _run(["aapt2", "dump", "badging", base], env=termux_env())
    if r and r.returncode == 0:
        for line in r.stdout.decode("utf-8", "ignore").splitlines():
            if line.startswith("application-label:"):
                report["label"] = line.split(":", 1)[1].strip().strip("'")
            elif line.startswith("packages:"):
                pass
            elif line.startswith("package:") and "versionName" in line:
                for part in line.split():
                    if part.startswith("versionName="):
                        report["version"] = part.split("=", 1)[1].strip("'")
            elif line.startswith("uses-permission:"):
                try:
                    report["permissions"].append(line.split("'")[1])
                except Exception:
                    pass

    for name, needle in SDK_PATTERNS.items():
        for p in paths:
            if _search(p, needle):
                report["trackers"].append(name)
                break
    report["trackers"].sort()
    return report


if __name__ == "__main__":
    pkg = sys.argv[1] if len(sys.argv) > 1 else ""
    print(json.dumps(analyze(pkg), ensure_ascii=False))
