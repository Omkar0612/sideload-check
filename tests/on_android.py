"""Run on a computer with a connected Android phone or emulator: compares the tool with Google's apksigner.

    python tests/on_android.py F-Droid.apk another.apk

Each file is installed as if F-Droid had installed it, and the last one as if Google Play had.
Newer Android versions do not accept every such claim, so what Android recorded is what counts.
"""
import os
import re
import subprocess
import sys
from pathlib import Path

import sideload_check as s

tools = sorted(Path(os.environ["ANDROID_HOME"], "build-tools").iterdir(), key=lambda p: [int(n) for n in re.findall(r"\d+", p.name)])
adb = s.Adb("adb")
sdk = adb.shell("getprop ro.build.version.sdk")
print("Android SDK", sdk, "-", adb.shell("getprop ro.build.version.release"))


def output(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


expected = {}
for n, apk in enumerate(sys.argv[1:], 1):
    from_play = n == len(sys.argv) - 1
    # Not adb.run, which gives up after a minute: a fresh emulator can need longer than that.
    installer = s.PLAY if from_play else "org.fdroid.fdroid"
    subprocess.run(["adb", "install", "-r", "-t", "-i", installer, apk], check=True, timeout=300)
    package = re.search(r"package: name='([^']+)'", output(str(tools[-1] / "aapt"), "dump", "badging", apk))[1]
    signer = str(tools[-1] / "apksigner")
    printed = output(signer, "verify", "--print-certs", "--min-sdk-version", sdk, "--max-sdk-version", sdk, apk)
    recorded = re.search(r"installerPackageName=(\S+)", adb.shell(f"dumpsys package {package}"))
    installer = recorded[1] if recorded else "null"
    expected[package] = (set(re.findall(r"certificate SHA-256 digest: ([0-9a-f]{64})", printed)), installer)

found = {a.package: a for a in s.scan(adb, include_play=True)}
without_play = {a.package for a in s.scan(adb)}
problems = 0
for package, (certificates, installer) in expected.items():
    app = found.get(package)
    good = (
        app is not None
        and certificates == {app.certificate}
        and app.source == ("unknown" if installer == "null" else s.INSTALLERS[installer])
        and (package in without_play) == (installer != s.PLAY)
    )
    problems += not good
    print("OK  " if good else "BAD ", package, "| tool:", app, "| apksigner:", sorted(certificates), "| installer:", installer)
print("All apps seen by the tool:", sorted(found))

# Google's own apps carry Google's real keys, so with an API key at least one must be a full match.
key = os.environ.get(s.KEY_VARIABLE)
if key and s.PLAY in adb.shell("pm list packages"):
    answers = []
    for package in (s.PLAY, "com.google.android.gms", "com.google.android.youtube"):
        try:
            app = s.App(package, "", s.installed_certificate(adb, package, int(sdk)))
        except (ValueError, s.Stop) as e:
            print("LIVE", package, "not read:", e)
            continue
        s.look_up(app, key)
        answers.append(app.status)
        print("LIVE", package, app.certificate, app.status, app.note)
    if "REGISTERED" not in answers:
        print("BAD  no Google app matched its registered key")
        problems += 1
sys.exit(bool(problems))
