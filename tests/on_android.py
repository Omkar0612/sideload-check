"""Run on a computer with a connected Android phone or emulator: compares the tool with Google's apksigner.

    python tests/on_android.py F-Droid.apk another.apk

Each file is installed as if F-Droid had installed it, and the last one as if Google Play had.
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
    adb.run("install", "-r", "-t", "-i", s.PLAY if from_play else "org.fdroid.fdroid", apk)
    package = re.search(r"package: name='([^']+)'", output(str(tools[-1] / "aapt"), "dump", "badging", apk))[1]
    signer = str(tools[-1] / "apksigner")
    printed = output(signer, "verify", "--print-certs", "--min-sdk-version", sdk, "--max-sdk-version", sdk, apk)
    expected[package] = (set(re.findall(r"certificate SHA-256 digest: ([0-9a-f]{64})", printed)), from_play)

found = {a.package: a for a in s.scan(adb, include_play=True)}
without_play = {a.package for a in s.scan(adb)}
problems = 0
for package, (certificates, from_play) in expected.items():
    app = found.get(package)
    good = (
        app is not None
        and certificates == {app.certificate}
        and app.source == ("Google Play" if from_play else "F-Droid")
        and (package in without_play) != from_play
    )
    problems += not good
    print("OK  " if good else "BAD ", package, "| tool:", app, "| apksigner:", sorted(certificates))
print("All apps seen by the tool:", sorted(found))
sys.exit(bool(problems))
