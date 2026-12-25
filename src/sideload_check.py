"""List the apps on an Android phone that Google's developer verification could stop from updating."""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import re
import shlex
import shutil
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass

__version__ = "0.1.0"

API = "https://androiddeveloperidstatus.googleapis.com/v1/packages/{}/packageRegistrationStatus:check"
KEY_VARIABLE = "ANDROID_STATUS_API_KEY"
PLAY = "com.android.vending"
INSTALLERS = {
    PLAY: "Google Play",
    "com.sec.android.app.samsungapps": "Galaxy Store",
    "com.xiaomi.mipicks": "Xiaomi GetApps",
    "org.fdroid.fdroid": "F-Droid",
    "org.fdroid.basic": "F-Droid Basic",
    "com.looker.droidify": "Droid-ify",
    "dev.imranr.obtainium": "Obtainium",
    "dev.imranr.obtainium.fdroid": "Obtainium",
    "com.aurora.store": "Aurora Store",
    "com.amazon.venezia": "Amazon Appstore",
    "com.google.android.packageinstaller": "APK file",
    "com.android.packageinstaller": "APK file",
    "com.android.shell": "adb",
}
PACKAGE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+")

# Order is the order of the report.
MEANING = {
    "NOT_REGISTERED": "Not registered. Once the rule reaches your phone, updates need Google's advanced flow or adb.",
    "REGISTERED_WITH_ANOTHER_CERTIFICATE_FINGERPRINT": (
        "The name is registered, but not with the key that signed your copy. Updates to this copy may be blocked."
    ),
    "NAME_REGISTERED": "The name is registered. The signing key was not compared.",
    "NOT_CHECKED": "Not checked.",
    "REGISTERED": "Registered. Nothing to do.",
}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args):
        return None  # a redirect would pass the API key on to another address


open_url = urllib.request.build_opener(_NoRedirect).open


class Stop(Exception):
    """Something the user has to fix before the check can go on."""


@dataclass
class App:
    package: str
    source: str
    certificate: str = ""  # SHA-256 of the signing certificate, lower-case hex
    status: str = "NOT_CHECKED"
    note: str = ""


class Adb:
    def __init__(self, path: str, serial: str | None = None):
        self.command = [path] + (["-s", serial] if serial else [])

    def run(self, *args: str) -> bytes:
        try:
            done = subprocess.run([*self.command, *args], capture_output=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise Stop(f"adb did not answer: {e}") from e
        if done.returncode:
            raise Stop(_printable(" ".join(done.stderr.decode(errors="replace").split()), 200) or f"adb {args[0]} failed")
        return done.stdout

    def shell(self, command: str) -> str:
        return self.run("shell", command).decode(errors="replace").strip()

    def read(self, path: str, start: int, count: int) -> bytes:
        """Read part of a file on the phone, so a 100 MB app costs a few KB."""
        # dd in whole blocks, because head on Android 8 has no -c option.
        first, last = start // 4096, (start + count - 1) // 4096
        command = f"dd if={shlex.quote(path)} bs=4096 skip={first} count={last - first + 1} 2>/dev/null"
        data = self.run("exec-out", command)[start - first * 4096 :][:count]
        if len(data) != count:
            raise ValueError("short read")
        return data


def certificate(read, size: int, sdk: int) -> str:
    """SHA-256 of the current signing certificate, from the APK Signing Block (v2, v3 and v3.1).

    `read(start, count)` returns bytes of the APK. Raises ValueError when there is no such block,
    which is the case for old apps that only have a v1 (JAR) signature.
    """
    tail_start = max(0, size - 65557)
    tail = read(tail_start, size - tail_start)
    end = tail.rfind(b"PK\x05\x06")
    # The end record must be the last thing in the file, or a fake one could hide in its comment.
    while end >= 0 and tail[end + 20 : end + 22] != struct.pack("<H", max(0, len(tail) - end - 22)):
        end = tail.rfind(b"PK\x05\x06", 0, end)
    if end < 0:
        raise ValueError("not an APK")
    directory = struct.unpack_from("<I", tail, end + 16)[0]
    if not 32 <= directory <= size:
        raise ValueError("no signing block")
    footer = read(directory - 24, 24)
    if footer[8:] != b"APK Sig Block 42":
        raise ValueError("no signing block")
    length = struct.unpack("<Q", footer[:8])[0]
    if not 24 <= length <= min(directory - 8, 16 << 20):
        raise ValueError("bad signing block")
    pairs = read(directory - length, length - 24)

    schemes, at = {}, 0
    while at + 12 <= len(pairs):
        pair, scheme = struct.unpack_from("<QI", pairs, at)
        if not 4 <= pair <= len(pairs) - at - 8:
            raise ValueError("bad signing block")
        schemes.setdefault(scheme, pairs[at + 12 : at + 8 + pair])  # Android uses the first one
        at += 8 + pair
    for scheme, since in ((0x1B93AD61, 33), (0xF05368C0, 28), (0x7109871A, 0)):
        if scheme not in schemes or sdk < since:
            continue
        fitting = []
        signers = _slice(schemes[scheme])[0]
        while signers:
            signer, signers = _slice(signers)
            signed, rest = _slice(signer)
            if scheme != 0x7109871A:  # v3 signers name the Android versions they are for
                if len(rest) < 8:
                    raise ValueError("bad signing block")
                lowest, highest = struct.unpack_from("<II", rest)
                if not lowest <= sdk <= highest:
                    continue
            fitting.append(signed)
        if len(fitting) > 1:
            raise ValueError("signed with several keys")
        if fitting:
            _digests, rest = _slice(fitting[0])
            certificates = _slice(rest)[0]
            return hashlib.sha256(_slice(certificates)[0]).hexdigest()
    raise ValueError("no v2 or v3 signature for this Android version")


def _slice(data: bytes) -> tuple[bytes, bytes]:
    """Split a length-prefixed value from what follows it."""
    if len(data) < 4:
        raise ValueError("bad signing block")
    n = struct.unpack_from("<I", data)[0]
    if n > len(data) - 4:
        raise ValueError("bad signing block")
    return data[4 : 4 + n], data[4 + n :]


def installed_certificate(adb: Adb, package: str, sdk: int) -> str:
    """The same, for an app installed on the phone."""
    paths = [p[8:] for p in adb.shell(f"pm path {package}").splitlines() if p.startswith("package:/")]
    base = [p for p in paths if p.endswith("/base.apk")] or paths
    if len(base) != 1:
        raise ValueError("app file not found")
    size = int(adb.shell(f"stat -c %s {shlex.quote(base[0])}"))
    return certificate(lambda start, count: adb.read(base[0], start, count), size, sdk)


def scan(adb: Adb, include_play: bool = False, progress=lambda text: None) -> list[App]:
    """Installed apps that did not come with the phone, with the certificate that signed each one."""
    answer = adb.shell("getprop ro.build.version.sdk")
    if not re.fullmatch(r"\d{1,3}", answer):
        raise Stop(f"the phone did not say which Android version it has: {_printable(answer)}")
    sdk = int(answer)
    apps = []
    for line in adb.shell("pm list packages -3 -i").splitlines():
        found = re.fullmatch(r"package:(\S+)\s+installer=(\S+)\s*", line)
        if not found:
            raise Stop(f"the phone's app list could not be read: {_printable(line)}")
        package, installer = found.groups()
        if installer == PLAY and not include_play:
            continue
        source = "unknown" if installer == "null" else INSTALLERS.get(installer, _printable(installer))
        apps.append(App(package, source))
    for n, app in enumerate(apps, 1):
        progress(f"Reading app {n} of {len(apps)}")
        if not PACKAGE.fullmatch(app.package):
            app.package, app.note = _printable(app.package), "unusual name, skipped"
            continue
        try:
            app.certificate = installed_certificate(adb, app.package, sdk)
        except (ValueError, Stop) as e:
            app.note = f"signing key not read: {e}"
    return apps


def _printable(text: str, limit: int = 80) -> str:
    """Text from the phone, without control characters that could rewrite the terminal."""
    return ascii(text)[1:-1][:limit]


def look_up(app: App, key: str, attempts: int = 3) -> None:
    """Ask Google whether the package (and the certificate, if known) is registered."""
    url = API.format(urllib.parse.quote(app.package, safe=""))
    if app.certificate:
        url += f"?certificateFingerprint={app.certificate}"
    request = urllib.request.Request(url, headers={"X-Goog-Api-Key": key})
    for attempt in range(1, attempts + 1):
        try:
            with open_url(request, timeout=30) as response:
                state = json.load(response)["state"]
            break
        except urllib.error.HTTPError as e:
            if e.code == 429:
                raise Stop("Google's limit for your project is used up (1,000 checks a day). Try again later.") from e
            if e.code in (400, 401, 403):
                raise Stop(f"Google refused the request ({e.code}): {_reason(e)}".replace(key, "[key]")) from e
            problem = f"Google answered {e.code}"
        except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException) as e:
            problem = (str(e) or type(e).__name__).replace(key, "[key]")
        if attempt == attempts:
            app.note = f"lookup failed: {problem}"
            return
        time.sleep(attempt)
    if state == "REGISTERED" and not app.certificate:
        state = "NAME_REGISTERED"
    if state in ("REGISTERED", "NAME_REGISTERED", "NOT_REGISTERED", "REGISTERED_WITH_ANOTHER_CERTIFICATE_FINGERPRINT"):
        app.status = state
    else:
        app.note = f"unexpected answer from Google: {str(state)[:60]}"


def _reason(error: urllib.error.HTTPError) -> str:
    try:
        return json.load(error)["error"]["message"]
    except (ValueError, KeyError, TypeError, OSError):
        return error.reason


def report(apps: list[App], skipped_play: bool) -> str:
    lines = []
    for status, meaning in MEANING.items():
        group = sorted((a for a in apps if a.status == status), key=lambda a: a.package)
        if group:
            lines += [f"{len(group)} x {meaning}"]
            lines += [f"  {a.package}" + (f"  (from {a.source})" if a.source else "") + (f"  [{a.note}]" if a.note else "") for a in group]
            lines += [""]
    if not apps:
        lines += ["No apps found that came from outside Google Play.", ""]
    if skipped_play:
        lines += ["Apps installed by Google Play were skipped. Add --all to include them."]
    return "\n".join(lines).rstrip()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sideload-check", description=__doc__)
    parser.add_argument("packages", nargs="*", help="package names to look up instead of scanning a phone")
    parser.add_argument("--all", action="store_true", help="include apps installed by Google Play")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--serial", help="which phone to use when several are connected")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")

    def progress(text):
        if sys.stderr.isatty():
            print(f"\r{text:<40}", end="", file=sys.stderr, flush=True)

    key = os.environ.get(KEY_VARIABLE, "").strip()
    stopped = "" if key else f"No API key, so nothing was looked up. Set {KEY_VARIABLE} (see the README)."
    try:
        if key and not re.fullmatch(r"[!-~]+", key):
            raise Stop(f"{KEY_VARIABLE} contains spaces, line breaks or other characters that keys never have.")
        if args.packages:
            bad = [p for p in args.packages if not PACKAGE.fullmatch(p)]
            if bad:
                raise Stop(f"not a package name: {bad[0]}")
            apps = [App(p, "") for p in args.packages]
        else:
            path = shutil.which("adb")
            if not path:
                raise Stop("adb was not found. Install Android platform-tools and try again.")
            apps = scan(Adb(path, args.serial), args.all, progress)
    except Stop as e:
        print(e, file=sys.stderr)
        return 2
    if key:
        for n, app in enumerate(apps, 1):
            progress(f"Asking Google about app {n} of {len(apps)}")
            if app.note.startswith("unusual"):
                continue
            try:
                look_up(app, key)
            except Stop as e:
                stopped = str(e)
                break
    progress("")
    if sys.stderr.isatty():
        print("\r", end="", file=sys.stderr)

    if args.json:
        print(json.dumps({"stopped": stopped, "apps": [asdict(a) for a in apps]}, indent=2))
    else:
        print(report(apps, skipped_play=not args.all and not args.packages))
    if stopped:
        print(stopped, file=sys.stderr)
    if stopped or any(a.status == "NOT_CHECKED" for a in apps):
        return 2
    fine = {"REGISTERED", "NAME_REGISTERED"} if args.packages else {"REGISTERED"}
    return 0 if all(a.status in fine for a in apps) else 1


if __name__ == "__main__":
    sys.exit(main())
