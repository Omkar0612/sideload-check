"""A fake phone (a small adb stand-in) and a fake Google, so the tests need neither."""
import hashlib
import io
import json
import os
import struct
import sys
import urllib.error
from pathlib import Path

import pytest

import sideload_check as s

CERT_A, CERT_B, ROTATED = b"certificate a", b"certificate b", b"rotated certificate"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def sized(data):
    return struct.pack("<I", len(data)) + data


V2, V3, V31 = 0x7109871A, 0xF05368C0, 0x1B93AD61


def signer(scheme, cert, low=0, high=0x7FFFFFFF):
    versions = b"" if scheme == V2 else struct.pack("<II", low, high)
    signed_data = sized(b"digests") + sized(sized(cert)) + versions + sized(b"")
    return sized(sized(signed_data) + versions + sized(b"signatures") + sized(b"public key"))


def apk(schemes, comment=b""):
    """A file with the parts of an APK that matter here: signing block, central directory, end record."""
    pairs = b""
    for scheme, cert in schemes.items() if isinstance(schemes, dict) else schemes:
        value = sized(signer(scheme, cert) if isinstance(cert, bytes) else b"".join(signer(scheme, *c) for c in cert))
        pairs += struct.pack("<QI", len(value) + 4, scheme) + value
    body = b"zip entries" * 1000
    block = b""
    if pairs:
        length = struct.pack("<Q", len(pairs) + 24)
        block = length + pairs + length + b"APK Sig Block 42"
    directory = b"central directory"
    end = b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 1, 1, len(directory), len(body + block), len(comment))
    return body + block + directory + end + comment


def read_certificate(data, sdk=34):
    return s.certificate(lambda start, count: data[start : start + count], len(data), sdk)


def test_reads_each_signature_scheme():
    assert read_certificate(apk({V2: CERT_A})) == sha(CERT_A)
    assert read_certificate(apk({V2: CERT_A, V3: CERT_B})) == sha(CERT_B)


def test_rotated_key_is_used_only_where_android_uses_it():
    data = apk({V2: CERT_A, V3: CERT_A, V31: ROTATED})
    assert read_certificate(data, sdk=33) == sha(ROTATED)
    assert read_certificate(data, sdk=32) == sha(CERT_A)


def test_signer_for_another_android_version_is_ignored():
    data = apk({V3: CERT_A, V31: [(ROTATED, 34)]})
    assert read_certificate(data, sdk=33) == sha(CERT_A)
    assert read_certificate(data, sdk=34) == sha(ROTATED)
    data = apk({V3: CERT_A, V31: [(CERT_B, 33, 33), (ROTATED, 34)]})
    assert read_certificate(data, sdk=33) == sha(CERT_B)


def test_forged_blocks_do_not_borrow_another_apps_key():
    twice = apk([(V2, CERT_A), (V2, CERT_B)])
    assert read_certificate(twice) == sha(CERT_A)
    victim = apk({V2: CERT_B})
    assert read_certificate(apk({V2: CERT_A}, comment=victim + b"x")) == sha(CERT_A)


def test_several_signers_are_not_compared():
    with pytest.raises(ValueError, match="several"):
        read_certificate(apk({V2: [(CERT_A,), (CERT_B,)]}))


@pytest.mark.parametrize("data", [b"", b"not an apk" * 50, apk({}), apk({V2: CERT_A})[:-40]])
def test_unreadable_files_raise_valueerror(data):
    with pytest.raises(ValueError):
        read_certificate(data)


@pytest.fixture
def phone(tmp_path, monkeypatch):
    """Four apps: Play, F-Droid, an APK file, and one with only an old v1 signature."""
    files = tmp_path / "phone"
    files.mkdir()
    (files / "fdroid.app").write_bytes(apk({V2: CERT_A}))
    (files / "file.app").write_bytes(apk({V2: CERT_B}))
    (files / "old.app").write_bytes(apk({}))
    fake = tmp_path / "adb.py"
    fake.write_text(
        f"""
import pathlib, re, sys
files = pathlib.Path({str(files)!r})
kind, command = sys.argv[1], sys.argv[2]
path = lambda: files / re.search(r"/data/app/(\\S+?)/base.apk", command)[1]
out = sys.stdout.buffer
if command.startswith("getprop"): out.write(b"34\\n")
elif command.startswith("pm list"):
    out.write(b"package:play.app  installer=com.android.vending\\npackage:fdroid.app  installer=org.fdroid.fdroid\\n"
              b"package:file.app  installer=com.google.android.packageinstaller\\npackage:old.app  installer=null\\n"
              b"package:bad;reboot  installer=null\\n")
elif command.startswith("pm path"):
    name = command.split()[-1]
    out.write(f"package:/data/app/{{name}}/split_a.apk\\npackage:/data/app/{{name}}/base.apk\\n".encode())
elif command.startswith("stat"): out.write(str(path().stat().st_size).encode())
elif command.startswith("dd"):
    skip, count = (int(re.search(name + r"=(\\d+)", command)[1]) for name in ("skip", "count"))
    out.write(path().read_bytes()[skip * 4096 : (skip + count) * 4096])
""",
        encoding="utf-8",
    )
    adb = s.Adb(sys.executable)
    adb.command.append(str(fake))
    return adb


def google(monkeypatch, answers):
    asked = []

    def urlopen(request, timeout):
        asked.append(request)
        answer = answers(request.full_url)
        if isinstance(answer, int):
            body = io.BytesIO(b'{"error": {"message": "the reason"}}')
            raise urllib.error.HTTPError(request.full_url, answer, "error", {}, body)
        return io.BytesIO(json.dumps({"name": "packages/x/packageRegistrationStatus", "state": answer}).encode())

    monkeypatch.setattr(s, "open_url", urlopen)
    monkeypatch.setattr(s.time, "sleep", lambda _seconds: None)
    return asked


def test_scan_skips_play_and_unsafe_names(phone):
    apps = {a.package: a for a in s.scan(phone)}
    assert set(apps) == {"fdroid.app", "file.app", "old.app", "bad;reboot"}
    assert apps["bad;reboot"].note == "unusual name, skipped"
    assert apps["fdroid.app"].source == "F-Droid"
    assert apps["fdroid.app"].certificate == sha(CERT_A)
    assert apps["old.app"].certificate == "" and "not read" in apps["old.app"].note


def test_scan_can_include_play(phone):
    assert "play.app" in {a.package for a in s.scan(phone, include_play=True)}


def test_key_goes_in_the_header_and_never_in_the_address(monkeypatch):
    asked = google(monkeypatch, lambda url: "REGISTERED")
    app = s.App("a.b", "F-Droid", sha(CERT_A))
    s.look_up(app, "secret-key")
    assert app.status == "REGISTERED"
    assert "secret-key" not in asked[0].full_url and sha(CERT_A) in asked[0].full_url
    assert asked[0].get_header("X-goog-api-key") == "secret-key"


def test_registered_name_without_a_compared_key_is_not_called_fine(monkeypatch):
    google(monkeypatch, lambda url: "REGISTERED")
    app = s.App("a.b", "unknown")
    s.look_up(app, "key")
    assert app.status == "NAME_REGISTERED"


def test_busy_server_is_retried_then_reported(monkeypatch):
    asked = google(monkeypatch, lambda url: 503)
    app = s.App("a.b", "unknown")
    s.look_up(app, "key")
    assert len(asked) == 3 and app.status == "NOT_CHECKED" and "503" in app.note


@pytest.mark.parametrize("answer", ["", "NOT_CHECKED", "SOMETHING_NEW", None])
def test_unknown_answers_are_not_a_pass(monkeypatch, answer):
    google(monkeypatch, lambda url: answer)
    app = s.App("a.b", "unknown")
    s.look_up(app, "key")
    assert app.status == "NOT_CHECKED" and "unexpected" in app.note


def run(monkeypatch, capsys, *args, key="key"):
    monkeypatch.setenv(s.KEY_VARIABLE, key)
    code = s.main(list(args))
    return code, *capsys.readouterr()


def test_exit_codes(monkeypatch, capsys):
    google(monkeypatch, lambda url: "NOT_REGISTERED" if "bad" in url else "REGISTERED")
    assert run(monkeypatch, capsys, "a.bad")[0] == 1
    assert run(monkeypatch, capsys, "not-a-package")[0] == 2
    code, out, _err = run(monkeypatch, capsys, "a.good")
    assert code == 0 and "not compared" in out
    code, _out, err = run(monkeypatch, capsys, "a.good", key="")
    assert code == 2 and "No API key" in err


def test_quota_and_refusal_stop_the_run(monkeypatch, capsys):
    asked = google(monkeypatch, lambda url: 429)
    code, out, err = run(monkeypatch, capsys, "a.b", "c.d")
    assert code == 2 and len(asked) == 1 and "limit for your project" in err and "2 x Not checked" in out
    google(monkeypatch, lambda url: 403)
    assert "the reason" in run(monkeypatch, capsys, "a.b")[2]


def test_whole_run_against_the_fake_phone(phone, monkeypatch, capsys):
    monkeypatch.setattr(s.shutil, "which", lambda _name: "adb")
    monkeypatch.setattr(s, "Adb", lambda _path, _serial: phone)
    states = {"fdroid.app": "REGISTERED_WITH_ANOTHER_CERTIFICATE_FINGERPRINT", "file.app": "NOT_REGISTERED"}
    google(monkeypatch, lambda url: next((v for k, v in states.items() if k in url), "REGISTERED"))
    code, out, _err = run(monkeypatch, capsys)
    assert code == 2  # the app with the unusual name was not checked
    assert out.index("file.app") < out.index("fdroid.app") < out.index("old.app")
    data = json.loads(run(monkeypatch, capsys, "--json")[1])
    assert {a["package"]: a["status"] for a in data["apps"]}["old.app"] == "NAME_REGISTERED"


class Phone:
    """Answers the first commands of a scan with fixed text."""

    def __init__(self, sdk="34", apps=""):
        self.answers = {"getprop": sdk, "pm": apps}

    def shell(self, command):
        return self.answers[command.split()[0]]


@pytest.mark.parametrize("sdk", ["", "WARNING: linker\n34", "x"])
def test_unknown_android_version_stops(sdk):
    with pytest.raises(s.Stop, match="Android version"):
        s.scan(Phone(sdk=sdk))


@pytest.mark.parametrize(
    "paths, note",
    [("", "app file not found"), ("package:/a/split_1.apk\npackage:/a/split_2.apk", "app file not found")],
)
def test_missing_app_file_is_explained(paths, note):
    phone = Phone()
    phone.shell = lambda command: "34" if "getprop" in command else paths if "path" in command else "package:a.b  installer=null"
    assert note in s.scan(phone)[0].note


def test_app_file_with_another_name_is_read():
    data = apk({V2: CERT_A})
    phone = Phone()
    phone.read = lambda path, start, count: data[start : start + count]
    replies = {"getprop": "26", "pm list": "package:a.b  installer=null", "pm path": "package:/data/app/A/A.apk", "stat": str(len(data))}
    phone.shell = lambda command: next(v for k, v in replies.items() if command.startswith(k))
    assert s.scan(phone)[0].certificate == sha(CERT_A)


def test_unreadable_app_list_is_not_an_empty_list():
    with pytest.raises(s.Stop, match="could not be read"):
        s.scan(Phone(apps="Error: java.lang.SecurityException"))
    assert s.scan(Phone(apps="")) == []


def test_text_from_the_phone_cannot_control_the_terminal():
    with pytest.raises(s.Stop) as stop:
        s.scan(Phone(apps="\x1b[2Jgone"))
    assert "\x1b" not in str(stop.value)


def test_api_key_is_never_shown(monkeypatch, capsys):
    code, out, err = run(monkeypatch, capsys, "a.b", key="SECRET\nsecond")
    assert code == 2 and "SECRET" not in out + err

    def urlopen(request, timeout):
        body = io.BytesIO(b'{"error": {"message": "API key SECRET is not valid"}}')
        raise urllib.error.HTTPError(request.full_url, 403, "error", {}, body)

    monkeypatch.setattr(s, "open_url", urlopen)
    code, out, err = run(monkeypatch, capsys, "a.b", key="SECRET")
    assert code == 2 and "SECRET" not in out + err and "[key]" in err


def test_redirects_are_not_followed():
    assert s._NoRedirect().redirect_request(None, None, 302, "", {}, "https://example.com") is None


def test_broken_reply_is_retried_not_raised(monkeypatch):
    def urlopen(request, timeout):
        raise s.http.client.IncompleteRead(b"")

    monkeypatch.setattr(s, "open_url", urlopen)
    monkeypatch.setattr(s.time, "sleep", lambda _seconds: None)
    app = s.App("a.b", "")
    s.look_up(app, "key")
    assert app.status == "NOT_CHECKED" and "lookup failed" in app.note


def test_adb_errors_are_cleaned():
    adb = s.Adb(sys.executable)
    adb.command += ["-c", "import sys; sys.stderr.write('\\x1b[2Jerror: device\\nunauthorized'); sys.exit(1)"]
    with pytest.raises(s.Stop) as stop:
        adb.run("shell")
    assert "\x1b" not in str(stop.value) and "error: device unauthorized" in str(stop.value)
