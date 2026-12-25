# Working on sideload-check

It lists the apps on an Android phone and asks Google whether each one is registered for developer verification. The rule for every decision: **never call an app registered unless Google said so for that name and that signing key.** Everything else is "not checked", with the reason.

## Commands

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e . pytest && pytest                  # no phone or key needed
python tests/on_android.py F-Droid.apk other.apk   # needs a phone or emulator, and ANDROID_HOME
```

On GitHub, `.github/workflows/android.yml` runs the second one on Android 8, 11 and 14 emulators and compares the signing keys with Google's `apksigner`.

## Where things are

Everything is in `src/sideload_check.py`: `Adb` talks to the phone, `scan` lists the apps, `installed_certificate` reads the signing key from a small part of the app file, `look_up` asks Google, and `main` prints the result.

## Rules

- Standard library only, Python 3.10 or later.
- It only reads from the phone. Never add a command that changes it.
- Never put an API key in code, tests, logs or issues. Google's terms say each person uses their own.
- Only the package name and the key's fingerprint go to Google. Nothing goes anywhere else.
- App names come from the phone and are untrusted. Clean them before printing, and never put them in a shell command unquoted.
- State dates and what Google plans only with a link to a source.
