# sideload-check

Find the apps on your Android phone that Google's developer verification could stop from updating.

Google starts extending its developer verification worldwide in January 2027. Once it covers how you install apps, an app whose developer has not registered can normally be installed or updated only through Google's "advanced flow" or with adb. This tool lists the apps on your phone that did not come from Google Play and asks Google whether each one is registered.

```console
$ sideload-check
1 x Not registered. Once the rule reaches your phone, updates need Google's advanced flow or adb.
  org.example.notes  (from APK file)

1 x The name is registered, but not with the key that signed your copy. Updates to this copy may be blocked.
  org.example.player  (from F-Droid)

2 x Registered. Nothing to do.
  org.example.maps  (from Obtainium)
  org.example.reader  (from F-Droid)

Apps installed by Google Play were skipped. Add --all to include them.
```

The app names above are made up.

## Try it without installing

With [uv](https://docs.astral.sh/uv/getting-started/installation/) and [Android platform-tools](https://developer.android.com/tools/releases/platform-tools), turn on USB debugging, connect the phone, accept the prompt and run:

```
uvx --from https://github.com/Omkar0612/sideload-check/archive/refs/heads/main.zip sideload-check
```

This lists the apps that did not come from Google Play. To see which are registered, add a Google API key as shown below.

## Set up

1. Install Python 3.10 or later, Git and [Android platform-tools](https://developer.android.com/tools/releases/platform-tools), so that `adb` works in your terminal.
2. Install the tool:

   ```bash
   pip install git+https://github.com/Omkar0612/sideload-check
   ```

3. Turn on USB debugging on the phone, connect it and accept the prompt.
4. Get an API key from Google. In the [Google Cloud console](https://console.cloud.google.com/), create a project, enable **Android Developer ID Status API**, then create an API key under Credentials. On the key's page, set **API restrictions** to that API and leave **Application restrictions** at **None**. The "Android apps" option there is for calls made inside an app and would block this tool.
5. Put the key in an environment variable:

   ```bash
   export ANDROID_STATUS_API_KEY=your-key          # macOS, Linux
   $env:ANDROID_STATUS_API_KEY = "your-key"        # Windows PowerShell
   ```

Without a key the tool still lists the apps and where they came from.

## Use

```bash
sideload-check                      # scan the connected phone
sideload-check --all                # include apps installed by Google Play
sideload-check --json               # output for another program
sideload-check org.example.notes    # look up a name, no phone needed
```

Exit code: `0` everything checked is registered, `1` at least one app is not or its key was not compared, `2` something could not be checked. When you look up names there is no key to compare, so a registered name counts as `0`.

## What to do with the result

| Result | What you can do |
|---|---|
| Not registered | Ask the developer if they plan to register, look for the app in Google Play, or use Google's [advanced flow](https://developer.android.com/developer-verification/guides/faq), which has a one-day wait the first time. |
| Registered with another key | Your copy was signed with a different key, for example F-Droid's instead of the developer's. Check whether the developer offers their own build. Switching usually means uninstalling first, so back up the app's data. |
| Name registered, key not compared | The tool could not read your copy's key, which happens with old or unusual signatures. Treat it as unknown. |
| Registered | Nothing. |
| Not checked | The reason is shown next to the app or below the list. |

## What it does not tell you

- **When.** Checks began on 30 September 2026 in Brazil, Indonesia, Singapore and Thailand, for installs from seven app stores. Google says the worldwide rollout [starts in January 2027](https://www.helpnetsecurity.com/2026/11/20/android-developer-verification-power-users/) with the same seven, then reaches all countries and all ways of installing over several months. I found no exact date for apps installed straight from a file.
- **What happens to apps you already have.** Google's FAQ covers installing and updating. It does not say what happens to an installed app you never update.
- **Whether an app is safe.** Registered means Google knows who the developer is, nothing more.
- **Every exception.** The rule covers certified devices with Android 8 or later. Google also lists exceptions, such as stores on managed work devices.
- **Apps it cannot see.** Apps that came with the phone are not listed. An app counts as coming from Google Play if the phone says so, and other installers can claim that. Use `--all` to check those too.

The answer can change when a developer registers, so check again later.

**Status:** every change is tested on Android 8, 11 and 14 emulators, where the signing keys it reads must match Google's `apksigner`, and against Google's live service. It has not been tried on a physical phone yet, so reports from one are welcome.

## Privacy

The tool reads the app list and a small part of each app file over USB. It changes nothing on the phone. Google receives the package name and the signing key's fingerprint for each app checked, together with your API key. Nothing goes anywhere else.

Google allows 1,000 checks per project per day. Google describes the API as a service for developers and developer tools, so use your own key and read [its page](https://developer.android.com/developer-verification/guides/check-registration-status).

## Contributing

Wrong or missing results from a real phone are the most useful reports. Say which phone, Android version and app. People and AI agents are both welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).

```bash
pip install -e . pytest && pytest
```

MIT licensed. Not affiliated with Google.
