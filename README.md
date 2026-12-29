<img src="icon.png" alt="The app icon: Stealth, a little black jet with two white eyes, taking off" width="96" height="96">

# Mac Checkup

Is your Mac **healthy**, and is it **safe**? One free app that checks both.

It looks at heat, battery, storage and signs of failing hardware, checks the security settings of macOS, and has its own virus scanner and its own VPN, both written from scratch. Every answer is one plain sentence, and your files stay on your Mac.

## Get the app

<p>
<a href="https://github.com/ilov3x1m/mac-checkup/releases/latest/download/Mac-Checkup.zip"><img src="docs/images/download_mac.svg" alt="Download for Mac (macOS 14 or newer)"></a>
</p>

One download for every Mac, with Apple silicon (M1 or newer) or Intel.

1. Follow the short [install steps](#install).
2. Open the app. The first check starts by itself and takes a few seconds.
3. Open anything marked **orange or red** to see why it matters and what to do.

## What it looks like

![The overview: three things to look at, the most important numbers, and Stealth, the little black jet](docs/images/overview-light.png)

![The card in the corner of the desktop, with switches for live protection and the VPN](docs/images/corner-light.png)

![Virus protection in dark colors](docs/images/protection-dark.png)

The pictures show made-up results.

## Why I made it

I wanted one app for the health and the safety of a laptop. The first half is a real systems check: heat, cooling and anything else that could mean the hardware has an error inside. The second half is a security check with a small virus sweep, similar to what other apps do, and a homemade VPN in the same place.

I also wanted something I like to look at: beige, white and black, with a small mascot that always sits in the corner of my desktop.

I had the first version working in December 2026.

## How it was built

I designed and directed this app. AI coding tools, mainly [Claude Code](https://claude.com/claude-code), wrote the code, and the commit history credits it. What I did:

- **Decided what it should be.** One app with a systems check for the hardware, a virus sweep and a VPN.
- **Directed the look.** Beige, white and black, with Stealth taking off at 45 degrees in the corner of the desktop. I kept his status to a very small sign in the trail.
- **Used it on my own Mac and changed what was wrong.** It kept flagging my storage as a problem, although I keep my files on an external drive. So extra drives can now count as storage.

| Language | What it does here |
|---|---|
| **Swift** | Nearly everything: the checks, the virus scanner, the VPN, the window (SwiftUI) and the tests |
| **C** | The few things that need it, such as reading the temperature sensors |
| **Bash and Python** | Building the app, trying the download, and comparing the scanner and the encryption with independent programs |

It uses no outside packages, only what comes with macOS. The project has 255 automated tests, and every change is tried on macOS 15 and 26, on Apple silicon and Intel.

## Features

| Page | What you get |
| --- | --- |
| **Health** | Heat, fans, battery, storage drive, free space, memory, whole-Mac crashes, apps that keep crashing or keep the Mac awake. A 45-second cooling test works the processor hard and watches whether heat slows it down. |
| **Security** | Disk encryption, system protection, app check (Gatekeeper), Apple's virus protection, updates, firewall, screen lock, sign-in, remote access, management profiles. |
| **Connection** | Wi-Fi encryption, VPN, proxy, hosts file, DNS, apps that are open to the network. |
| **Virus protection** | A sweep, live protection, a check for files and commands, and a quarantine. |
| **VPN** | An encrypted tunnel for all traffic, with leak protection. Works with a VPN company or with a server of your own. |

Every result is one plain sentence. Open it to see why it matters and what to do. If a check gets no clear answer, it says "could not check". It never guesses "OK".

## Stealth, the jet

![Stealth in all his moods](docs/images/jet-light.png)

Stealth takes off in the corner of the desktop. A tiny sign at the end of his trail shows how the Mac is doing:

| The sign | What it means |
| --- | --- |
| a check mark | Nothing is wrong, and live protection is on. |
| a "Z", with the engines off | Nothing is wrong, but live protection is off. |
| a heartbeat | A check or a sweep is running. |
| an orange "?" | Something deserves a look. |
| a red "!" | There is a problem, or a suspicious file waits for your answer. |
| a padlock next to it | The VPN is on. |

He rocks his wings to say hello, as pilots do.

- **Click** him for a small card with the most important numbers and switches.
- **Drag** him to another corner.
- **Right-click** him to keep him in front of windows or behind them, to switch to dark colors, to open the app when you log in, or to hide him. The switch "Stealth on the desktop" in the window brings him back.

He never takes the keyboard, stays away from films in full screen, and moves only now and then to save the battery. If "Reduce motion" is on in macOS, he stands still.

## Install

The app is free, so it is not signed with the certificate Apple sells to developers. That is why your Mac warns you the **first** time you open it. The steps below show what to click. After that it opens like any other app.

1. Press **Download for Mac** above, then double-click the downloaded zip if it did not open by itself.
2. Drag **Mac Checkup** into your **Applications** folder.
3. Open it once. macOS says it could not check the app. Click **Done** (not Move to Trash).
4. Open **System Settings > Privacy & Security**, scroll down to **Security**, and click **Open Anyway** next to Mac Checkup. Confirm with your Mac's password. The button is there for about an hour after step 3.

These are [Apple's own steps](https://support.apple.com/guide/mac-help/open-a-mac-app-from-an-unknown-developer-mh40616/mac) for apps from outside the App Store.

Later, macOS may ask whether the app may look into Downloads, Desktop or Documents. It needs that only for the virus sweep and live protection. To remove the app, put back or delete what is in its quarantine, quit it, and drag it to the Trash.

## Use more than one drive

If the drive inside the Mac is small and your files are on another one, open **Free space** on the Health page and switch that drive on. From then on both count as your storage, and a full Mac is not flagged as long as the other drive has room. This stays so while the drive is not plugged in. There is one exception: with less than 3 GB left inside the Mac you still get a warning, because macOS cannot use another drive for itself.

![Free space with a second drive](docs/images/drives-light.png)

## Virus protection

- **Sweep.** Looks at startup items, apps, running programs and scripts, Downloads, Desktop and the usual hiding places. It can also look at every file on the Mac that can run, which takes several minutes.
- **Known viruses.** Files are compared with Apple's own list, which macOS keeps up to date on your Mac.
- **Unknown viruses.** 23 more rules look for what password thieves do: fake password boxes, scrambled commands, stealing browser logins, hidden startup programs and so on. Commands hidden in base64, in numbers or behind odd quotes are turned back into plain text first.
- **Packed files.** Zip, 7z, rar, tar, installers and disk images are opened, also inside each other. macOS's own tools do the unpacking in a locked sandbox, and nothing inside is ever started.
- **Live protection.** Checks new files about two seconds after they arrive, and looks for new programs and scripts every second. It can end a script that shows a fake password box while the box is still open. When you switch it on, macOS asks whether the app may look into Downloads and Desktop. Choose Allow. If you do not, the app tells you which folders it cannot check.
- **Check a command.** Paste a command that a website wants you to run. It tells you if the command does something dangerous.
- **Quarantine.** Locks a file away so that nobody can open it. You can put it back exactly as it was.
- **Second opinion.** Asks a public list that knows the answers of many antivirus programs. Only the file's fingerprint is sent, and only if you click.

You can add rules of your own in the YARA language: put `.yar` files into `~/Library/Application Support/Mac Checkup/Rules`.

## VPN

**This part is experimental.** It passes its tests, but it has not carried the traffic of a whole Mac through a real server yet. See [Current limitations](#current-limitations).

There are two ways to use it:

1. **With a VPN company.** Many offer a WireGuard file (`.conf`), Proton VPN even with a free account. Drop the file into the app.
2. **With a server of your own.** Rent a small Linux server and paste one script. The app makes the script and all the keys, also for your phone and three more devices.

![The VPN page, with the VPN on](docs/images/vpn-on-light.png)

When it is on, all traffic goes through the tunnel. The firewall of macOS blocks what tries to get around it, including IPv6 and name lookups. Devices at home, such as a printer, keep working. After switching on, the app tries to get around its own VPN and shows you whether that failed.

The encryption runs in the app without special rights. A small helper needs your password to create the tunnel. It never sees a key, and it puts everything back when the VPN or the app ends, even after a crash.

This is an independent program that speaks the WireGuard protocol. WireGuard is a registered trademark of Jason A. Donenfeld, who has nothing to do with this app.

## Privacy

There is no account and no tracking. Nothing about your files leaves the Mac, except the fingerprint if you ask for a second opinion. macOS itself may ask Apple whether a maker's certificate was withdrawn. The VPN sends your traffic to its server and nowhere else.

While the VPN is on, the app tests it once a minute: it looks up apple.com and tries to reach two public servers (Cloudflare's 1.1.1.1 and Quad9's 9.9.9.9) around the tunnel. The button "How do websites see me?" asks cloudflare.com, and only when you press it.

## Run it from the source code

For developers. You need a Mac with Xcode 26 or newer.

```bash
git clone https://github.com/ilov3x1m/mac-checkup.git
cd mac-checkup
scripts/build_app.sh --install
```

This puts **Mac Checkup** in Applications. macOS sees every new build as a new app: it asks again whether the app may look into your folders, and whether it may read its saved VPN keys.

It also works in the Terminal:

```bash
"/Applications/Mac Checkup.app/Contents/MacOS/MacCheckup" --help
```

### How the download is made

GitHub builds the download from this source code and then tries it on fresh Macs: it unpacks it into Applications, checks the Mac, checks a harmless and a suspicious file, and opens the app. See [build.yml](.github/workflows/build.yml) and the [latest runs](https://github.com/ilov3x1m/mac-checkup/actions). `checksums.txt` next to each download holds its fingerprint.

## Run the tests

```bash
swift test --parallel
```

The tests use made-up files in temporary folders and a pretend server inside this Mac. They change no settings. Stealth shows up in the top left corner for a moment. A few tests measure speed, so they can fail while the Mac is very busy. `SLOW_MAC=1` gives the slowest one more time. Four are skipped unless you ask for them, for example one that shows a small box on the screen for three seconds (`SHOW_A_BOX=1 swift test --filter testABox`).

Because the two big parts are written from scratch, each is also compared with an independent program. First the virus rules, against the official YARA engine, with about 2,900 harmless generated files:

```bash
python3 -m venv /tmp/yara && /tmp/yara/bin/pip install yara-x
swift build -c release && /tmp/yara/bin/python scripts/compare_with_yara.py
```

Then the VPN's encryption, against BoringTun, which Cloudflare wrote for its own VPN:

```bash
python3 -m venv /tmp/wg && /tmp/wg/bin/pip install mitmproxy_rs
swift build --build-tests && /tmp/wg/bin/python scripts/compare_with_boringtun.py
```

And the whole VPN on this Mac, with a pretend server. This one needs your password and interrupts the internet for about two minutes:

```bash
scripts/test_vpn_for_real.sh
```

## Project layout

```
Sources/CheckupCore/     health, security and virus checks, no window
    Readings, HealthChecks, CoolingTest       the hardware
    SecurityChecks, ConnectionChecks          macOS protections and the network
    RuleParser, RuleMatcher                   the language for virus rules (YARA)
    VirusRules                                Apple's rules, plus our own
    Unpacker, TarStream                       looks inside packed files
    Script, Macro, Program, Command           reads scripts, Office macros and programs
    Signature                                 who made a program?
    StartupItems, HidingPlaces, WholeMac      where to look
    Sweep, SweepFindings                      puts it all together
    LiveProtection, RunningScript             new files, running programs and scripts
    Quarantine, SecondOpinion
Sources/Tunnel/          the VPN, no window
    Cryptography, Handshake, Peer             the WireGuard protocol
    TunnelLoop, RealNetwork                   moves the packets
    LeakGuard, VPNProof                       closes other ways out, then tries them
    VPN, Helper, Vault                        on and off, the helper, the Keychain
    TunnelConfig, OwnServer                   .conf files, and the script for a server
Sources/TunnelHelper/    the small part that runs with administrator rights
Sources/MacCheckup/      the window (SwiftUI) and the Terminal commands
    Mascot, Companion                         the jet, and its place on the desktop
    Theme                                     colours, buttons and switches
Sources/CSensors, CTunnel    the few things that need C
Tests/                   tests for all parts, also for the window
scripts/                 build the app, compare, try the VPN for real
```

Reading and judging are kept apart: a check first collects plain values, then a separate function decides what they mean. That is why a hot processor, a dying drive or a virus can be tested on a healthy Mac.

Apple's virus rules are read from your own Mac each time and are not part of this repository. Words that viruses use are split with a "¦" in the source, so that no scanner takes this program for one.

The temperature sensors use a private macOS interface, because there is no public one. A future macOS could change it; the app would then show "not available".

## Current limitations

Virus protection:

- **It does not replace a big antivirus company.** It knows the viruses on Apple's list and the common tricks. A clever new virus can get past both.
- **Live protection cannot stop a program before it starts.** That needs a special permission from Apple. It also works only while the app is open.
- **Some things cannot be seen:** files locked with a password, and commands that one program passes silently to another.
- A program inside a zip file may claim a famous maker. Whether that is true shows only once it is unpacked.
- Without Full Disk Access, macOS keeps a few folders closed. The app then tells you what it left out.

VPN:

- **It has not been used for real yet.** Its tests use a pretend server, so treat it as an experiment.
- **No VPN makes you anonymous.** The company or server at the other end sees your traffic instead of your Wi-Fi.
- If the VPN breaks, the normal connection comes back and the app tells you. It does not cut you off.
- If you switch leak protection off, IPv6 and connections that were already open may go around the tunnel.
- Virtual machines have no internet while leak protection is on.
- The code follows the published protocol and passes its tests, but no outside expert has reviewed it. If your safety depends on a VPN, use the official WireGuard app.
- The app and its helper lie in a folder that you can change. So a virus that already runs on your Mac could change them too.

Everything else:

- Fan readings are untested, because they were written on a MacBook Air, which has no fan.
- On an Intel Mac, only GitHub's test computers have tried the app. Temperatures may show "not available" there.
- The app is not signed with a paid certificate, so macOS warns the first time.

## Possible future work

- Trying the VPN on a whole Mac with a real server, and an outside review of its code.
- A signed version that opens without a warning.

## License

This project is open source under the [MIT License](LICENSE). You may use, copy, modify and redistribute the code, including for commercial purposes, as long as you keep the copyright and license notice.

The app uses no outside packages. Apple's virus rules stay on your Mac and are not part of this repository.
