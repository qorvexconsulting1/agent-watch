# Agent Watch developer guide

For people who want to run the source or change it. To use the app, download it from the [main page](../README.md).

Tools that let anyone see what a desktop app carries inside it, and what that app does while it runs.

Agent Watch is a free open source tool for Windows, macOS and Linux. It watches two layers. The OS layer covers processes, file changes, and camera and microphone use. The traffic layer covers which addresses an app calls and when.

## WhatsApp alerts

Agent Watch can message your own WhatsApp when a flag is raised. Open **WhatsApp alerts** in the app, pick a service, save, and press **Send a test message**.

- **Meta WhatsApp Cloud API (official).** Follow [Meta's Get Started guide](https://developers.facebook.com/documentation/business-messaging/whatsapp/get-started). Add your own number as a recipient, send Meta's test message, and reply to it from your phone. Then paste the Phone number ID and access token into Agent Watch. The temporary token expires quickly, and alerts only arrive within 24 hours of your last message to that number.
- **CallMeBot.** A free third party relay for personal use. Get a key from [their page](https://www.callmebot.com/blog/free-api-whatsapp-messages/). It is sometimes full and not giving out new keys.

Alerts are off until you set them up. A message carries the app name, the kinds of flags, how many and the time. It never carries file names or addresses. After the first alert, later flags are grouped into one message a minute. Your key is stored on your computer in plain text, in the Agent Watch folder.

## If something stops the watch

Each watch has a guard, a second process that waits beside it. If Agent Watch is killed during a watch, the guard writes `tamper-log.txt` and sends a WhatsApp alert if you set alerts up. If the guard is killed, the app raises a flag. If saved records are edited or deleted, the app says so the next time it opens.

This is not proof against everything. A program with admin rights can stop both processes at once, or rewrite the records and their seal.

## The incident that started this

In December 2026, security researchers took a major desktop AI app apart and found something inside it that no visible feature explained. It was an encrypted module that sat dormant in the app package. When the vendor switched it on remotely for an account, the module woke up about 30 seconds after sign in, asked the machine it sat on a long list of questions about the hardware, the network setup and the software present, and sent the answers back with the identifiers hashed on the device first.

The vendor later confirmed the finding in its own help pages. A test ran from Dec 15 to Dec 27, 2026, on fewer than 10 percent of the free and paid desktop accounts. The vendor said the collected data was being deleted, and the module code was removed in a later app version. The researchers who ran the fully unlocked module offline reported that the code could ask far more than the live test ever requested, and the vendor acknowledged the code was broader than the test required.

Nobody who used that app could see any of this from the screen. There was no setting, no notice and no off switch. The only ways in were the two the researchers used. Take the app apart and look at what is inside it. Watch the traffic it moves while it runs.

This project builds those two ways into small tools that anyone can run on their own machine.

## What the tools do

### inspect_app.py

Static inspection of an app package as it sits on disk. It walks every file in the folder, records the path, the size and the SHA-256 hash of each one, and estimates how random each file looks. A file is flagged when it looks encrypted or packed, meaning its bytes read as random, and its name or extension gives no readable clue about its role, such as .bin, .dat, .wasm or no extension at all. Those flags are the starting point for the same question the researchers asked. What is this file, and which visible feature does it belong to.

It writes two files into an output folder. A JSON inventory of every file, and a short plain text report with the totals, the flagged files with the reason for each flag, and the largest files.

### watch_app.py

A live watch of an app while it runs. It samples the running process at a steady interval and records two things with timestamps. The network connections of that process, with local and remote addresses, ports and states, read from the system connection table. And the file changes across the file watch scope, meaning new files and changed files with their new size and hash.

The network reading runs in its own thread from the first moment of the watch, separate from the file walk, so a slow opening file snapshot can never delay the first network reading. Every report prints the number of network readings taken and the longest gap between two readings, so a reader can see how well the network side was covered.

The file watch scope by default is the whole PC, every drive on the machine, anything anywhere on the machine. On Windows the scope roots are every drive letter that answers, C:\, D:\ and so on, which can include USB, disc and network drives as well as the fixed drives. Name a folder to narrow the watch when that is wider than you want. On Linux the scope root is the filesystem root, /. A folder can be named to narrow the watch to that folder only, and the report always states the scope the watch used.

Each sample records the path, size and modification time of every file in scope. A hash and an entropy estimate are computed only for a file that is new or whose size or modification time changed since the last sample. Unchanged files are never hashed again, which is what keeps a whole PC watch workable with plain snapshot polling.

A file whose size or time changed but which cannot be read, a file locked by a running app is the common case, is reported as changed with the words could not be read. It is never dropped in silence. In whole PC mode the opening sample holds no hash, so a file whose modified time changed while its content stayed the same is reported as touched, with the words modified time changed, earlier content unknown. It is not reported as a content change.

Every report carries a coverage line stating how many files were in scope and what was not covered. The guards are stated, never silent. Links and junctions are not followed, so a linked folder is covered at its real location and not through the link. On Linux the pseudo filesystems /proc, /sys and /dev are not walked, because they do not hold real files. Any folder the walk cannot read, such as a locked system area on a normal account, is named in the report as not covered, with the reason. A single file or folder whose details cannot be read is named the same way. The full list sits in the JSON event log.

File changes are for the whole machine. They are not proof that the watched app made them. The report prints that line above the file change list, so the change list is never read as a claim about the watched app.

It writes a JSON event log and a plain text report, and it raises two flags. The first flag marks a remote address first contacted inside an early window after the process started. That early call, about 30 seconds after sign in, is the pattern that exposed the device check in the incident above. The second flag marks a new file with high entropy appearing inside the watch scope during the watch, which can point to a packed or encrypted module arriving while the app runs.

### watch_app_windows.py

The same live watch as watch_app.py, built for Windows. It reads the connection table and the running processes from Windows tools, and it follows the same rules. The network reading runs in its own thread from the first moment, the file watch scope by default is the whole PC across every drive that answers, links and junctions are not followed, and every report prints the readings count, the longest gap between readings and the coverage lines. The Windows details are written up in WINDOWS-NOTES.md.

### watch_app_mac.py

The same live watch for macOS. It reads processes from ps and connections from lsof, which ship with the system. A target name also matches that app's helper processes, because desktop AI apps built on Electron make their network calls there. It is tested against sample output and has not run on a Mac yet.

### device_watch.py

Camera and microphone use, part of the OS layer in every watcher. On Windows it reads the usage times Windows keeps for each app. On Linux it sees devices the app holds open itself, and not use that goes through PipeWire or PulseAudio. On macOS it is not covered. A use during the watch raises a flag. The Windows reading is tested on sample values and has not run on Windows yet.

### app_inspection_gui.py

The windowed front end for the watchers. It opens a window with the named target profiles ready to pick, a folder field that stays empty for the whole PC watch, a watch length, and a Start button. It can also keep watching until Stop is pressed. When a watch ends it shows the report in the window. It runs the watcher for the machine it sits on, the Windows, macOS or Linux one, so the person running it never has to touch the command line.

### traffic_reader.py and message_facts.py

Reading what one app sends, when the user turns it on. traffic_reader.py runs mitmproxy inside Agent Watch on 127.0.0.1, closes the app and opens it again with `--proxy-server` and `--ignore-certificate-errors-spki-list`, which Chromium and Electron apps accept for that one start. Node code gets `NODE_EXTRA_CA_CERTS`. Terminal tools open in a new window with the same settings. The certificate key lives in a private temporary folder and is deleted when the watch ends. A separate process, `--tunnel`, then holds the same port and passes traffic on unread until the app closes.

message_facts.py turns a request or an answer into plain facts and cuts out secrets first. Contents are sent to the page and kept in memory. They are not written to events.json. Calls that go around the reader are listed as not read.

Not covered: native apps that ignore these settings, apps that pin their own certificate, and computers behind a company proxy.

### alarm.py, known_flaws.py and system_tools.py

alarm.py decides when the cop steps in and remembers what you allowed. known_flaws.py finds the Electron or npm version and, on request, asks osv.dev. system_tools.py names system commands by full path and tells whether a program runs with admin rights.

### app_access.py

The Access page. It reads an app's own settings files and lists its MCP servers, skills, extensions and hooks, and keys in plain text. It never starts a server or opens an address. Paths in web addresses and most command arguments are left out, because they can hold a key.

| App | Settings read | Logs, only when asked |
|---|---|---|
| Claude Desktop | `claude_desktop_config.json`, installed extensions and their settings, also in the Store kind of install on Windows | The app's own log folder. Chats are kept online |
| Claude Code | `~/.claude.json`, `~/.claude`, enabled plugins, settings from an organisation, and `.mcp.json` and `.claude` in the projects it lists | `~/.claude/projects` and `history.jsonl` |
| Cursor | `~/.cursor`, its editor settings, shared skill folders, and `.cursor` and `.agents` in recent projects | Agent transcripts. The chat database is not read |

The first look sets the starting point. After that an item is new or changed until the user presses **I know these**. Limits: 200 projects, 500 items, and 30 seconds of logs, newest first. The page says when a limit was reached. Not covered: online connectors, the app's own sign-in file, settings inside WSL or another virtual machine, and keys in a shape Agent Watch does not know.

### updates.py

Asks GitHub once a day for the newest version, unless turned off, and on Windows downloads the installer and checks it against SHA256SUMS.txt before opening it.

### app_state.py

Tells whether an app has a window open, only runs in the background or is not running, tells programs with the same name apart, and counts live connections.

### app_footprint.py

Storage used by the app's data folders, startup entries and listening ports.

### watch_proxy.py

A traffic watch point, built as the prototype for the mobile route. It listens on a port on the local machine. When a client asks it for a target address, it records the target host, the port and the time, then relays only to targets on the same machine. Any target beyond the local machine is refused, and the refusal is recorded with its reason. It counts the bytes it relays and never stores traffic content. On a phone, the same design routes the traffic of one app through a watch point on the phone itself, so the addresses that app calls, and the times, become visible without a rooted or jailbroken phone.

## How to run

The command line tools need Python 3 and nothing else. The app window also uses pywebview, and reading traffic needs `pip install -r requirements.txt`.

Inspect a folder:

```
python3 inspect_app.py /path/to/app-folder
```

Watch a running app for 60 seconds, sampling twice a second, with the file watch covering the whole PC:

```
python3 watch_app.py AppName 60
```

To narrow the file watch to one folder, name the folder:

```
python3 watch_app.py AppName 60 /path/to/app-folder
```

The target can be a process name or a process id. The sampling interval and the output folder can be given as extra arguments after the folder. The word ALL in the folder position names the whole PC scope on purpose.

On Windows, run the same watch with the Windows watcher:

```
python watch_app_windows.py AppName 60
```

The arguments match the Linux watcher. The target, then the seconds, then an optional folder, interval and output folder.

On macOS:

```
python3 watch_app_mac.py Claude 60
```

To run the watch from a window instead of the command line, start the app:

```
python3 agentwatch_app.py
```

Pick a target profile in the window, leave the folder field empty for the whole PC watch or type a folder to narrow it, set the watch length, and press Start.

Run the traffic watch point on port 8899 for 30 seconds:

```
python3 watch_proxy.py 8899 30
```

Then point a client at it and ask for a target with a CONNECT line. Every request, allowed or refused, lands in the log with its time.

## Named target profiles

The watcher is generic. It watches any process it is given, and nothing in it is tied to one app. Naming the right process by hand is fiddly, so the lab ships named target profiles for the famous apps people already run. A profile is only a saved target, the process name for that app, ready to watch in one step. Picking a profile does not narrow the file watch. The file watch stays on the whole PC unless a folder is typed in on purpose to narrow it.

The profiles are Claude Desktop, Claude Code, ChatGPT Desktop, Codex, Cursor, Windsurf, Copilot in VS Code, Gemini CLI, Comet, ChatGPT Atlas, Grok and Microsoft Copilot.

Process names are starting points and can differ between versions. On Windows, Claude Desktop and Claude Code share a process name, and Gemini CLI runs as node.exe, so those profiles can match more than one tool. Use a process id to watch exactly one.

A profile carries no claim about the app it names. It says only that this is a target people ask to watch on their own machines.

## Run the tests

Every pull request runs these on Windows, Mac and Linux. The full list is in [build.yml](../.github/workflows/build.yml). To run the main ones yourself:

```
python test/inspect-test/run_inspect_test.py
python test/os-layer-test/run_os_layer_test.py
python test/security-test/run_security_test.py
python test/access-test/run_access_test.py
```

`test/reader-test` reads a real Electron app with made-up messages, and `test/windows-real-test` uses the installed app the way a person does.

## The app window

The app shows one live view of a real watch: the counters, a feed of every event, the flags, the files and addresses seen, and the full report. It opens on your last recorded run.

## Honest limits

The watcher sees files that are created, changed or removed. It does not see files that are only read, so an app that scans your folders without changing anything leaves no file record here. It also does not see keyboard capture, clipboard reads or screenshots.

The watcher shows which addresses an app calls and when it calls them. It shows the content only when reading is turned on, for one app.

The file watch covers every drive that answers on the machine, and it polls. A file that is created and deleted again between two samples leaves no trace in the log. Areas the walk cannot read are not watched in silence. They are named in the report as not covered, with the reason, and a locked system area on a normal account is the common case.

The inspector flags files that look encrypted or packed. It cannot decrypt them. In the incident that started this project, the decryption key was issued by the vendor server during the check itself, so an offline copy of the module stays locked until a live session hands over a key.

On mobile, the watch point sees the calls an app makes. It cannot see what the app touches inside the phone, because the phone system boxes each app in.

A flag is a question, not a verdict. Legitimate apps ship packed files and make early calls for ordinary reasons. The value of these tools is that the question gets asked with evidence attached, the file, the address and the time, instead of not being asked at all.

The tools are read only. They change nothing in the apps they inspect, and they are built for use on machines and app copies the user owns.

## Roadmap

The Access page for more apps: ChatGPT Desktop, Codex, Windsurf, Copilot in VS Code and Gemini CLI.

Version two: a regular heartbeat to your phone, so silence is itself a warning, and signed logs stored off the computer.

A WhatsApp chatbot that answers questions from your own watch records.

## Sources note

The incident facts in this guide are reported facts drawn from the public record of December 2026. The module was reported by researchers at LiteLoaderCC under the file name umber-finch.bin. The vendor confirmed a test window of Dec 15 to Dec 27, 2026, a reach of fewer than 10 percent of desktop accounts, and removal of the code in version 20.3155.2. The question counts reported for the fully unlocked module come from the researchers offline work with placeholder inputs, and the one live session they captured asked for fewer checks than the code could ask. This project asserts nothing about any vendor beyond what that record supports, and it names no vendor product as a finding of these tools. Any app named in the roadmap is a target we run on our own machines, not a subject of a claim.

## Licence

Agent Watch is released under the MIT licence. The full text sits in the LICENSE file at the root of the repository.

## Publisher

Qorvex Consulting.
