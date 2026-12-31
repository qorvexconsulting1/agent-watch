<p align="center">
  <img src="docs/assets/hero.jpg" alt="Agent Watch. See what your AI agents actually do. A lighthouse shines on a small robot carrying a file, while other robots stand by the camera, mic and network." width="100%">
</p>

<p align="center">
  <b>A free app that watches the AI apps on your computer.</b><br>
  Pick Claude, ChatGPT, Cursor or any other app. See who it calls, what it sends, which files change, how much storage it takes, when it uses your camera or mic, and what it is connected to.
</p>

<p align="center">
  <a href="https://github.com/qorvexconsulting1/agent-watch/actions/workflows/build.yml"><img src="https://github.com/qorvexconsulting1/agent-watch/actions/workflows/build.yml/badge.svg" alt="Build status"></a>
  <img src="https://img.shields.io/badge/Windows_%C2%B7_Mac_%C2%B7_Linux-0b1a3a" alt="Windows, Mac and Linux">
  <img src="https://img.shields.io/badge/runs-on_your_computer-0b7c73" alt="Runs on your computer">
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-MIT-c8401f" alt="MIT licence"></a>
</p>

## Download

| Your computer | Download | Then |
|---|---|---|
| **Windows** | [**AgentWatch-Setup-Windows.exe**](https://github.com/qorvexconsulting1/agent-watch/releases/latest/download/AgentWatch-Setup-Windows.exe) | Run it, then open Agent Watch from the Start menu |
| **Mac** (Apple silicon) | [**AgentWatch-Mac-AppleSilicon.dmg**](https://github.com/qorvexconsulting1/agent-watch/releases/latest/download/AgentWatch-Mac-AppleSilicon.dmg) | Open it and drag Agent Watch into Applications |
| **Linux** | [**AgentWatch-Linux-x64.tar.gz**](https://github.com/qorvexconsulting1/agent-watch/releases/latest/download/AgentWatch-Linux-x64.tar.gz) | Unpack it and run `./agent-watch` |

There is nothing else to install. The app is not signed yet, so Windows and Mac will warn about an unknown publisher the first time you open it.

<p align="center">
  <a href="docs/assets/agent-watch.mp4"><img src="docs/assets/demo.gif" alt="Screen recording. A watch runs, an alarm shows that a sign-in key went to an unexpected place, the Decrypt page shows what the app sent, and the Access page shows what it is connected to." width="100%"></a>
  <br><sub>Click to open the <a href="docs/assets/agent-watch.mp4">short video</a>. It shows a made-up app and made-up names, so every kind of result appears.</sub>
</p>

## How to install

**Windows**
1. Download **AgentWatch-Setup-Windows.exe** above and open it.
2. If Chrome warns you, press Ctrl+J, open the file's menu and choose **Keep**.
3. If Windows shows "Windows protected your PC", choose **More info**, then **Run anyway**. The app is new and not signed yet.
4. Finish the installer and open **Agent Watch** from the Start menu.

**Mac** (Apple silicon)
1. Open the .dmg and drag Agent Watch into Applications.
2. The first time, macOS may block it. Open **System Settings, Privacy & Security** and choose **Open Anyway**.

**Linux**
1. Unpack the archive and run `./agent-watch`. It opens in your browser.

## How to use

1. **Open the AI app** you want to check, such as ChatGPT or Claude.
2. **Press Change app** and pick it. The label shows whether it is open and how many live connections it has.
3. **Press Start Watch** and use the app as you normally would.
4. **If the cop rings,** read why. Close the app, always allow it, or carry on.
5. **To read what it sends,** open **Decrypt** and turn it on. The app restarts, so save your work first. Then click any message.
6. **To see what it is connected to,** open **Access**. No watch is needed.
7. **Press Stop.** Your report is under **Real run**.

Once a day Agent Watch looks for a new version and offers it. You press the button, nothing installs by itself. You can turn the check off under **How to use** in the app.

<table>
<tr>
<td width="50%"><img src="docs/assets/alarm.jpg" alt="An alarm with a small police robot: a sign-in key went to an unexpected place. Buttons: close the app, always allow this, OK, mute"><br><b>The cop steps in.</b> You decide what happens next.</td>
<td width="50%"><img src="docs/assets/decrypt.png" alt="The Decrypt page: tokens sent and received, rough cost, AI model, files, tools, and a list of keys that were sent"><br><b>Decrypt.</b> What the app really sends, with keys hidden.</td>
</tr>
<tr>
<td width="50%"><img src="docs/assets/report.png" alt="The report: 5 things worth checking, with answers about what was sent, who it talked to, storage and files"><br><b>Your report.</b> Plain answers after every watch.</td>
<td width="50%"><img src="docs/assets/engineering.png" alt="The engineering view: one graph with the app's pieces, programs, files and the addresses it calls"><br><b>Engineering view.</b> The app taken apart, then running.</td>
</tr>
<tr>
<td colspan="2"><img src="docs/assets/access.png" alt="The Access page for a made-up app: 8 connections, 3 worth checking. Two keys left in plain text, one new MCP server, and lists of servers, skills, plugins and hooks"><br><b>Access.</b> What the app is connected to, and any keys left in the open.</td>
</tr>
</table>

## Apps it knows

Claude Desktop, Claude Code, ChatGPT Desktop, Codex, Cursor, Windsurf, Copilot in VS Code, Gemini CLI, Comet, ChatGPT Atlas, Grok and Microsoft Copilot. Any other program works too: type its name. Agent Watch is independent and not affiliated with the makers of these apps.

## What you see

| | |
|---|---|
| 🌐 **Who it calls** | Every address the app connects to, and how soon after it started |
| 📨 **What it sends** | Off until you turn it on. The messages, tokens, AI model, uploads and background reports, for one app at a time |
| 🔑 **Keys and passwords** | Told at the top when one is sent, what kind and where to. The value stays hidden |
| 🔗 **What it is connected to** | MCP servers, skills, extensions and hooks, with anything new pointed out. For Claude Desktop, Claude Code and Cursor |
| 🗝️ **Keys left in the open** | Keys in plain text in the app's own settings, and in its chat logs if you ask. You see the kind and the place, never the value |
| 💾 **Storage** | How big the app and its data are, and how much they grew |
| 📁 **Files that change** | New, changed and deleted files on your computer during the watch |
| ⚙️ **Programs it starts** | A command shell or any other program the app runs |
| 📦 **What it is made of** | Its own files, opened and sorted, with sealed ones pointed out |
| 🎥 **Camera and mic** | A flag when the app uses either one, on Windows and Linux |
| 🖥️ **Screen and location** | On Windows, from the record it keeps. Older ways of taking a screenshot leave no record |
| 🔌 **In the background** | Whether it starts with your computer or leaves a port open for others |
| 🔒 **Hidden-looking files** | A flag when a new file looks encrypted or packed |
| 👮 **The cop** | Steps in with an alarm for serious things, such as the camera or a key sent out. You choose: close the app, always allow it, or carry on. It never stops an app by itself |
| 🩹 **Known flaws** | One press checks whether the app is built on an old part with known security flaws |
| 💬 **WhatsApp alerts** | A message to your own phone when the cop steps in, if you turn it on |
| 🚨 **Tamper alert** | A warning if something stops the watch or edits its records |

A flag is a question, not a verdict. Ordinary apps make calls at launch and save packed files too.

## Why we made it

In December 2026, researchers found an encrypted module inside a major desktop AI app that checked details of the computer it ran on. Nothing on screen showed it. The vendor confirmed it as a test and removed it. People should not need to take an app apart to learn what it does. Sources: [the researchers' check tool](https://github.com/LayoutXML/Umber-Finch-check) and [a news report](https://mlq.ai/news/anthropic-disables-hidden-claude-desktop-umber-finch-device-check/).

## What it can't see

- **Files an app only reads.** You see files that are created, changed or deleted.
- **Traffic that refuses to be read.** With reading on, some apps still say no. You then see the address only, and Agent Watch tells you.
- **Keyboard and clipboard.** Camera and mic are not covered on Mac.
- **Which app changed a file.** File changes are for the whole computer.
- **Every connection.** Access reads settings files on this computer for three apps so far. Connectors added to an online account, and chats kept online or in Cursor's database, are not covered.
- **Everything, always.** A program with admin rights could stop the watcher. Never run AI apps as administrator.

## Reading what an app sends

This is off until you turn it on under **Decrypt**, and it turns itself off when the watch ends.

- **It asks first.** The app closes and opens again, so save your work. Terminal tools open in a new window instead.
- **One app only.** No certificate is added to your computer. A fresh key is made for that one start of the app and deleted afterwards. It is not offered for web browsers.
- **Contents are never saved.** They stay in memory until you close Agent Watch. The report keeps counts and kinds, never the text.
- **Afterwards,** close and open the app once to put it back to normal. Until then it stays online through a small tunnel that cannot read anything.
- Tokens are the AI service's own numbers when it reports them, and marked "about" when not. The cost is a rough figure at public prices.

Only read apps and accounts that are yours, or that you have permission to check.

## Your data

Records stay on your computer. There is no account and no tracking. See [Privacy](PRIVACY.md) for the few things that can be sent out, and how to turn them off.

## Fair use

Use Agent Watch only on computers and accounts that are yours, or where you have clear permission. It is not for watching other people. It is free and comes as it is, without warranty. Read the [fair use and disclaimer](DISCLAIMER.md) and [how it is secured](SECURITY.md).

## Help and contributing

WhatsApp setup, running from source and how each part works are in the [developer guide](docs/guide.md). Everyone can help: see [how to contribute](CONTRIBUTING.md), or share a bug or an idea in [Issues](https://github.com/qorvexconsulting1/agent-watch/issues).

---

<p align="center"><sub>Open source under the <a href="LICENSE">MIT licence</a>. Built and maintained by <a href="https://qorvexconsulting.com">Qorvex Consulting</a>, AI security and digital identity.</sub></p>
