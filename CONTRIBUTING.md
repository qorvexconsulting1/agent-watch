# Contributing

Agent Watch is open to everyone. Bug reports, ideas, code, tests, wording and translations all help.

## Start here

1. For a bug or an idea, open an [issue](https://github.com/qorvexconsulting1/agent-watch/issues/new/choose). For a larger change, open one before you write code, so that nobody's work is wasted.
2. To send a change, fork the repository, make a branch, and open a pull request against `main`.
3. Every pull request is built and tested on Windows, Mac and Linux. A maintainer reviews it before it is merged.

## Run it from source

You need Python 3.12.

```
pip install -r requirements.txt
python agentwatch_app.py
```

The [developer guide](docs/guide.md) says what each file does and how to run the tests.

## Good first changes

- A new AI app in the app list.
- The Access check for one more app: add it to `CHECKS` in `app_access.py`, with a link to the maker's own page on where its settings are.
- A place we don't recognise yet: which company runs it.
- A clearer sentence on any screen.
- Something that looks wrong on your system.

## What we ask

- **Keep people's data out.** Never put real reports, addresses, keys, names or client details in an issue, a test or a picture. Use made-up ones, such as `example.com`.
- **Say only what the app can prove.** Agent Watch asks questions. It does not call an app bad.
- **Nothing leaves the computer** unless the person turns it on.
- Keep changes small, in plain English, with a test when the behaviour changes.
- Found a security problem? Please don't open an issue. Follow [SECURITY.md](SECURITY.md).

## New releases

A maintainer raises the number in `VERSION`. When all three systems pass, the installers are built and released, and people who have Agent Watch are told about the new version.

By sending a change you agree that it is shared under the [MIT licence](LICENSE). Please be kind and patient with each other.
