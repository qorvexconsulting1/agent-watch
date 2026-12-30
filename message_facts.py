"""Reads one decrypted request or answer and says what is in it.

Secrets are cut out here, before anything is shown, passed on or kept.
A secret becomes a label with its kind and length, never its value.
"""

import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

SHOWN = 12000
USAGE_HOSTS = ("sentry.io", "sentry-cdn.com", "statsig.com", "statsigapi.net", "featuregates.org", "segment.io", "segment.com", "amplitude.com",
               "mixpanel.com", "posthog.com", "datadoghq.com", "datadoghq.eu", "browser-intake-datadoghq.com", "google-analytics.com", "analytics.google.com",
               "bugsnag.com", "launchdarkly.com", "honeycomb.io", "applicationinsights.azure.com", "events.data.microsoft.com", "intercom.io")
USAGE_PATH = re.compile(r"telemetry|analytics|event_logging|/events?(/|$)|/metrics|/collect(/|$)|/track(/|$)|/rgstr|log_event|crash", re.I)
AI_PATH = re.compile(r"/messages(/|$)|/completions?(/|$)|/responses(/|$)|generatecontent|/conversation(/|$)|/chat(/|$)", re.I)
ASSET = re.compile(r"\.(js|css|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|map|wasm|mp3|mp4)$", re.I)
SIGN_IN_HEADERS = {"authorization": "sign-in key", "proxy-authorization": "sign-in key", "x-api-key": "sign-in key", "api-key": "sign-in key",
                   "x-goog-api-key": "sign-in key", "cookie": "sign-in cookie", "set-cookie": "sign-in cookie"}
# A counter such as max_tokens is not a secret, so the word must end the name.
SECRET_NAME = re.compile(r"(^|[_\-.])(password|passwd|passphrase|pwd|secret|client[_-]?secret|token|access[_-]?token|refresh[_-]?token|id[_-]?token|api[_-]?key|private[_-]?key|authorization|cookie|session[_-]?key|credential)$", re.I)
KNOWN = [
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)")),
    ("API key", re.compile(r"\b(?:sk|pk|rk)-[A-Za-z0-9_\-]{16,}")),
    ("API key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}")),
    ("GitHub key", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})")),
    ("Amazon key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("Google key", re.compile(r"\bAIza[A-Za-z0-9_\-]{30,}")),
    ("Slack key", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}")),
    ("sign-in token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}")),
    ("password", re.compile(r"(?i)(?<=password=)[^\s&\"'\\]{4,}")),
]
# The same names inside text that is not whole JSON, plain or escaped.
NAMED = re.compile(r"""(?i)(\\?["'][\w\-]*(?:password|passwd|passphrase|secret|api[_-]?key|private[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|authorization)\\?["']\s*:\s*\\?["'])([^"'\\]{4,})""")
TRACKING = re.compile(r"^(device|machine|installation|install|anonymous|distinct|stable|client|visitor)[_-]?id$|^(deviceId|machineId|installationId|anonymousId|distinctId|stableID|visitorId)$", re.I)
MARK = "\ue000"  # a private character, taken out of incoming text first


def site(host):
    """The registered part of a name, close enough to compare two hosts."""
    parts = host.lower().rstrip(".").split(".")
    if len(parts) > 2 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "net", "org", "gov", "ac"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_usage_host(host):
    return any(host == name or host.endswith("." + name) for name in USAGE_HOSTS)


class Secrets:
    """Cuts secrets out of one message and remembers only what they were."""

    def __init__(self):
        self.found = []

    def cut(self, kind, value, where):
        value = str(value)
        self.found.append({"kind": kind, "length": len(value), "where": where, "print": hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()})
        return MARK + str(len(self.found) - 1) + MARK

    def text(self, value, where):
        for kind, pattern in KNOWN:
            value = pattern.sub(lambda m, kind=kind: m.group(0) if MARK in m.group(0) else self.cut(kind, m.group(0), where), value)
        return NAMED.sub(lambda m: m.group(0) if MARK in m.group(2) else m.group(1) + self.cut("password" if "pass" in m.group(1).lower() else "key", m.group(2), where), value)

    def walk(self, value, name="", depth=0):
        if depth > 40:
            return "..."
        if isinstance(value, dict):
            return {key: self.walk(item, str(key), depth + 1) for key, item in value.items()}
        if isinstance(value, list):
            return [self.walk(item, name, depth + 1) for item in value]
        if isinstance(value, str):
            if len(value) >= 4 and SECRET_NAME.search(re.sub(r"([a-z])([A-Z])", r"\1_\2", name)):
                kind = "password" if re.search(r"pass|pwd", name, re.I) else "sign-in key"
                return self.cut(kind, value, "field")
            return self.text(value, "text")
        return value


def pieces(text, found):
    """Split masked text into plain strings and secret labels for the page."""
    out = []
    for index, part in enumerate(text.split(MARK)):
        if index % 2 == 0:
            if part:
                out.append({"t": part})
        elif part.isdigit() and int(part) < len(found):
            out.append({"s": found[int(part)]["kind"] + ", " + str(found[int(part)]["length"]) + " characters", "n": int(part)})
    return out


def shorten(text):
    if len(text) <= SHOWN:
        return text
    head = text[:SHOWN]
    if head.count(MARK) % 2:
        head = head[:head.rfind(MARK)]
    return head + "\n... cut here, " + format(len(text) - len(head), ",") + " more characters"


def read_json(body):
    try:
        return json.loads(body)
    except (ValueError, TypeError, RecursionError):
        return None


def stream_events(body):
    """The JSON pieces of a streamed answer."""
    out = []
    for line in body.splitlines():
        if line.startswith("data:"):
            item = read_json(line[5:].strip())
            if isinstance(item, dict):
                out.append(item)
    return out


def dig(value, *path):
    for key in path:
        if isinstance(value, dict):
            value = value.get(key)
        elif isinstance(value, list) and isinstance(key, int) and len(value) > key:
            value = value[key]
        else:
            return None
    return value


def number(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def usage_of(items):
    """Tokens in and out as the AI service itself reports them."""
    sent = got = None
    for item in items:
        for usage in (dig(item, "usage"), dig(item, "message", "usage"), dig(item, "response", "usage")):
            if not isinstance(usage, dict):
                continue
            base = number(usage.get("input_tokens"))
            if base is not None:
                base += sum(number(usage.get(name)) or 0 for name in ("cache_read_input_tokens", "cache_creation_input_tokens"))
            else:
                base = number(usage.get("prompt_tokens"))
            out = number(usage.get("output_tokens"))
            out = number(usage.get("completion_tokens")) if out is None else out
            sent = base if base else sent
            got = out if out is not None else got
        meta = dig(item, "usageMetadata")
        if isinstance(meta, dict):
            sent = number(meta.get("promptTokenCount")) or sent
            got = number(meta.get("candidatesTokenCount")) or got
    return sent, got


def answer_text(items):
    out = []
    for item in items:
        kind = item.get("type")
        if kind == "content_block_delta":
            out.append(dig(item, "delta", "text") or dig(item, "delta", "partial_json") or "")
        elif kind == "response.output_text.delta":
            out.append(item.get("delta") if isinstance(item.get("delta"), str) else "")
        elif isinstance(item.get("completion"), str):
            out.append(item["completion"])
        elif item.get("choices"):
            out.append(dig(item, "choices", 0, "delta", "content") or dig(item, "choices", 0, "message", "content") or "")
        elif item.get("candidates"):
            parts = dig(item, "candidates", 0, "content", "parts")
            out += [part.get("text") or "" for part in parts or [] if isinstance(part, dict)]
        elif isinstance(item.get("content"), list):
            out += [part.get("text") or "" for part in item["content"] if isinstance(part, dict)]
        elif isinstance(item.get("output"), list):
            for piece in item["output"]:
                out += [part.get("text") or "" for part in (piece.get("content") or [] if isinstance(piece, dict) else []) if isinstance(part, dict)]
    return "".join(part for part in out if isinstance(part, str))


def size_of(value):
    if value in (None, "", [], {}):
        return 0
    return len(value) if isinstance(value, str) else len(json.dumps(value, ensure_ascii=False))


def content_split(content):
    """Characters typed and characters of attached files in one message."""
    if isinstance(content, str):
        return len(content), 0
    typed = files = 0
    for part in content if isinstance(content, list) else []:
        if not isinstance(part, dict):
            typed += len(part) if isinstance(part, str) else 0
        elif isinstance(part.get("text"), str):
            typed += len(part["text"])
        else:
            files += size_of(part)
    return typed, files


def ask_parts(body):
    """How a request to an AI is made up, in characters."""
    tools = body.get("tools")
    system = body.get("system") or body.get("instructions") or body.get("systemInstruction") or body.get("system_instruction")
    messages = body.get("messages") or body.get("contents") or body.get("input")
    typed = older = files = 0
    if isinstance(messages, list):
        for index, item in enumerate(messages):
            if not isinstance(item, dict):
                continue
            content = item.get("content") if "content" in item else item.get("parts")
            if item.get("role") in ("system", "developer"):
                system = (system if isinstance(system, str) else json.dumps(system) if system else "") + json.dumps(content)
            elif index == len(messages) - 1:
                typed, files = content_split(content)
            else:
                older += size_of(content)
    elif isinstance(messages, str):
        typed = len(messages)
    if isinstance(body.get("prompt"), str):
        typed += len(body["prompt"])
    files += size_of(body.get("attachments")) + size_of(body.get("files"))
    return {"hidden": size_of(system), "tools": size_of(tools), "older": older, "files": files, "typed": typed}


def last_words(body):
    """The text of the newest message, which is what the user typed or a tool's result."""
    messages = body.get("messages") or body.get("contents") or body.get("input")
    if isinstance(messages, list) and messages and isinstance(messages[-1], dict):
        content = messages[-1].get("content") if "content" in messages[-1] else messages[-1].get("parts")
    else:
        content = messages if isinstance(messages, str) else body.get("prompt")
    if isinstance(content, list):
        content = "\n".join(part["text"] for part in content if isinstance(part, dict) and isinstance(part.get("text"), str))
    return content if isinstance(content, str) else ""


def tool_names(tools):
    names = []
    for tool in tools if isinstance(tools, list) else []:
        if isinstance(tool, dict):
            name = tool.get("name") or dig(tool, "function", "name") or tool.get("type")
            if isinstance(name, str):
                names.append(name)
            names += [item["name"] for item in tool.get("functionDeclarations") or [] if isinstance(item, dict) and isinstance(item.get("name"), str)]
    return names


def looks_like_ask(body, path):
    if not isinstance(body, dict):
        return False
    if isinstance(body.get("messages"), list) and (body.get("model") or AI_PATH.search(path)):
        return True
    if isinstance(body.get("contents"), list) and "generatecontent" in path.lower():
        return True
    if body.get("model") and ("input" in body or "prompt" in body):
        return True
    return bool(AI_PATH.search(path) and isinstance(body.get("prompt"), str))


def tracking_ids(value, found, depth=0):
    if depth > 12:
        return found
    if isinstance(value, dict):
        for key, item in value.items():
            if TRACKING.match(str(key)) and isinstance(item, (str, int)) and str(item):
                found.add(str(key))
            else:
                tracking_ids(item, found, depth + 1)
    elif isinstance(value, list):
        for item in value[:50]:
            tracking_ids(item, found, depth + 1)
    return found


def file_names(body_text, headers):
    kind = headers.get("content-type", "")
    if "multipart/form-data" in kind:
        return [name for name in re.findall(r'filename="([^"]{1,200})"', body_text) if name]
    return []


def read_request(method, url, headers, body):
    """Everything worth knowing about one request. headers has lower case names."""
    parts = urlsplit(url)
    host, path = parts.hostname or "", unquote(parts.path or "/")
    secrets = Secrets()
    lines = []
    for name, value in headers.items():
        kind = SIGN_IN_HEADERS.get(name) or ("sign-in key" if SECRET_NAME.search(name) else None)
        if kind:
            lines.append(name + ": " + secrets.cut(kind, value, "header"))
    query = []
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        named = SECRET_NAME.search(name) or name.lower() == "key"
        query.append(name + "=" + (secrets.cut("sign-in key", value, "address") if named and len(value) >= 8 else secrets.text(value, "address")))
    text = (body.decode("utf-8", "replace") if isinstance(body, bytes) else body or "").replace(MARK, "")
    data = read_json(text)
    lines_json = [read_json(line) for line in text.splitlines()[:400]] if data is None and text[:1] == "{" else []
    lines_json = [item for item in lines_json if item is not None]
    ask = looks_like_ask(data, path)
    names = file_names(text, headers)
    usage = is_usage_host(host) or bool(USAGE_PATH.search(path))
    if ask:
        kind, label = "ai", "Message to the AI"
    elif usage:
        kind, label = "usage", "Usage report"
    elif names or (method == "PUT" and body):
        kind, label = "file", "File upload"
    elif method == "GET" and ASSET.search(path):
        kind, label = "asset", "Loaded a part of the app"
    else:
        kind, label = "other", "Asked for data" if method == "GET" else "Sent data"
    if data is not None:
        shown = json.dumps(secrets.walk(data), indent=2, ensure_ascii=False)
    elif lines_json:
        shown = "\n".join(json.dumps(secrets.walk(item), ensure_ascii=False) for item in lines_json)
    elif "x-www-form-urlencoded" in headers.get("content-type", ""):
        shown = "\n".join(k + ": " + (secrets.cut("password" if "pass" in k.lower() else "sign-in key", v, "field") if SECRET_NAME.search(k) and v else secrets.text(v, "text")) for k, v in parse_qsl(text))
    elif text and ("\x00" in text[:2000] or text[:2000].count("\ufffd") > 20):
        shown = "Not text, " + format(len(body), ",") + " bytes."
        secrets.text(text[:200000], "text")
    else:
        shown = secrets.text(text, "text")
    typed = []
    if ask:
        apart = Secrets()  # counted once, in the whole message below
        typed = pieces(shorten(apart.text(last_words(data), "text")), apart.found)
    path_text = secrets.text(path, "address")
    full = method + " " + path_text + ("?" + "&".join(query) if query else "") + "\n" + "\n".join(lines) + ("\n\n" + shown if shown else "")
    return {"kind": kind, "label": label, "host": host, "path": path.split("?")[0][:200].replace(MARK, ""), "sent": len(body or b""), "files": names[:20],
            "content": pieces(shorten(full), secrets.found), "secrets": secrets.found,
            "typed": typed,
            "model": data.get("model") if ask and isinstance(data.get("model"), str) else None,
            "tools": tool_names(data.get("tools")) if ask else [], "parts": ask_parts(data) if ask else None,
            "tracking": sorted(tracking_ids(data if data is not None else lines_json, set()))}


def read_answer(headers, body):
    text = (body.decode("utf-8", "replace") if isinstance(body, bytes) else body or "").replace(MARK, "")
    secrets = Secrets()
    items = stream_events(text)
    if not items:
        data = read_json(text)
        items = [item for item in (data if isinstance(data, list) else [data]) if isinstance(item, dict)]
    sent, got = usage_of(items)
    words = answer_text(items)
    model = next((m for item in items for m in (item.get("model"), dig(item, "message", "model"), dig(item, "response", "model"), item.get("modelVersion")) if isinstance(m, str)), None)
    if words:
        shown = secrets.text(words, "text")
    elif len(items) == 1:
        shown = json.dumps(secrets.walk(items[0]), indent=2, ensure_ascii=False)
    elif items:
        shown = "\n".join(json.dumps(secrets.walk(item), ensure_ascii=False) for item in items[:300])
    elif "\x00" in text[:2000] or text[:2000].count("\ufffd") > 20:
        shown = "Not text, " + format(len(body), ",") + " bytes."
    else:
        shown = secrets.text(text, "text")
    return {"tokens_in": sent, "tokens_out": got, "model": model, "words": len(words), "content": pieces(shorten(shown), secrets.found)}


def prices():
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    try:
        return json.loads((base / "prices.json").read_text(encoding="utf-8"))["models"]
    except (OSError, ValueError, KeyError):
        return {}


def cost(table, model, sent, got):
    """Dollars at public list prices, or None for a model not in the list."""
    name = (model or "").split("/")[-1].lower()
    row = table.get(name) or table.get(re.sub(r"[-@](20\d{6}|20\d\d-\d\d-\d\d|latest)$", "", name))
    return None if row is None else (sent * row[0] + got * row[1]) / 1e6
