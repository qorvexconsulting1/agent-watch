"""WhatsApp alerts when a watch raises a flag.

Two ways to reach a personal WhatsApp number, both set up by the user:
  callmebot  a free third party relay for personal use, one key
  meta       the official WhatsApp Cloud API, a phone number id and a token

The alert leaves this computer, so it carries only the watched name, the
kinds of flags, how many, and the time. It never carries file names,
folders or addresses. Off until the user saves settings.
"""

import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter

META_URL = "https://graph.facebook.com/v26.0/"
CALLMEBOT_URL = "https://api.callmebot.com/whatsapp.php?"
MIN_GAP_SECONDS = 60


def clean_settings(raw):
    """Check settings from the page. Returns (settings, error)."""
    provider = raw.get("provider")
    phone = re.sub(r"[^\d]", "", str(raw.get("phone") or ""))
    key = str(raw.get("key") or "").strip()
    sender = str(raw.get("sender") or "").strip()
    if provider not in ("callmebot", "meta"):
        return None, "Pick a WhatsApp service."
    if not 8 <= len(phone) <= 15:
        return None, "Type your number with its country code, for example +1 416 555 0100."
    if not key:
        return None, "Paste the key or token."
    if provider == "meta" and not sender.isdigit():
        return None, "Paste the Phone number ID from Meta. It is digits only."
    return {"provider": provider, "phone": phone, "key": key, "sender": sender}, None


def build_request(settings, text):
    if settings["provider"] == "callmebot":
        query = urllib.parse.urlencode({"phone": "+" + settings["phone"], "text": text, "apikey": settings["key"]})
        return urllib.request.Request(CALLMEBOT_URL + query)
    body = {"messaging_product": "whatsapp", "to": settings["phone"], "type": "text", "text": {"body": text}}
    return urllib.request.Request(
        META_URL + settings["sender"] + "/messages", json.dumps(body).encode(),
        {"Authorization": "Bearer " + settings["key"], "Content-Type": "application/json"})


def send(settings, text):
    """Send one message. Returns (ok, plain message). Never repeats the key."""
    try:
        with urllib.request.urlopen(build_request(settings, text), timeout=20) as reply:
            answer = reply.read(4000).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        detail = ""
        try:
            detail = json.loads(error.read(4000))["error"]["message"]
        except (ValueError, KeyError, TypeError, OSError):
            pass
        return False, ("WhatsApp refused the message (" + str(error.code) + "). " + detail).strip().replace(settings["key"], "[key]")
    except OSError:
        return False, "Could not reach the WhatsApp service. Check the internet connection."
    if settings["provider"] == "callmebot" and re.search(r"invalid|error|not (allowed|activated)", answer, re.I):
        return False, "CallMeBot did not accept the message. Check the number and the key."
    return True, "Sent. Check WhatsApp on your phone."


def alert_text(target, kinds, when):
    total = sum(kinds.values())
    parts = ", ".join(kind.replace("_", " ") + (" x" + str(n) if n > 1 else "") for kind, n in kinds.items())
    return ("Agent Watch: " + target + " raised " + str(total) + (" flag" if total == 1 else " flags")
            + " by " + when + ". " + parts + ". Open Agent Watch on your computer for the details.")


class Alerter:
    """Sends the first flag at once, then groups the rest, one message a minute."""

    def __init__(self, path, sender=send, gap=MIN_GAP_SECONDS):
        self.path = path
        self.sender = sender
        self.gap = gap
        self.lock = threading.Lock()
        self.pending = Counter()
        self.target = ""
        self.last_sent = 0.0
        self.timer = None
        self.last_result = ""

    def load(self):
        try:
            return clean_settings(json.loads(self.path.read_text(encoding="utf-8")))[0]
        except (OSError, ValueError, AttributeError):
            return None

    def save(self, raw):
        settings, error = clean_settings(raw)
        if error:
            return False, error
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            json.dump(settings, out)
        return True, "Saved on this computer. Alerts are on."

    def remove(self):
        self.path.unlink(missing_ok=True)

    def status(self):
        settings = self.load()
        if not settings:
            return {"on": False}
        return {"on": True, "provider": settings["provider"], "phone_end": settings["phone"][-4:], "last_result": self.last_result}

    def test(self):
        settings = self.load()
        if not settings:
            return False, "Save your WhatsApp settings first."
        return self.sender(settings, "Agent Watch test. Alerts reach this phone.")

    def flag(self, target, kind):
        if not self.path.is_file():
            return
        with self.lock:
            self.target = target
            self.pending[kind] += 1
            if self.timer is None:
                wait = max(1.0 if self.gap else 0.0, self.last_sent + self.gap - time.time())
                self.timer = threading.Timer(wait, self.flush)
                self.timer.daemon = True
                self.timer.start()

    def flush(self):
        with self.lock:
            kinds, self.pending = self.pending, Counter()
            target = self.target
            self.last_sent = time.time()
            self.timer = None
        settings = self.load()
        if settings and kinds:
            _ok, self.last_result = self.sender(settings, alert_text(target, kinds, time.strftime("%H:%M")))
