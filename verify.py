"""Offline structural checks for the WorkSOC portfolio edition."""
import base64
from collections import Counter
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent
ACTIONS = {"new session", "unrecognized process", "owner confirms",
           "owner denies", "approved change", "external transfer"}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.policy = ""
        self.ids = set()
        self.choices = set()

    def handle_starttag(self, tag, attrs):
        require(tag not in {"iframe", "object", "embed", "form", "link", "base"}, "Unexpected element")
        for key, value in attrs:
            require(key not in {"src", "href", "srcset", "action"} and not key.startswith("on"),
                    "External resource or inline handler")
            if key == "id":
                require(value not in self.ids, "Duplicate ID")
                self.ids.add(value)
            if key == "data-call":
                self.choices.add(value)
        props = dict(attrs)
        if props.get("http-equiv") == "Content-Security-Policy":
            self.policy = props["content"]


def verify(html):
    page = Page()
    page.feed(html)
    scripts = re.findall(r"<script>(.*?)</script>", html, re.S)
    require(len(scripts) == 1, "Expected one embedded script")
    script = scripts[0]
    digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    require(page.policy == f"default-src 'none'; script-src 'sha256-{digest}'; "
            "style-src 'unsafe-inline'; connect-src 'none'; base-uri 'none'; form-action 'none'",
            "Unexpected content policy or modified script")
    require(not re.search(r"\b(fetch|WebSocket|XMLHttpRequest|localStorage|sessionStorage|"
                          r"indexedDB|sendBeacon|eval|innerHTML|cookie)\b", script), "Unexpected API")
    require({"queue", "picker", "answer", "timeline", "reset", "next"} <= page.ids, "Missing controls")
    raw = script.split("const cases = ", 1)[1].split(";\nconst get=", 1)[0]
    cases = json.loads(raw)
    counts = Counter()
    titles = set()
    for title, reason, followup, decision, events in cases:
        require(title not in titles and title and reason and followup, "Invalid explanation")
        titles.add(title)
        counts[decision] += 1
        require(events[0] == [0, "Primary", "new session"], "Invalid session start")
        previous = -1
        for seconds, device, action in events:
            require(type(seconds) is int and previous < seconds <= 600, "Invalid time")
            require(device in {"Primary", "Peer"} and action in ACTIONS, "Unexpected event")
            previous = seconds
    require(counts == {"review": 9, "contain": 4, "clear": 3}, "Unexpected decision totals")
    require(page.choices == set(counts), "Missing response controls")
    return len(cases)


if __name__ == "__main__":
    print("Verified", verify((ROOT / "index.html").read_text(encoding="utf-8")), "synthetic cases")
