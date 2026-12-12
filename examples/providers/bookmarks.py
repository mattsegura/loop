"""Search one selected Chromium bookmark file, without launching a browser."""

import json
from urllib.parse import urlsplit
from loop_provider import action, read_source


@action("bookmarks.search", "loop.bookmarks.search@1")
def search(item, policy):
    query = item["query"].casefold()
    roots = json.loads(read_source(policy, "bookmarks", 8 * 1024 * 1024))["roots"]
    matches = []
    stack = list(roots.values())
    while stack and len(matches) < 10:
        entry = stack.pop()
        stack.extend(entry.get("children", []))
        if entry.get("type") != "url":
            continue
        try:
            url = urlsplit(entry["url"])
            if url.scheme != "https" or not url.hostname or url.username is not None:
                continue
            host = url.hostname.encode("idna").decode("ascii")
            if not all(c.isalnum() or c in ".-" for c in host):
                continue
            port = url.port
        except (ValueError, UnicodeError):
            continue
        origin = "https://" + host + (f":{port}" if port and port != 443 else "")
        title = entry.get("name", "").strip()[:160] or host[:160]
        # Never match or return URL paths, fragments, query strings or userinfo.
        if query in title.casefold() or query in origin.casefold():
            matches.append({"title": title, "origin": origin})
    return {"matches": matches}
