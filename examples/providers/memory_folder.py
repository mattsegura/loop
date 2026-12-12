"""Map a fixed list of UTF-8 notes to the two read-only memory contracts."""

from loop_provider import Rejected, action, read_source

# A note is one or more consecutive memory records. The file name is the
# first key. Additional keys end in #2, #3, etc. Labels never contain '#'.
CHUNK = 512


def records(policy, name):
    text = read_source(policy, name, 8192)
    for start in range(0, len(text), CHUNK):
        key = name if start == 0 else f"{name}#{start // CHUNK + 1}"
        yield {"key": key, "text": text[start : start + CHUNK]}


@action("memory.recall", "loop.memory.recall@1")
def recall(item, policy):
    key = item["key"]
    for record in records(policy, key.partition("#")[0]):
        if record["key"] == key:
            return record
    raise Rejected("not_found")


@action("memory.search", "loop.memory.search@1")
def search(item, policy):
    needle = item["query"].casefold()
    matches = [
        record
        for name in policy["sources"]
        for record in records(policy, name)
        if needle in record["key"].casefold() or needle in record["text"].casefold()
    ]
    return {"matches": sorted(matches, key=lambda r: r["key"])[:10]}
