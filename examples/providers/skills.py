"""Read only the approved files. Never import a skill or execute its contents."""

from loop_provider import action, read_source


@action("skills.search", "loop.skills.search@1")
def search(item, policy):
    needle = item["query"].casefold()
    return {
        "matches": [
            {"name": name}
            for name in sorted(policy["sources"])
            if needle in name.casefold()
        ][:10]
    }


@action("skills.read", "loop.skills.read@1")
def read(item, policy):
    name = item["name"]
    return {"name": name, "content": read_source(policy, name, 8192)}
