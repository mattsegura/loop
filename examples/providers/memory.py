"""One explicit, shared notebook per private data directory."""

from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3
from loop_provider import Rejected, action


@contextmanager
def notebook(policy, *, write=False):
    if not policy["data"]:
        raise Rejected("unavailable")
    path = Path(policy["data"]) / "notebook.sqlite"
    # A query on a fresh provider returns an empty notebook without creating it.
    database = (
        path if write else (path.as_uri() + "?mode=ro" if path.exists() else ":memory:")
    )
    with closing(sqlite3.connect(database, timeout=4, uri=not write)) as db, db:
        if write or database == ":memory:":
            db.execute(
                "CREATE TABLE IF NOT EXISTS notes (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
            )
        yield db


@action("memory.store", "loop.memory.store@1")
def store(item, policy):
    with notebook(policy, write=True) as db:
        db.execute(
            "INSERT OR REPLACE INTO notes VALUES (?,?)", (item["key"], item["text"])
        )
    return {"key": item["key"]}


@action("memory.recall", "loop.memory.recall@1")
def recall(item, policy):
    with notebook(policy) as db:
        row = db.execute(
            "SELECT value FROM notes WHERE key=?", (item["key"],)
        ).fetchone()
    if row is None:
        raise Rejected("not_found")
    return {"key": item["key"], "text": row[0]}


@action("memory.search", "loop.memory.search@1")
def search(item, policy):
    query = item["query"].casefold()
    matches = []
    with notebook(policy) as db:
        for key, text in db.execute("SELECT key,value FROM notes ORDER BY key"):
            if query in key.casefold() or query in text.casefold():
                matches.append({"key": key, "text": text})
                if len(matches) == 10:
                    break
    return {"matches": matches}


@action("memory.forget", "loop.memory.forget@1")
def forget(item, policy):
    with notebook(policy, write=True) as db:
        count = db.execute("DELETE FROM notes WHERE key=?", (item["key"],)).rowcount
    return {"removed": count == 1}
