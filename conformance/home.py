"""Disposable, no-relay Loop devices. A name carries no authority."""

from contextlib import ExitStack
from pathlib import Path
import json
import runpy
import sys
import time

Pair = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "examples/proofs/check.py")
)["Pair"]


def eventually(check):
    until = time.monotonic() + 15
    while not check():
        assert time.monotonic() < until, "Timed out waiting for membership"
        time.sleep(0.1)


def offline(binary):
    """An offline root can recover a lost owner without its signing key."""
    with ExitStack() as stack, ExitStack() as running:
        pair = Pair(stack, binary)
        cli = pair.cli
        root = cli("cold", "owner", "init")["root"]
        nodes = ("first", "second", "third")
        keys = {n: cli(n, "owner", "device")["device"] for n in nodes}

        def start(n, cert):
            cli(n, "owner", "install", root, stdin=json.dumps(cert))
            cli(n, "up", "--name", n, "--no-relay")
            running.callback(cli, n, "down")

        def identity(n):
            return cli(n, "home")["identity"]

        cert = cli("cold", "owner", "issue", "3600", *keys.values())
        for n in nodes:
            start(n, cert)
        cli("first", "network", "create", "--manual")
        for n in nodes[1:]:
            ticket = cli("first", "network", "invite", n)["ticket"]
            cli(n, "network", "join", ticket, "--no-relay")
        initial = identity("first")["id"]
        eventually(lambda: len(cli("second", "network", "status")["members"]) == 3)
        cli("first", "network", "transfer", "second")
        for n in nodes:
            eventually(lambda: identity(n)["networkOwner"] == keys["second"])
            assert identity(n)["id"] == initial
        cli("third", "home", "--name", "Workshop")
        running.close()
        recovery = cli(
            "cold", "owner", "recover", "3600", keys["second"], keys["third"]
        )
        for n in ("third", "first"):
            start(n, recovery)
        for n in ("third", "first"):
            eventually(
                lambda: cli(n, "network", "status")["owner"]
                == "dev_" + keys["third"][:16]
            )
            assert identity(n)["id"] == initial
            assert identity(n)["networkOwner"] == keys["third"]
        assert identity("third")["name"] == "Workshop"
        print("PASS offline recovery after signed transfer keeps ID and local name")


def lifecycle(binary):
    """Move between two groups and return to the original standalone identity."""
    with ExitStack() as stack:
        pair = Pair(stack, binary)
        cli = pair.cli
        for node in ("studio", "alex", "guest", "second"):
            cli(node, "up", "--name", node, "--no-relay")
            stack.callback(cli, node, "down")

        def home(n, *args, **kw):
            return cli(n, "home", *args, **kw)

        def identity(n):
            return home(n)["identity"]

        def invitation(n, who, *flags):
            return cli(n, "network", "invite", who, *flags)["ticket"]

        solo = identity("alex")
        # Synthetic state from the original single-name development build.
        legacy = pair.root / "alex" / "home.json"
        legacy.write_text(
            json.dumps({"id": solo["id"], "name": "My private device", "updated": 1})
        )
        solo = identity("alex")
        assert solo["name"] == "My private device"
        guest = home("guest", "--name", "Guest display")["identity"]
        for owner in ("studio", "second"):
            cli(owner, "network", "create", "--manual")
        cli("alex", "network", "join", invitation("studio", "alex"), "--no-relay")
        first = identity("studio")["id"]
        assert identity("alex")["id"] == first
        cli(
            "guest",
            "network",
            "join",
            invitation("studio", "guest", "--directory"),
            "--no-relay",
        )
        assert identity("guest") == guest
        guest_view = home("guest")
        assert len(guest_view["devices"]) == 1
        assert len(guest_view["people"]) == 2
        home("guest", "--export", deny=True)
        signed = pair.root / "profile.json"
        signed.write_text(json.dumps(home("studio", "--export")))
        home("guest", "--import", str(signed), deny=True)
        second_ticket = invitation("second", "alex")
        cli("alex", "network", "join", second_ticket, "--no-relay", deny=True)
        assert identity("alex")["id"] == first
        home("alex", "--name", "Shared display")
        home("alex", "--name", "bad\nlabel", deny=True)
        home("alex", "--name", "x" * 65, deny=True)
        home("alex", "--name", "   ", deny=True)
        assert identity("alex")["name"] == "Shared display"

        endpoint = solo["deviceEndpoint"]
        for alias in ("ALEx", "spare alias"):
            cli("studio", "contacts", "add", alias, endpoint)
        cli("studio", "contacts", "add", "Alex", guest["deviceEndpoint"], deny=True)
        contacts = [
            d for d in home("studio")["devices"] if d.get("endpointId") == endpoint
        ]
        assert len(contacts) == 1 and contacts[0]["contacts"] == ["alex", "spare alias"]
        cli("studio", "contacts", "remove", "ALEX")
        cli("studio", "expose", "cmd", "echo", "--no-args", "--", "/bin/cat")
        cli("studio", "allow", "alex", "--only", "echo", "--max-uses", "1")
        assert home("studio")["outgoing"][0]["limits"]["echo"]["remaining"] == 1
        cli("alex", "run", "studio/echo", stdin="example")
        assert not home("studio")["outgoing"]
        cli("studio", "allow", "alex", "--only", "echo", "--max-uses", "2")

        cli("alex", "network", "leave")
        assert identity("alex") == solo
        eventually(lambda: len(cli("studio", "network", "status")["members"]) == 2)
        standalone = home("studio")
        # Voluntary leave preserves independently issued grants.
        assert any(
            p["endpointId"] == endpoint and p["contacts"] == ["spare alias"]
            for p in standalone["people"]
        )
        assert standalone["outgoing"][0]["endpointId"] == endpoint
        cli("studio", "revoke", "alex")
        revoked = home("studio")
        assert not revoked["outgoing"] and endpoint not in json.dumps(revoked)
        assert not cli("studio", "contacts")["contacts"][0]["paired"]

        cli("alex", "network", "join", second_ticket, "--no-relay")
        assert identity("alex")["id"] == identity("second")["id"] != first
        assert identity("alex")["name"] == "My Loop"
        home("alex", "--import", str(signed), deny=True)
        home("alex", "--name", "Another name")
        cli("second", "network", "remove", "alex")
        eventually(lambda: identity("alex")["source"] == "device")
        assert identity("alex") == solo
        print(
            "PASS independent names, directory guests, one active network, aliases, leave and revoke"
        )


def main(binary):
    with ExitStack() as stack:
        pair = Pair(stack, binary)
        pair.pair("fixture")
        cli = pair.cli

        def home(node, *args, **kw):
            return cli(node, "home", *args, **kw)

        studio = home("studio", "--name", "Studio Loop")
        alex = home("alex")
        identity = studio["identity"]
        assert identity["id"] == alex["identity"]["id"]
        assert identity["source"] == "network"
        assert identity["deviceEndpoint"] != alex["identity"]["deviceEndpoint"]
        assert len(studio["devices"]) == len(alex["devices"]) == 2
        assert alex["identity"]["name"] == "My Loop"
        assert home("studio")["identity"]["name"] == "Studio Loop"

        cli("studio", "expose", "cmd", "fixture.echo", "--no-args", "--", "/bin/cat")
        pair.grant("fixture.echo", 2)
        shared = home("studio")["outgoing"]
        assert any("fixture.echo" in entry["targets"] for entry in shared)
        assert any(
            t["target"] == "studio/fixture.echo" for t in home("alex")["incoming"]
        )
        home("alex", "--export", deny=True)
        document = home("studio", "--export")
        assert set(document) == {"profile", "signature"}
        assert set(document["profile"]) == {
            "id",
            "name",
            "networkOwner",
            "networkRevision",
            "issuedMicros",
        }

        path = pair.root / "signed.json"

        def load(doc, **kw):
            path.write_text(json.dumps(doc))
            return home("alex", "--import", str(path), **kw)

        forged = json.loads(json.dumps(document))
        forged["profile"]["name"] = "Forged"
        load(forged, deny=True)
        assert home("alex")["identity"]["name"] == "My Loop"
        assert load(document)["identity"]["name"] == "Studio Loop"
        load(document, deny=True)
        assert home("studio")["outgoing"] == shared
        assert home("alex")["outgoing"] == alex["outgoing"]

        scope = pair.root / ".loop.json"
        scope.write_text(json.dumps({"allow": ["local/nothing"]}))
        try:
            restricted = home("studio")
            assert restricted["restricted"] and restricted["identity"] is None
            assert not any(
                restricted[field] for field in ("resources", "incoming", "outgoing")
            )
            assert identity["deviceEndpoint"] not in json.dumps(restricted)
            home("studio", "--export", deny=True)
            home("studio", "--name", "Spoofed", deny=True)
            load(document, deny=True)
            # A denial by a different alias still wins.
            scope.write_text(json.dumps({"allow": ["studio/fixture.echo"]}))
            visible = home("alex")
            assert [t["target"] for t in visible["incoming"]] == ["studio/fixture.echo"]
            assert all(
                "endpointId" not in d and "contacts" not in d
                for d in visible["devices"]
            )
            scope.write_text(
                json.dumps(
                    {
                        "allow": ["studio/fixture.echo"],
                        "deny": [
                            "dev_" + identity["deviceEndpoint"][:16] + "/fixture.echo"
                        ],
                    }
                )
            )
            denied = home("alex")
            assert not denied["incoming"] and not denied["devices"]
        finally:
            scope.unlink()

        old = home("studio", "--export")
        cli("studio", "network", "transfer", "alex")
        for _ in range(60):
            current = home("alex")["identity"]
            if current["networkOwner"] == current["deviceEndpoint"]:
                break
            time.sleep(0.1)
        assert current["networkOwner"] == current["deviceEndpoint"]
        assert current["id"] == identity["id"]
        load(old, deny=True)
        home("studio", "--export", deny=True)
        assert home("alex", "--export")["profile"]["id"] == identity["id"]
        print(
            "PASS stable Loop ID, signed name, no grants, scoped view and owner transfer"
        )


if __name__ == "__main__":
    executable = Path(sys.argv[1]).resolve()
    main(executable)
    lifecycle(executable)
    offline(executable)
