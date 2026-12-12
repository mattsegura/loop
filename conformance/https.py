"""Exercise real TLS with short-lived, test-only trust and no external listener."""

from contextlib import ExitStack
import http.client
import json
from pathlib import Path
import runpy
import ssl
import subprocess
import sys
from urllib.parse import urlsplit

fixtures = runpy.run_path(str(Path(__file__).with_name("console.py")))
Pair, Session = fixtures["Pair"], fixtures["Session"]
Remote = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "sdk/python/loop_remote.py")
)["Remote"]


def main(binary):
    with ExitStack() as stack:
        pair = Pair(stack, binary)
        pair.pair("fixture")
        cli = pair.cli
        studio = cli("studio", "status")["endpointId"]
        alex = cli("alex", "status")["endpointId"]
        cli("studio", "requests", "receive", alex, "on")
        cli(
            "studio",
            "expose",
            "cmd",
            "fixture.echo",
            "--manual",
            "--no-args",
            "--",
            "/bin/cat",
        )
        cli("studio", "requests", "publish", alex, "fixture.echo")
        cert, key = pair.root / "test.crt", pair.root / "test.key"
        config = pair.root / "test.cnf"
        config.write_text(
            "[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=ext\n"
            "[dn]\nCN=localhost\n[ext]\nsubjectAltName=IP:127.0.0.1\n"
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\n"
        )
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-keyout",
                key,
                "-out",
                cert,
                "-config",
                config,
            ],
            check=True,
            cwd=pair.root,
            env=pair.env,
            timeout=10,
            capture_output=True,
        )
        flags = ["--cert", str(cert), "--key", str(key)]
        trust = ssl.create_default_context(cafile=str(cert))

        def open_session(node, *args):
            view = Session(pair, node, *args, *flags)
            assert (
                urlsplit(view.url).scheme == "https"
            ), "Supplying a certificate still started plaintext HTTP"
            return view

        def call(
            view, op="snapshot", *, expected=200, origin=None, context=trust, **body
        ):
            conn = http.client.HTTPSConnection(
                "127.0.0.1", view.port, context=context, timeout=12
            )
            try:
                conn.request(
                    "POST",
                    "/api",
                    json.dumps(dict(op=op, **body)),
                    {
                        "Authorization": "Bearer " + view.token,
                        "Origin": origin or "https://127.0.0.1:" + str(view.port),
                        "Content-Type": "application/json",
                    },
                )
                res = conn.getresponse()
                assert res.status == expected, (op, res.status)
                return json.loads(res.read())
            finally:
                conn.close()

        view = open_session("studio", "--display")
        assert call(view)["mode"] == "display"
        call(view, origin="http://127.0.0.1:" + str(view.port), expected=403)
        call(view, "outbox", expected=400)
        try:
            call(view, context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
        except ssl.SSLCertVerificationError:
            pass
        else:
            raise AssertionError("Untrusted certificate unexpectedly accepted")
        for args in (flags[:2], flags[2:]):
            bad = subprocess.run(
                [binary, "--dir", pair.root / "studio", "web", "--display", *args],
                capture_output=True,
                cwd=pair.root,
                env=pair.env,
                timeout=5,
            )
            assert bad.returncode and not bad.stdout
        print(
            "PASS encrypted loopback, certificate trust, incomplete TLS configuration and HTTPS origins"
        )
        guest = open_session("alex", "--questions", studio)
        native = Remote(guest.url, trusted_ca=str(cert))
        assert native.snapshot()["mode"] == "questions"
        test_id = "a" * 32
        assert native.ask_person(test_id, "Can I reschedule?")["status"] == "waiting"
        assert native.cancel_person(test_id)["status"] == "cancelled"
        assert native.person_status(test_id)["status"] == "cancelled"
        print("PASS independent Python HTTPS client and guest cancellation")
        person = dict(peer=studio, id="b" * 32)
        assert (
            call(guest, "ask-person", **person, text="A synthetic question")["status"]
            == "waiting"
        )
        ticket = next(
            r["ticket"]
            for r in cli("studio", "requests", "inbox")["requests"]
            if r["person"] and r["status"] == "waiting"
        )
        cli("studio", "requests", "reply", ticket, "--stdin", stdin="A test answer")
        assert call(guest, "person-status", **person)["result"] == "A test answer"
        reviewer = open_session("studio", "--review", alex + "/fixture.echo")
        sender = open_session("alex", "--companion", studio + "/fixture.echo")
        assert not call(reviewer)["requests"]
        assert len(call(sender)["offers"]) == 1
        call(reviewer, "reply", ticket=ticket, text="Cannot edit", expected=400)
        print(
            "PASS HTTPS guest reply, restricted review, companion discovery and display"
        )


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
