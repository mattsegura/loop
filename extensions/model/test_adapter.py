"""Run with python3 -I -S extensions/model/test_adapter.py (no model required)."""

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "offline", Path(__file__).with_name("adapter.py")
)
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)


def limits():
    return dict(
        package="model", action="complete", binding=None, maxRemaining=1, lastExpiry=100
    )


class ModelTests(unittest.TestCase):
    def test_limits(self):
        app.validate_prompt(b"x" * 4096)
        for bad in (b"", b"  ", b"x" * 4097, b"a\0b", b"\xff"):
            with self.assertRaises(ValueError):
                app.validate_prompt(bad)
        app.validate_output(b"line\n")
        for bad in (b"\x1b", b"\xff", b"x" * 16385):
            with self.assertRaises(ValueError):
                app.validate_output(bad)

    def test_provider(self):
        app.check_provider(limits(), 0)
        for key, value in (
            ("maxRemaining", None),
            ("maxRemaining", 200),
            ("lastExpiry", None),
            ("lastExpiry", 86401),
            ("binding", 100),
            ("action", "other"),
            ("package", "other"),
        ):
            with self.assertRaises((ValueError, TypeError)):
                app.check_provider({**limits(), key: value}, 0)

    def test_bound_provider_requires_explicit_opt_in_and_live_owner_bind(self):
        doc = dict(limits(), action="model.complete", binding=120)
        app.check_provider(doc, 30, bound=True)
        with self.assertRaises(ValueError):
            app.check_provider(doc, 30)
        with self.assertRaises(ValueError):
            app.check_provider(doc, 120, bound=True)

    def test_setup_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as base:
            directory = Path(base)
            model = directory / "test.gguf"
            model.write_bytes(b"GGUF fake")
            policy = dict(
                sources={"model": str(model)},
                worker=dict(binary=__file__, libraries=[], dailyAttempts=100),
                isolation="sandbox",
                bound=False,
                fingerprint=app.fingerprint(model, {"BIN": Path(__file__)}),
            )
            (directory / "authority.json").write_text(json.dumps(policy))
            with (
                patch.object(app, "BASE", directory),
                patch.dict(
                    app.os.environ, LOOP_SINGLE_ACTION_LIMITS=json.dumps(limits())
                ),
                patch.object(app, "complete", return_value=b"ok") as generate,
            ):
                self.assertEqual(app.serve(b"hello"), b"ok")
                model.write_bytes(b"GGUF different")
                with self.assertRaises(ValueError):
                    app.serve(b"hello")
                self.assertEqual(generate.call_count, 1)


if __name__ == "__main__":
    unittest.main()
