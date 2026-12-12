import unittest
from unittest.mock import patch

import inventory


class Inventory(unittest.TestCase):
    def test_same_names_preserve_authority(self):
        rows = inventory.catalog(
            {
                "loop-core": {"targets": [{"target": "studio"}]},
                "loop-cloud": {"connections": [{"name": "studio", "id": "two"}]},
            }
        )
        self.assertEqual({row["source"] for row in rows}, {"loop-core", "loop-cloud"})
        self.assertEqual(len(rows), 2)

    def test_scoped_core(self):
        with patch.object(
            inventory,
            "read_command",
            return_value={
                "ok": True,
                "scope": {},
                "targets": [{"target": "local/a", "kind": "cmd"}],
                "machines": [{"name": "local", "online": True}],
            },
        ) as read:
            self.assertTrue(inventory.core("test")["scoped"])
            read.assert_called_once_with("loop", "--dir", "test", "--json", "map")

    def test_cloud_metadata_only(self):
        result = inventory.cloud(
            {
                "total": 2,
                "connections": [
                    {
                        "id": "test",
                        "toolCount": 12,
                        "tools": ["ignored"],
                        "other": "ignored",
                    }
                ],
            }
        )
        self.assertEqual(result["connections"], [{"id": "test", "toolCount": 12}])
        self.assertEqual(result["total"], 2)

    def test_missing_is_not_empty(self):
        self.assertEqual(
            inventory.collect(lambda: inventory.cloud({})), {"status": "unavailable"}
        )
        self.assertEqual(inventory.cloud({"connections": []})["status"], "available")

    def test_cloud_pagination_preserves_earlier_results(self):
        first = {"total": 2, "connections": [{"id": "one"}]}
        last = {"total": 2, "connections": [{"id": "two"}]}
        with patch.object(inventory, "read_command", side_effect=[first, last]):
            self.assertEqual(len(inventory.cloud_cli()["connections"]), 2)
        for failure in (OSError(), first):
            with patch.object(inventory, "read_command", side_effect=[first, failure]):
                result = inventory.cloud_cli()
                self.assertEqual(result["status"], "partial")
                self.assertEqual(result["connections"], [{"id": "one"}])


if __name__ == "__main__":
    unittest.main()
