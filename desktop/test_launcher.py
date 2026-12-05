"""Headless validation of the desktop launcher command boundary."""
import pathlib
import tempfile
import unittest
from launcher import command

class LauncherTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = pathlib.Path(self.tmp.name)
        binary = root / "fluxbyte.exe"
        binary.touch()
        manifest = root / "signed manifest.json"
        manifest.touch()
        self.values = dict(binary=str(binary), manifest=str(manifest),
            signature="ab"*64, key="cd"*32, package="test; no shell",
            version="1", cache=str(root), budget="100", origins="https://example.invalid/chunks/")
    def test_arguments_are_separate(self):
        args = command(self.values, "startup")
        self.assertEqual(args[1], "startup")
        self.assertEqual(args[5], "test; no shell")
        self.assertEqual(args[-1], self.values["origins"])
    def test_rejects_insecure_inputs(self):
        for name, value in (("signature", "z"*128), ("key", "0"), ("budget", "-1"),
                            ("version", str(2**64)), ("origins", "http://example.invalid/"),
                            ("binary", "fluxbyte.exe"), ("package", "")):
            with self.subTest(name=name), self.assertRaises(ValueError):
                command(dict(self.values, **{name: value}), "all")
    def test_rejects_other_commands(self):
        with self.assertRaises(ValueError):
            command(self.values, "exec")

if __name__ == "__main__":
    unittest.main()
