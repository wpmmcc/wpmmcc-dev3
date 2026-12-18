import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch


portal = runpy.run_path(str(Path(__file__).with_name("run-web-portal-browser-e2e.py")))
remove_profile = portal["PortalBrowserE2E"]._remove_installer_profile


class InstallerCleanupTest(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.profile = Path(tmp) / "installer-profile"
        self.profile.mkdir()
        self.enterContext(patch.dict(portal["ATTESTATION"], stop_fixture_owner=lambda _: None))

    def test_file_disappears_between_enumeration_and_unlink(self):
        name = "control.sqlite-wal"
        (self.profile / name).touch()
        (self.profile / "unrelated-fixture-file").touch()
        unlink = os.unlink
        removed = False

        def unlink_during_shutdown(path, *args, **kwargs):
            nonlocal removed
            if Path(path).name == name and not removed:
                unlink(path, *args, **kwargs)
                removed = True
            return unlink(path, *args, **kwargs)

        with patch.object(os, "unlink", unlink_during_shutdown):
            remove_profile(self.profile)
        self.assertTrue(removed)
        self.assertFalse(self.profile.exists())

    def test_missing_profile_is_not_a_success(self):
        self.profile.rmdir()
        with self.assertRaises(FileNotFoundError):
            remove_profile(self.profile)

    def test_other_unlink_errors_still_fail(self):
        (self.profile / "fixture-file").touch()
        with patch.object(os, "unlink", side_effect=PermissionError("cannot remove fixture file")):
            with self.assertRaises(PermissionError):
                remove_profile(self.profile)
        self.assertTrue((self.profile / "fixture-file").exists())


if __name__ == "__main__":
    unittest.main()
