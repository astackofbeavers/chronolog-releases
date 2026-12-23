import json
import pathlib
import sys
import unittest
import urllib.error
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import check_apk
import virustotal
import write_report

EXPECTED = json.loads((ROOT / "safety/expected.json").read_text())
OWN = "io.chronolog.app.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"
BADGING = f"""\
package: name='io.chronolog.app' versionCode='18' versionName='0.5.0' platformBuildVersionName='16'
minSdkVersion:'24'
permission: name='{OWN}'
uses-permission: name='{OWN}'
"""


def facts(**changes):
    values = {
        **check_apk.read_badging(BADGING),
        "certificates": [EXPECTED["certificate_sha256"]],
        "sha256": "a" * 64,
    }
    return {**values, **changes}


def results(**changes):
    values = {
        "tag": "v0.5.0",
        "checked_on": "2026-12-23",
        "apk": facts(),
        "problems": [],
        "reported_by_developer": None,
    }
    return {**values, **changes}


class CheckApk(unittest.TestCase):
    def problems(self, tag="v0.5.0", published="a" * 64, **changes):
        return check_apk.find_problems(facts(**changes), EXPECTED, tag, published)

    def test_a_good_apk_passes(self):
        self.assertEqual(self.problems(), [])

    def test_each_wrong_fact_is_a_problem(self):
        self.assertEqual(len(self.problems(app_id="other.app")), 1)
        self.assertEqual(len(self.problems(tag="v0.6.0")), 1)
        self.assertEqual(len(self.problems(certificates=["b" * 64])), 1)
        self.assertEqual(len(self.problems(certificates=[])), 1)
        self.assertEqual(len(self.problems(published="b" * 64)), 1)
        self.assertEqual(len(self.problems(published=None)), 1)
        self.assertEqual(len(self.problems(debuggable=True)), 1)

    def test_every_kind_of_permission_line_is_found(self):
        text = BADGING + (
            "uses-permission: name='android.permission.INTERNET'\n"
            "uses-permission-sdk-23: name='android.permission.CAMERA' maxSdkVersion='30'\n"
        )
        found = check_apk.read_badging(text)["permissions"]
        self.assertEqual(found, ["android.permission.CAMERA", "android.permission.INTERNET", OWN])
        self.assertIn("CAMERA, android.permission.INTERNET", self.problems(permissions=found)[0])

    def test_certificates_are_read(self):
        text = f"Signer #1 certificate DN: CN=ChronoLog\nSigner #1 certificate SHA-256 digest: {'c' * 64}\n"
        self.assertEqual(check_apk.read_certificates(text), ["c" * 64])


class VirusTotal(unittest.TestCase):
    def test_a_known_file_is_not_uploaded(self):
        answer = {"attributes": {"last_analysis_stats": {"undetected": 60, "malicious": 1}}}
        with mock.patch.object(virustotal, "get", return_value=answer), \
                mock.patch.object(virustotal, "upload") as upload:
            result = virustotal.scan("a.apk", "a" * 64, "key")
        self.assertEqual(result, {"status": "done", "flagged": 1, "engines": 61})
        upload.assert_not_called()

    def test_a_new_file_is_uploaded_and_waited_for(self):
        missing = urllib.error.HTTPError("", 404, "", {}, None)
        waiting = {"attributes": {"status": "queued", "stats": {}}}
        done = {"attributes": {"status": "completed", "stats": {"undetected": 58, "harmless": 2}}}
        with mock.patch.object(virustotal, "get", side_effect=[missing, waiting, done]), \
                mock.patch.object(virustotal, "upload", return_value="id"):
            result = virustotal.scan("a.apk", "a" * 64, "key", wait=lambda _: None)
        self.assertEqual(result, {"status": "done", "flagged": 0, "engines": 60})

    def test_no_engines_is_not_a_clean_result(self):
        self.assertIsNone(virustotal.summarize({"undetected": 0, "failure": 3}))


class Report(unittest.TestCase):
    def test_nothing_is_claimed_without_a_result(self):
        text = write_report.write(results())
        self.assertIn("hasn't been scanned yet", text)
        self.assertEqual(text.count("Not reported for this version."), 2)
        self.assertNotIn("*Reported by", text)
        self.assertIn("no permission to use the internet", text)

    def test_a_new_permission_changes_the_answers(self):
        apk = facts(permissions=["android.permission.INTERNET", "android.permission.ACCESS_FINE_LOCATION"])
        text = write_report.write(results(apk=apk))
        self.assertIn("Yes, it has permission to use the internet.", text)
        self.assertIn("It can ask for your location.", text)
        self.assertIn("Pode pedir acesso a: a sua localização.", text)
        self.assertNotIn("Not by itself", text)

    def test_flags_are_shown(self):
        text = write_report.write(results(virustotal={"status": "done", "flagged": 2, "engines": 65}))
        self.assertIn("2 of 65 engines flagged it", text)

    def test_the_developer_part_is_shown_and_cleaned(self):
        info = {
            "tests_passed": 316,
            "libraries": [{"name": "drift", "version": "2.1.0+1"}, {"name": "x|<b>", "version": "1"}],
            "accepted_flaws": [{"id": "GHSA-1", "reason": "Not used"}],
        }
        text = write_report.write(results(reported_by_developer=info))
        self.assertIn("316 automatic tests passed. *Reported by the developer.*", text)
        self.assertIn("| drift | 2.1.0+1 |", text)
        self.assertIn("| xb | 1 |", text)
        self.assertIn("- GHSA-1: Not used", text)


if __name__ == "__main__":
    unittest.main()
