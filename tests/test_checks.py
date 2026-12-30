import json
import pathlib
import sys
import unittest
import urllib.error
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import alert
import check_apk
import library_flaws
import license_texts
import licenses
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


NOON = 1798027200  # 2026-12-23, 12:00 UTC


def engines(**categories):
    """engines(undetected=2) -> two engines that found nothing, as VirusTotal reports them."""
    return {
        f"{category}-{number}": {"category": category.replace("_", "-")}
        for category, amount in categories.items()
        for number in range(amount)
    }


FINISHED = {"last_analysis_date": NOON, "last_analysis_results": engines(undetected=60, malicious=1)}


def numbers(result):
    return result["engines"], result["flagged"], result["scanned_on"]


class VirusTotal(unittest.TestCase):
    def test_a_known_file_is_not_uploaded(self):
        answer = {"attributes": FINISHED}
        with mock.patch.object(virustotal, "get", return_value=answer), \
                mock.patch.object(virustotal, "upload") as upload:
            result = virustotal.scan("a.apk", "a" * 64, "key")
        self.assertEqual(numbers(result), (61, 1, "2026-12-23"))
        upload.assert_not_called()

    def test_a_new_file_is_uploaded_and_waited_for(self):
        missing = urllib.error.HTTPError("", 404, "", {}, None)
        waiting = {"attributes": {"status": "queued", "results": {}}}
        found = engines(undetected=58, harmless=2)
        done = {"attributes": {"status": "completed", "date": NOON, "results": found}}
        with mock.patch.object(virustotal, "get", side_effect=[missing, waiting, done]), \
                mock.patch.object(virustotal, "upload", return_value="id"):
            result = virustotal.scan("a.apk", "a" * 64, "key", wait=lambda _: None)
        self.assertEqual(numbers(result), (60, 0, "2026-12-23"))

    def test_a_daily_scan_asks_for_a_new_analysis(self):
        found = engines(undetected=60, malicious=2)
        done = {"attributes": {"status": "completed", "date": NOON, "results": found}}
        with mock.patch.object(virustotal, "get", side_effect=[{"id": "new"}, done]) as get:
            result = virustotal.scan("a.apk", "a" * 64, "key", again=True, wait=lambda _: None)
        self.assertEqual(result["flagged"], 2)
        self.assertEqual(get.call_args_list[0].args, (f"files/{'a' * 64}/analyse", "key", "POST"))

    def test_a_slow_daily_scan_uses_the_newest_finished_one(self):
        def get(path, key, method="GET"):
            if path.startswith("files/"):
                return {"id": "new", "attributes": FINISHED}
            return {"attributes": {"status": "queued", "results": {}}}

        with mock.patch.object(virustotal, "get", side_effect=get):
            result = virustotal.scan("a.apk", "a" * 64, "key", again=True, wait=lambda _: None)
        self.assertEqual((result["flagged"], result["scanned_on"]), (1, "2026-12-23"))

    def test_no_engines_is_not_a_clean_result(self):
        self.assertIsNone(virustotal.summarize(engines(failure=3), NOON))

    def test_engines_without_an_answer_are_named(self):
        found = engines(undetected=2, timeout=1, confirmed_timeout=1, failure=1, type_unsupported=4)
        result = virustotal.summarize(found, NOON)
        self.assertEqual(result["engines"], 2)
        self.assertEqual(result["silent"], ["confirmed_timeout-0", "failure-0", "timeout-0"])

    def test_an_earlier_answer_fills_in_for_a_week(self):
        result = virustotal.summarize(engines(undetected=2, timeout=3), NOON)
        result = virustotal.add_earlier_answers(result, {
            "timeout-0": {"on": "2026-12-16", "flagged": True},
            "timeout-1": {"on": "2026-12-15", "flagged": False},
            "undetected-0": {"on": "2026-12-22", "flagged": True},
            "removed": {"on": "2026-12-22", "flagged": True},
        })
        self.assertEqual((result["engines"], result["answered"], result["flagged"]), (3, 2, 1))
        self.assertEqual(result["silent"], ["timeout-1", "timeout-2"])

    def test_answers_about_another_file_are_not_used(self):
        self.assertEqual(virustotal.earlier_answers("b" * 64), {})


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
        self.assertIn("2 of 65 engines flagged it on 2026-12-23.", text)

    def test_engines_that_ran_out_of_time_are_shown(self):
        scan = {"status": "done", "flagged": 0, "engines": 67, "answered": 60, "silent": ["x"]}
        text = write_report.write(results(virustotal=scan))
        self.assertIn("their answer from the week before: 7.", text)
        self.assertIn("Engines without an answer: 1.", text)
        self.assertIn("Motores sem resposta: 1.", text)

    def test_the_developer_part_is_shown_and_cleaned(self):
        info = {
            "tests_passed": 316,
            "libraries": [{"name": "drift", "version": "2.1.0+1"}, {"name": "x|<b>", "version": "1"}],
            "accepted_flaws": [{"id": "GHSA-1", "reason": "Not used"}],
        }
        lookup = {"status": "done", "found": []}
        text = write_report.write(results(reported_by_developer=info, library_flaws=lookup))
        self.assertIn("316 automatic tests passed. *Reported by the developer.*", text)
        self.assertIn("| drift | 2.1.0+1 | - |", text)
        self.assertIn("| xb | 1 | - |", text)
        self.assertIn("- GHSA-1: Not used", text)

    def test_a_known_flaw_is_shown(self):
        info = {"tests_passed": 1, "libraries": [{"name": "pdf", "version": "3.0"}], "accepted_flaws": []}
        flaw = {"id": "GHSA-2", "library": "pdf", "version": "3.0"}
        text = write_report.write(
            results(reported_by_developer=info, library_flaws={"status": "done", "found": [flaw]})
        )
        self.assertIn("Yes, 1 known.", text)
        self.assertIn("- pdf 3.0: [GHSA-2](https://osv.dev/vulnerability/GHSA-2)", text)
        text = write_report.write(results(reported_by_developer=info, library_flaws={"status": "no_answer"}))
        self.assertIn("The lookup gave no answer.", text)


class LibraryFlaws(unittest.TestCase):
    INFO = {
        "libraries": [{"name": "pdf", "version": "3.0"}, {"name": "csv", "version": "8.1"}],
        "accepted_flaws": [],
    }

    def look_up(self, info):
        answers = [{"results": [{"vulns": [{"id": "GHSA-2"}]}, {}]}, {"aliases": ["CVE-1"]}]
        with mock.patch.object(library_flaws, "call", side_effect=answers):
            return library_flaws.look_up(info)

    def test_a_flaw_is_found(self):
        self.assertEqual(self.look_up(self.INFO), [{"id": "GHSA-2", "library": "pdf", "version": "3.0"}])

    def test_an_accepted_flaw_is_left_out_by_any_of_its_names(self):
        self.assertEqual(self.look_up({**self.INFO, "accepted_flaws": [{"id": "CVE-1", "reason": "x"}]}), [])

    def test_a_short_answer_is_an_error(self):
        with mock.patch.object(library_flaws, "call", return_value={"results": []}):
            with self.assertRaises(ValueError):
                library_flaws.look_up(self.INFO)


class Licenses(unittest.TestCase):
    MIT = (ROOT / "tests/mit.txt").read_text()
    INFO = {"tests_passed": 1, "libraries": [{"name": "xml", "version": "7.2"}], "accepted_flaws": []}

    def look_up(self, *parts):
        return licenses.look_up(self.INFO, licenses.read_notices(licenses.SEPARATOR.join(parts)))

    def test_a_license_is_found_by_its_text(self):
        self.assertEqual(self.look_up("other\nxml\n\n" + self.MIT), ({"xml": "MIT"}, []))

    def test_a_missing_text_is_a_problem(self):
        self.assertEqual(len(self.look_up("other\n\n" + self.MIT)[1]), 1)

    def test_an_added_condition_makes_a_license_unknown(self):
        self.assertIsNone(license_texts.recognize(self.MIT + "\nNot for commercial use."))
        self.assertIsNone(license_texts.recognize("Copyright 2020 X. You may not sell this.\n" + self.MIT))
        self.assertEqual(len(self.look_up("xml\n\n" + self.MIT, "xml\n\nPay first.")[1]), 1)

    def test_the_report_shows_licenses(self):
        checked = {"status": "done", "names": {"xml": "MIT"}}
        text = write_report.write(results(reported_by_developer=self.INFO, licenses=checked))
        self.assertIn("Yes. All 1 listed below have an open license that allows it (MIT).", text)
        self.assertEqual(text.count("| xml | 7.2 | MIT |"), 2)
        self.assertIn("Not checked for this version.", write_report.write(results()))


class Alert(unittest.TestCase):
    def count(self, flagged=0, before=0, found=(), tag="v0.5.0", **changes):
        now = results(
            virustotal={"status": "done", "flagged": flagged, "engines": 60},
            library_flaws={"status": "done", "found": list(found)},
        )
        previous = {"tag": tag, "virustotal": {"status": "done", "flagged": before}}
        return len(alert.reasons({**now, **changes}, previous, 3))

    def test_nothing_new_is_quiet(self):
        self.assertEqual(self.count(), 0)
        self.assertEqual(self.count(flagged=1, before=1), 0)

    def test_new_findings_alert(self):
        self.assertEqual(self.count(flagged=1), 1)
        self.assertEqual(self.count(flagged=3, before=3), 1)
        self.assertEqual(self.count(flagged=1, before=1, tag="v0.4.0"), 1)
        self.assertEqual(self.count(found=[{"id": "GHSA-2", "library": "pdf", "version": "3.0"}]), 1)

    def test_a_check_that_did_not_work_alerts(self):
        self.assertEqual(self.count(library_flaws={"status": "no_answer"}), 1)
        self.assertEqual(self.count(virustotal={"status": "no_answer"}), 1)

    def test_an_old_scan_alerts(self):
        scan = {"status": "done", "flagged": 0, "engines": 60}
        self.assertEqual(self.count(virustotal={**scan, "scanned_on": "2026-12-20"}), 0)
        self.assertEqual(self.count(virustotal={**scan, "scanned_on": "2026-12-19"}), 1)

    def test_a_scan_with_few_answers_alerts(self):
        scan = {"status": "done", "flagged": 0, "engines": 68}
        self.assertEqual(self.count(virustotal={**scan, "answered": 50}), 0)
        self.assertEqual(self.count(virustotal={**scan, "answered": 49}), 1)

    def test_a_missing_key_or_list_does_not(self):
        self.assertEqual(self.count(virustotal={"status": "not_run"}, library_flaws={"status": "no_list"}), 0)


if __name__ == "__main__":
    unittest.main()
