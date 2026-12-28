import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

import responses

from panther_analysis_tool import util as pat_utils
from panther_analysis_tool.backend.public_api_client import _batched
from panther_analysis_tool.util import convert_unicode


class Version(unittest.TestCase):
    @responses.activate
    def test_get_version_success(self) -> None:
        sample_response = {
            "info": {
                "version": "0.1.1",
            },
        }
        responses.get(
            "https://pypi.org/pypi/panther_analysis_tool/json", json=sample_response, status=200
        )

        version = pat_utils.get_latest_version()
        self.assertTrue(len(responses.calls) == 1)
        self.assertTrue(
            responses.calls[0].request.url == "https://pypi.org/pypi/panther_analysis_tool/json"
        )
        self.assertEqual(version, "0.1.1")

    @responses.activate
    def test_get_version_empty(self) -> None:
        responses.get(
            "https://pypi.org/pypi/panther_analysis_tool/json", json={"info": {}}, status=200
        )

        version = pat_utils.get_latest_version()
        self.assertTrue(len(responses.calls) == 1)
        self.assertTrue(
            responses.calls[0].request.url == "https://pypi.org/pypi/panther_analysis_tool/json"
        )
        self.assertEqual(version, pat_utils.UNKNOWN_VERSION)

    @responses.activate
    def test_get_version_not_success(self) -> None:
        sample_response = {
            "info": {
                "version": "0.1.1",
            },
        }
        responses.get(
            "https://pypi.org/pypi/panther_analysis_tool/json", json=sample_response, status=400
        )

        version = pat_utils.get_latest_version()
        self.assertTrue(len(responses.calls) == 1)
        self.assertTrue(
            responses.calls[0].request.url == "https://pypi.org/pypi/panther_analysis_tool/json"
        )
        self.assertEqual(version, pat_utils.UNKNOWN_VERSION)

    @responses.activate
    def test_get_version_exception(self) -> None:
        responses.get("https://pypi.org/pypi/panther_analysis_tool/json", body=Exception("uh-ohs"))
        version = pat_utils.get_latest_version()
        self.assertEqual(version, pat_utils.UNKNOWN_VERSION)

    @mock.patch("panther_analysis_tool.util.VERSION_STRING", "0.1.1")
    def test_is_latest(
        self,
    ) -> None:
        self.assertTrue(pat_utils.is_latest("0.1.1"))

    @mock.patch("panther_analysis_tool.util.VERSION_STRING", "0.1.1")
    def test_is_not_latest(self) -> None:
        self.assertFalse(pat_utils.is_latest("0.2.0"))

    @mock.patch("panther_analysis_tool.util.VERSION_STRING", "0.1.1")
    def test_latest_unknown_version(self) -> None:
        self.assertTrue(pat_utils.is_latest(pat_utils.UNKNOWN_VERSION))

    def test_version_does_not_parse(self) -> None:
        self.assertTrue(pat_utils.is_latest("invalid-version"))


class TestConvertUnicode(unittest.TestCase):
    def test_typical_error_response(self):
        error_str = """
        {'statusCode': 400,
         'headers': {},
          'multiValueHeaders': {},
           'body': '{"issues":[{
           "path":"ipinfo_asn.yml",
           "errorMessage":"failed to save lut \\\\"too_many-minutes\\\\": alarm period minutes must be \\\\u003c= 1440"
           }]}'}
        """
        expected_str = """
        {'statusCode': 400,
         'headers': {},
          'multiValueHeaders': {},
           'body': '{"issues":[{
           "path":"ipinfo_asn.yml",
           "errorMessage":"failed to save lut \\\\"too_many-minutes\\\\": alarm period minutes must be <= 1440"
           }]}'}
        """
        self.assertEqual(convert_unicode(error_str), expected_str)


class TestAnalysisTypePredicates(unittest.TestCase):
    def test_is_simple_detection(self):
        test_cases = [
            {
                "analysis_type": {"AnalysisType": "rule", "Detection": "something"},
                "expected": True,
            },
            {
                "analysis_type": {"AnalysisType": "rule", "Filename": "foo.py"},
                "expected": False,
            },
            {
                "analysis_type": {"AnalysisType": "correlation_rule", "Detection": "hurgledurgle"},
                "expected": False,
            },
            {
                "analysis_type": {"AnalysisType": "policy", "Filename": "foo.py"},
                "expected": False,
            },
        ]

        for case in test_cases:
            res = pat_utils.is_simple_detection(case["analysis_type"])
            self.assertEqual(case["expected"], res)

    def test_is_correlation_rule(self):
        test_cases = [
            {
                "analysis_type": {"AnalysisType": "correlation_rule", "Detection": "something"},
                "expected": True,
            },
            {
                "analysis_type": {"AnalysisType": "rule", "Filename": "foo.py"},
                "expected": False,
            },
            {
                "analysis_type": {"AnalysisType": "policy", "Filename": "foo.py"},
                "expected": False,
            },
        ]

        for case in test_cases:
            res = pat_utils.is_correlation_rule(case["analysis_type"])
            self.assertEqual(case["expected"], res)

    def test_is_policy(self):
        test_cases = [
            {
                "analysis_type": {"AnalysisType": "policy", "Filename": "something.py"},
                "expected": True,
            },
            {
                "analysis_type": {"AnalysisType": "rule", "Filename": "foo.py"},
                "expected": False,
            },
            {
                "analysis_type": {"AnalysisType": "correlation_rule", "Filename": "foo.py"},
                "expected": False,
            },
        ]

        for case in test_cases:
            res = pat_utils.is_policy(case["analysis_type"])
            self.assertEqual(case["expected"], res)


class TestBatched(unittest.TestCase):
    def test_batched_with_remainder(self):
        iterable = [1] * 12
        n = 5
        expected_batches = 3
        modulo = 2  # Size of last batch

        batches = list(_batched(iterable, n))
        # Ensure we recieved the expected number of batches
        self.assertEqual(len(batches), expected_batches)
        # Confirm all but the last batch have the same size
        for batch in batches[:-1]:
            self.assertEqual(len(list(batch)), n)
        # Confirm the last batch has the expected number of entries
        self.assertEqual(len(list(batches[-1])), modulo)

    def test_batched_with_no_remainder(self):
        iterable = [1] * 100
        n = 10
        expected_batches = 10
        modulo = 10  # Size of last batch

        batches = list(_batched(iterable, n))
        # Ensure we recieved the expected number of batches
        self.assertEqual(len(batches), expected_batches)
        # Confirm all but the last batch have the same size
        for batch in batches[:-1]:
            self.assertEqual(len(list(batch)), n)
        # Confirm the last batch has the expected number of entries
        self.assertEqual(len(list(batches[-1])), modulo)

    def test_batched_with_no_full_batches(self):
        iterable = [1] * 3
        n = 5
        expected_batches = 1
        modulo = 3  # Size of last batch

        batches = list(_batched(iterable, n))
        # Ensure we recieved the expected number of batches
        self.assertEqual(len(batches), expected_batches)
        # Confirm all but the last batch have the same size
        for batch in batches[:-1]:
            self.assertEqual(len(list(batch)), n)
        # Confirm the last batch has the expected number of entries
        self.assertEqual(len(list(batches[-1])), modulo)


class TestGetImports(unittest.TestCase):
    def get_imports_from_source(self, source: str) -> set:
        with tempfile.TemporaryDirectory() as tmpdir:
            (Path(tmpdir) / "item.py").write_text(textwrap.dedent(source))
            return pat_utils.get_imports({"Filename": "item.py"}, tmpdir)

    def test_simple_imports(self):
        source = """
            import json
            from panther_base_helpers import deep_get
        """
        self.assertEqual(self.get_imports_from_source(source), {"json", "panther_base_helpers"})

    def test_parenthesized_from_import(self):
        source = """
            from panther_okta_helpers import (
                okta_alert_context,
                okta_other_helper,
            )
        """
        self.assertEqual(self.get_imports_from_source(source), {"panther_okta_helpers"})

    def test_star_import(self):
        self.assertEqual(
            self.get_imports_from_source("from panther_okta_helpers import *\n"),
            {"panther_okta_helpers"},
        )

    def test_comma_separated_imports(self):
        self.assertEqual(
            self.get_imports_from_source("import json, panther_okta_helpers\n"),
            {"json", "panther_okta_helpers"},
        )

    def test_dotted_imports_return_top_level_module(self):
        source = """
            from pkg.mod import name
            import other.sub.mod as alias
        """
        self.assertEqual(self.get_imports_from_source(source), {"pkg", "other"})

    def test_import_inside_function(self):
        source = """
            def rule(event):
                from panther_okta_helpers import okta_alert_context
                import panther_base_helpers
                return True
        """
        self.assertEqual(
            self.get_imports_from_source(source), {"panther_okta_helpers", "panther_base_helpers"}
        )

    def test_strings_docstrings_and_comments_are_ignored(self):
        source = """
            '''Docstring: from docstring_mod import name'''
            # from comment_mod import name
            import json  # import trailing_comment_mod

            def title(event):
                return "please import string_mod"
        """
        self.assertEqual(self.get_imports_from_source(source), {"json"})

    def test_relative_imports_are_ignored(self):
        source = """
            from . import sibling
            from .helpers import name
            from ..pkg import other
        """
        self.assertEqual(self.get_imports_from_source(source), set())

    def test_unparseable_file_logs_and_returns_empty(self):
        with self.assertLogs(level="WARNING") as logs:
            result = self.get_imports_from_source("from panther_okta_helpers import (\n")
        self.assertEqual(result, set())
        self.assertIn("item.py", logs.output[0])

    def test_file_with_byte_order_mark(self):
        self.assertEqual(self.get_imports_from_source("\ufeffimport json\n"), {"json"})

    def test_non_python_item(self):
        self.assertEqual(pat_utils.get_imports({"Filename": "item.sql"}, "."), set())
