import pytest

try:
    from unittest.mock import patch
except ImportError:
    from mock import patch

from advisory_parser import Parser
from advisory_parser.exceptions import AdvisoryParserUrlException


@patch("advisory_parser.parser.parse_mysql_advisory")
@pytest.mark.parametrize(
    "url",
    [
        # Main CPU advisory page
        "https://www.oracle.com/security-alerts/cpuoct2026.html",
        # "Text Form of Risk Matrices" page
        "https://www.oracle.com/security-alerts/cpuoct2026verbose.html",
        # Appendix anchor into the main CPU advisory page
        "https://www.oracle.com/security-alerts/cpuoct2026.html#AppendixMSQL",
    ],
)
def test_parse_from_url_dispatches_mysql_cpu_urls(parse_mysql_advisory, url):
    # Regression test: a full Oracle MySQL CPU URL must be dispatched to the
    # MySQL parser, and the original URL must be passed through unchanged so
    # the CPU page path is preserved.
    parse_mysql_advisory.return_value = (["flaw"], ["warning"])

    flaws, warnings = Parser.parse_from_url(url)

    parse_mysql_advisory.assert_called_once_with(url)
    assert flaws == ["flaw"]
    assert warnings == ["warning"]


@patch("advisory_parser.parser.parse_mysql_advisory")
def test_parse_from_url_does_not_dispatch_lookalike_oracle_urls(parse_mysql_advisory):
    # "www.oracle.com" appearing outside the hostname must not dispatch to
    # the MySQL parser.
    url = "https://example.com/redirect?to=www.oracle.com/security-alerts/cpuoct2026.html"

    with pytest.raises(AdvisoryParserUrlException):
        Parser.parse_from_url(url)

    parse_mysql_advisory.assert_not_called()
