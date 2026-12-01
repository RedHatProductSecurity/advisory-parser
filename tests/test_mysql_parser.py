import json
import time
from datetime import datetime
from os import path
from io import open

import pytest

try:
    from unittest.mock import patch
except ImportError:
    from mock import patch

from advisory_parser.exceptions import AdvisoryParserTextException
from advisory_parser.parsers.mysql import (
    CSAF_URL_REGEX,
    CVSS_SCORE_REGEX,
    CVSS_SPLIT_REGEX,
    MAX_PAGE_TEXT_CHARS,
    _nearest_tuesday,
    _third_tuesday,
    create_mariadb_cve_map,
    parse_mysql_advisory,
)


@pytest.mark.parametrize(
    "year, month, day, expected_date",
    [
        (2017, 7, 3, datetime(2017, 7, 4)),
        (2017, 7, 4, datetime(2017, 7, 4)),  # Tuesday
        (2017, 7, 5, datetime(2017, 7, 4)),
        (2017, 7, 6, datetime(2017, 7, 4)),
        (2017, 7, 7, datetime(2017, 7, 4)),
        (2017, 7, 8, datetime(2017, 7, 11)),
        (2017, 7, 9, datetime(2017, 7, 11)),
        (2017, 7, 10, datetime(2017, 7, 11)),
        (2017, 7, 11, datetime(2017, 7, 11)),  # Tuesday
        (2017, 7, 12, datetime(2017, 7, 11)),
    ],
)
def test_nearest_tuesday(year, month, day, expected_date):
    assert expected_date == _nearest_tuesday(year, month, day)


@pytest.mark.parametrize(
    "year, month, expected_date",
    [
        (2017, 7, datetime(2017, 7, 18).date()),
        (2024, 7, datetime(2024, 7, 16).date()),
        (2024, 10, datetime(2024, 10, 15).date()),
        (2025, 1, datetime(2025, 1, 21).date()),
        (2025, 4, datetime(2025, 4, 15).date()),
    ],
)
def test_third_tuesday(year, month, expected_date):
    assert expected_date == _third_tuesday(year, month)


@patch("advisory_parser.parsers.mysql.get_request")
@patch("advisory_parser.parsers.mysql.create_mariadb_cve_map")
@pytest.mark.parametrize(
    "input_file, url",
    [("mysql_cpu-apr-2019.html", "https://www.oracle.com/security-alerts/cpuapr2019.html")],
)
def test_parser(create_mariadb_cve_map, get_request, input_file, url):
    file_dir = path.abspath(path.dirname(__file__))
    with open(path.join(file_dir, "test_data", input_file), "r", encoding="utf-8") as f:
        testing_html = f.read()

    get_request.return_value = testing_html
    create_mariadb_cve_map.return_value = {}
    flaws, warnings = parse_mysql_advisory(url)

    assert len(warnings) == 4
    assert "Skipping CVE-2018-0734" in warnings[0]
    assert "Skipping CVE-2019-1559" in warnings[1]
    assert "Skipping CVE-2019-1559" in warnings[2]
    assert "Skipping CVE-2019-2692" in warnings[3]

    assert vars(flaws[0]) == {
        "cves": ["CVE-2018-3123"],
        "summary": "mysql: Server: libmysqld unspecified vulnerability (CPU Apr 2019)",
        "public_date": datetime(2019, 4, 16),
        "cvss3": "5.9/CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cvss2": None,
        "impact": "moderate",
        "description": "Vulnerability in the MySQL Server component of "
        "Oracle MySQL (subcomponent: Server: libmysqld). "
        "Supported versions that are affected are 5.6.42 and prior, "
        "5.7.24 and prior and 8.0.13 and prior. Difficult to exploit "
        "vulnerability allows unauthenticated attacker with network "
        "access via multiple protocols to compromise MySQL Server. "
        "Successful attacks of this vulnerability can result in "
        "unauthorized access to critical data or complete access to "
        "all MySQL Server accessible data.",
        "fixed_in": {"mysql": ["5.6.43", "5.7.25", "8.0.14"]},
        "from_url": "https://www.oracle.com/security-alerts/cpuapr2019.html#AppendixMSQL",
        "advisory_id": "CPU Apr 2019",
    }


MYSQL_CPU_PAGE_UNPARSABLE_CVSS_FIRST = """<!DOCTYPE html>
<html>
<body>
<h3 id="MSQL">Text Form of Risk Matrix for Oracle MySQL</h3>
<table>
    <thead>
        <tr>
            <th>CVE Identifier</th>
            <th>Description</th>
        </tr>
    </thead>
    <tbody>
    <tr>
    <td><a id="CVE-2019-0001"></a>CVE-2019-0001</td>
    <td><p>Vulnerability in the MySQL Server component of Oracle MySQL (subcomponent: InnoDB). Supported versions that are affected are 8.0.15 and prior. Easily exploitable vulnerability allows high privileged attacker with network access via multiple protocols to compromise MySQL Server.
  </p>
    <p> CVSS v3.0 Base Score 4.9 (Availability impacts). This entry intentionally omits the CVSS vector.</p></td>
    </tr>
    <tr>
    <td><a id="CVE-2019-1111"></a>CVE-2019-1111</td>
    <td><p>Vulnerability in the MySQL Server component of Oracle MySQL (subcomponent: InnoDB). Supported versions that are affected are 8.0.15 and prior. Easily exploitable vulnerability allows high privileged attacker with network access via multiple protocols to compromise MySQL Server.
  </p>
    <p> CVSS v3.0 Base Score 4.9 (Availability impacts). CVSS Vector: (CVSS:3.0/AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:H). (legend) [Advisory]</p></td>
    </tr>
    </tbody>
</table>
</body>
</html>"""


@patch("advisory_parser.parsers.mysql.get_request")
@patch("advisory_parser.parsers.mysql.create_mariadb_cve_map")
def test_parser_skips_row_with_unparsable_cvss_score(create_mariadb_cve_map, get_request):
    # The first MySQL Server row's CVSS text splits but has no "Vector: (...)",
    # so CVSS_SCORE_REGEX fails. The row must be skipped with a warning instead
    # of falling through to the impact calculation, which would raise an
    # UnboundLocalError on the unassigned cvss3_score.
    get_request.return_value = MYSQL_CPU_PAGE_UNPARSABLE_CVSS_FIRST
    create_mariadb_cve_map.return_value = {}

    flaws, warnings = parse_mysql_advisory("https://www.oracle.com/security-alerts/cpuoct2019.html")

    assert len(flaws) == 1
    assert flaws[0].cves == ["CVE-2019-1111"]
    assert flaws[0].cvss3 == "4.9/CVSS:3.0/AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:H"
    assert flaws[0].impact == "moderate"

    assert len(warnings) == 1
    assert "Could not parse CVSSv3 score in CVE-2019-0001" in warnings[0]
    assert "Base Score 4.9" in warnings[0]


MYSQL_CPU_PAGE_UNPARSABLE_CVSS_SECOND = """<!DOCTYPE html>
<html>
<body>
<h3 id="MSQL">Text Form of Risk Matrix for Oracle MySQL</h3>
<table>
    <thead>
        <tr>
            <th>CVE Identifier</th>
            <th>Description</th>
        </tr>
    </thead>
    <tbody>
    <tr>
    <td><a id="CVE-2019-2222"></a>CVE-2019-2222</td>
    <td><p>Vulnerability in the MySQL Server component of Oracle MySQL (subcomponent: Server: DDL). Supported versions that are affected are 5.7.25 and prior. Easily exploitable vulnerability allows unauthenticated attacker with network access via multiple protocols to compromise MySQL Server.
  </p>
    <p> CVSS v3.0 Base Score 7.5 (Confidentiality impacts). CVSS Vector: (CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N). (legend) [Advisory]</p></td>
    </tr>
    <tr>
    <td><a id="CVE-2019-3333"></a>CVE-2019-3333</td>
    <td><p>Vulnerability in the MySQL Server component of Oracle MySQL (subcomponent: InnoDB). Supported versions that are affected are 8.0.15 and prior. Easily exploitable vulnerability allows high privileged attacker with network access via multiple protocols to compromise MySQL Server.
  </p>
    <p> CVSS v3.0 Base Score 4.9 (Availability impacts). This entry intentionally omits the CVSS vector.</p></td>
    </tr>
    </tbody>
</table>
</body>
</html>"""


@patch("advisory_parser.parsers.mysql.get_request")
@patch("advisory_parser.parsers.mysql.create_mariadb_cve_map")
def test_parser_does_not_use_stale_cvss_score(create_mariadb_cve_map, get_request):
    # A failed CVSS_SCORE_REGEX match must skip the row instead of reusing the
    # previous row's cvss3_score, which would emit a flaw with a None cvss3
    # and the stale impact.
    get_request.return_value = MYSQL_CPU_PAGE_UNPARSABLE_CVSS_SECOND
    create_mariadb_cve_map.return_value = {}

    flaws, warnings = parse_mysql_advisory("https://www.oracle.com/security-alerts/cpuoct2019.html")

    assert len(flaws) == 1
    assert flaws[0].cves == ["CVE-2019-2222"]
    assert flaws[0].cvss3 == "7.5/CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    assert flaws[0].impact == "important"

    assert len(warnings) == 1
    assert "Could not parse CVSSv3 score in CVE-2019-3333" in warnings[0]


MARIADB_COMMUNITY_PAGE = (
    "# Security Vulnerabilities (CVE) Fixed in MariaDB Community Server\n"
    "\n"
    "## Table of Fixed Security Vulnerabilities\n"
    "\n"
    "### 2022\n"
    "\n"
    "| CVE ID (with cve.org link) | CVE Published | CVSS base score (v3.1) | Community Server Releases |\n"
    "| --- | --- | --- | --- |\n"
    "| [CVE-2022-32091](https://www.cve.org/CVERecord?id=CVE-2022-32091) | 2022-07-06 | 7.5 | [10.9.2](https://mariadb.com/docs/release-notes/community-server/10.9/10.9.2.md) (2022-08-03), [10.8.4](https://mariadb.com/docs/release-notes/community-server/10.8/10.8.4.md) (2022-08-03) |\n"
    "| [CVE-2022-32089](https://www.cve.org/CVERecord?id=CVE-2022-32089) | 2022-07-06 | 6.5 | [Connector/C 3.3.2](https://mariadb.com/docs/release-notes/connectors/c/3.3/3.3.2.md) (2022-08-03), [10.4.26](https://mariadb.com/docs/release-notes/community-server/10.4/10.4.26.md) (2022-08-03) |\n"
    "| [CVE-2005-0004](https://www.cve.org/CVERecord?id=CVE-2005-0004) | 2018-10-04 | 5.0 | [5.5.66](https://mariadb.com/docs/release-notes/community-server/5.5/5.5.66.md) (2012-04-12) |\n"
)

MARIADB_ENTERPRISE_PAGE = (
    "# Security Vulnerabilities (CVE) Fixed in MariaDB Enterprise Server\n"
    "\n"
    "| CVE ID (with cve.org link) | CVE Published | CVSS base score (v3.1) | Enterprise Server Releases |\n"
    "| --- | --- | --- | --- |\n"
    "| [CVE-2022-32091](https://www.cve.org/CVERecord?id=CVE-2022-32091) | 2022-07-06 | 7.5 | [10.6.8-5](https://mariadb.com/docs/release-notes/enterprise-server/10.6/10.6.8-5.md) (2022-08-03) |\n"
)


@patch("advisory_parser.parsers.mysql.get_request")
def test_create_mariadb_cve_map(get_request):
    # The CVE list is split across the Community Server and Enterprise Server
    # markdown pages; releases of other products (e.g. connectors) listed
    # alongside the server releases are skipped, and versions seen on both
    # pages are merged and deduplicated.
    get_request.side_effect = [
        MARIADB_COMMUNITY_PAGE.encode("utf-8"),
        MARIADB_ENTERPRISE_PAGE.encode("utf-8"),
    ]

    assert create_mariadb_cve_map() == {
        "CVE-2022-32091": ["10.9.2", "10.8.4", "10.6.8-5"],
        "CVE-2022-32089": ["10.4.26"],
        "CVE-2005-0004": ["5.5.66"],
    }


@patch("advisory_parser.parsers.mysql.get_request")
def test_create_mariadb_cve_map_hostile_page(get_request):
    # A page without any parsable CVE table rows must fail fast instead of
    # scanning the page quadratically.
    get_request.return_value = (
        "Security Vulnerabilities Fixed in MariaDB\n" + "\n" * 200000
    ).encode("utf-8")

    start = time.perf_counter()
    with pytest.raises(AdvisoryParserTextException):
        create_mariadb_cve_map()

    assert time.perf_counter() - start < 2.0


@patch("advisory_parser.parsers.mysql.get_request")
def test_create_mariadb_cve_map_caps_page(get_request):
    # The page is capped before it is scanned, so a table beyond the cap
    # is not seen and parsing fails rather than scanning unbounded text.
    get_request.return_value = ("x" * MAX_PAGE_TEXT_CHARS + MARIADB_COMMUNITY_PAGE).encode("utf-8")

    with pytest.raises(AdvisoryParserTextException):
        create_mariadb_cve_map()


def test_cvss_split_regex():
    description = (
        "Vulnerability in the MySQL Server component of Oracle MySQL "
        "(subcomponent: Server: libmysqld). Supported versions that are "
        "affected are 5.6.42 and prior.\n \n"
        "CVSS v3.0 Base Score 5.9 (Confidentiality impacts). CVSS Vector: "
        "(CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N). (legend)"
    )

    parts = CVSS_SPLIT_REGEX.split(description)

    assert len(parts) == 2
    assert parts[0].strip().endswith("affected are 5.6.42 and prior.")
    # The split consumes the "\nCVSS v3.0 " prefix, so the CVSS text starts
    # at "Base Score"; "Base Score" itself is only a lookahead.
    assert parts[1].startswith("Base Score 5.9 (Confidentiality impacts)")


def test_cvss_split_regex_hostile_input():
    # A cell with newlines but no CVSS text must not split and must be
    # scanned linearly; the old "\n\s*CVSS" pattern was quadratic here.
    description = "A description without a CVSS score.\n" + "\n" * 400000

    start = time.perf_counter()
    parts = CVSS_SPLIT_REGEX.split(description)

    assert parts == [description]
    assert time.perf_counter() - start < 2.0


def test_cvss_score_regex():
    # CVSS text as it comes out of CVSS_SPLIT_REGEX (see above).
    cvss_text = (
        "Base Score 5.9 (Confidentiality impacts). CVSS Vector: "
        "(CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N). (legend) [Advisory]"
    )

    match = CVSS_SCORE_REGEX.search(cvss_text)

    assert match.group(1) == "5.9"
    assert match.group(2) == "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"


def test_cvss_score_regex_hostile_input():
    # Repeated scores without a vector must be scanned linearly; the old
    # unbounded ".*Vector:" pattern was quadratic here.
    cvss_text = "CVSS 3.1 Base Score 5.9 (A) " * 40000

    start = time.perf_counter()
    match = CVSS_SCORE_REGEX.search(cvss_text)

    assert match is None
    assert time.perf_counter() - start < 2.0


MYSQL_CSAF_URL = "https://www.oracle.com/docs/tech/security-alerts/cpuoct2026csaf.json"

MYSQL_CSAF_DOCUMENT = {
    "document": {
        "csaf_version": "2.0",
        "title": "Oracle Critical Patch Update Advisory - October 2026 - Oracle CSAF",
    },
    "vulnerabilities": [
        {
            # MySQL Server vulnerability with the CVSS sentence in its note
            "cve": "CVE-2026-1111",
            "notes": [
                {
                    "category": "description",
                    "text": "Vulnerability in the MySQL Server component of Oracle MySQL "
                    "(subcomponent: Server: DDL).  Supported versions that are affected "
                    "are 8.0.15 and prior.  CVSS 3.1 Base Score 7.5 (Confidentiality "
                    "impacts).  CVSS Vector: "
                    "(CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N).",
                }
            ],
        },
        {
            # MySQL Server vulnerability with only a structured CVSSv3 score
            "cve": "CVE-2026-2222",
            "notes": [
                {
                    "category": "description",
                    "text": "Vulnerability in the MySQL Server component of Oracle MySQL "
                    "(subcomponent: InnoDB).  Supported versions that are affected are "
                    "8.0.15 and prior.",
                }
            ],
            "scores": [
                {
                    "cvss_v3": {
                        "baseScore": 4.9,
                        "baseSeverity": "MEDIUM",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:H",
                        "version": "3.1",
                    }
                }
            ],
        },
        {
            # MySQL Server vulnerability without any CVSS information
            "cve": "CVE-2026-3333",
            "notes": [
                {
                    "category": "description",
                    "text": "Vulnerability in the MySQL Server component of Oracle MySQL "
                    "(subcomponent: InnoDB).  Supported versions that are affected are "
                    "8.0.15 and prior.",
                }
            ],
        },
        {
            # Non-MySQL vulnerability; the CSAF document covers every Oracle
            # product, so these are skipped without a warning
            "cve": "CVE-2026-4444",
            "notes": [
                {
                    "category": "description",
                    "text": "Vulnerability in the Oracle Java SE product of Oracle Java SE "
                    "(component: Networking).  Supported versions that are affected are "
                    "8.0.15 and prior.",
                }
            ],
        },
    ],
}


def test_csaf_url_regex():
    assert CSAF_URL_REGEX.search(MYSQL_CSAF_URL)
    assert CSAF_URL_REGEX.search(
        "https://www.oracle.com/a/tech/docs/security-alerts/cpujul2027csaf.json#foo=bar"
    )
    # HTML CPU page URLs are not CSAF URLs
    assert not CSAF_URL_REGEX.search(
        "https://www.oracle.com/security-alerts/cpuoct2026verbose.html"
    )


@patch("advisory_parser.parsers.mysql.get_request")
@patch("advisory_parser.parsers.mysql.create_mariadb_cve_map")
def test_csaf_parser(create_mariadb_cve_map, get_request):
    get_request.return_value = json.dumps(MYSQL_CSAF_DOCUMENT).encode("utf-8")
    create_mariadb_cve_map.return_value = {"CVE-2026-1111": ["10.11.9"]}

    flaws, warnings = parse_mysql_advisory(MYSQL_CSAF_URL)

    assert len(warnings) == 1
    assert "Could not identify CVSS score in CVE-2026-3333" in warnings[0]

    assert len(flaws) == 2

    assert vars(flaws[0]) == {
        "cves": ["CVE-2026-1111"],
        "summary": "mysql: Server: DDL unspecified vulnerability (CPU Oct 2026)",
        "public_date": datetime(2026, 10, 20).date(),
        "cvss3": "7.5/CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cvss2": None,
        "impact": "important",
        "description": "Vulnerability in the MySQL Server component of Oracle MySQL "
        "(subcomponent: Server: DDL). Supported versions that are affected are 8.0.15 "
        "and prior.",
        "fixed_in": {"mysql": ["8.0.16"], "mariadb": ["10.11.9"]},
        "from_url": "https://www.oracle.com/security-alerts/cpuoct2026.html#AppendixMSQL",
        "advisory_id": "CPU Oct 2026",
    }

    # The second flaw has no CVSS sentence in its description, so its CVSSv3
    # score comes from the structured "scores" object.
    assert flaws[1].cves == ["CVE-2026-2222"]
    assert flaws[1].cvss3 == "4.9/CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:H"
    assert flaws[1].impact == "moderate"
    assert flaws[1].fixed_in == {"mysql": ["8.0.16"]}


@patch("advisory_parser.parsers.mysql.get_request")
@patch("advisory_parser.parsers.mysql.create_mariadb_cve_map")
def test_csaf_parser_continues_without_mariadb_map(create_mariadb_cve_map, get_request):
    # The MariaDB CVE list has moved several times over the years; when it
    # cannot be parsed, parsing continues without MariaDB fixed-in versions
    # and reports a warning instead of failing.
    get_request.return_value = json.dumps(MYSQL_CSAF_DOCUMENT).encode("utf-8")
    create_mariadb_cve_map.side_effect = AdvisoryParserTextException(
        "Could not parse the MariaDB CVE list"
    )

    flaws, warnings = parse_mysql_advisory(MYSQL_CSAF_URL)

    assert len(flaws) == 2
    assert flaws[0].fixed_in == {"mysql": ["8.0.16"]}

    assert len(warnings) == 2
    assert "Could not parse the MariaDB CVE list" in warnings[0]
    assert "continuing without MariaDB fixed-in versions" in warnings[0]
    assert "Could not identify CVSS score in CVE-2026-3333" in warnings[1]
