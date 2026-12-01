# Copyright (c) 2019 Red Hat, Inc.
# Author: Martin Prpič, Red Hat Product Security
# License: LGPLv3+

import calendar
import json
import re
from datetime import datetime, timedelta

import bs4

from advisory_parser.exceptions import AdvisoryParserTextException
from advisory_parser.flaw import Flaw
from .utils import get_request, CVE_REGEX

# MariaDB moved their CVE list off the wiki page at
# https://mariadb.com/kb/en/security/ to GitBook-hosted documentation; the
# old URL no longer contains the list at all. The list is now split into a
# Community Server and an Enterprise Server page, both of which are also
# published as plain markdown by appending ".md" to the page URL, which is
# much easier to parse than the JavaScript-heavy HTML pages.
MARIADB_VULN_PAGES = (
    "https://mariadb.com/docs/server/security/cve/community-server.md",
    "https://mariadb.com/docs/server/security/cve/enterprise-server.md",
)
VERSION_REGEX = re.compile(r"(\d\d?\.\d\.\d\d?)")

# Cap on the MariaDB page text we are willing to scan. The real pages are
# roughly 400 KB of markdown, so this leaves ample room for growth while
# bounding the amount of text a hostile page can feed the parser.
MAX_PAGE_TEXT_CHARS = 1024 * 1024

# Markdown links in the "releases" column of the MariaDB CVE tables, e.g.
# "[12.3.3](https://mariadb.com/docs/release-notes/community-server/12.3/12.3.3.md)".
# Both quantifiers are bounded (release names and URLs are well under those
# limits) so a malformed table cell cannot trigger quadratic backtracking.
MARIADB_RELEASE_LINK_REGEX = re.compile(r"\[([^\]]{1,256})\]\(([^)]{1,1024})\)")

# Matches an Oracle CPU page URL, e.g.
# https://www.oracle.com/security-alerts/cpuoct2026verbose.html
CPU_URL_REGEX = re.compile(r"/cpu([a-z]{3})(\d{4})(?:verbose)?\.html(?:#.*)?$")

# Matches an Oracle CPU CSAF document URL, e.g.
# https://www.oracle.com/docs/tech/security-alerts/cpuoct2026csaf.json
CSAF_URL_REGEX = re.compile(r"/cpu([a-z]{3})(\d{4})csaf\.json(?:[?#].*)?$")

# Splits a description cell into the flaw description and its CVSS text.
# The whitespace class excludes newlines so a match attempt cannot consume
# the newline that anchors it; a greedy \s* re-scans a whitespace run once
# per newline, which makes re.split quadratic on malformed input.
CVSS_SPLIT_REGEX = re.compile(r"\n[^\S\n]*CVSS v?3\.[0-9] (?=Base Score)")

# Matches the CVSS sentence in the description notes of Oracle's CSAF
# documents, e.g. "CVSS 3.1 Base Score 6.5 (Availability impacts). CVSS
# Vector: (...)". The notes are a single line of text, so the
# newline-anchored CVSS_SPLIT_REGEX cannot be used to split them.
CSAF_CVSS_SENTENCE_REGEX = re.compile(r"CVSS v?3\.[0-9] Base Score")

# Extracts the base score and vector from CVSS text like
# "CVSS 3.0 Base Score 5.9 (Confidentiality impacts). CVSS Vector: (CVSS:3.0/...)".
# Both quantifiers are bounded (the real gap between the score and "Vector:"
# is under 70 characters and vectors are ~45 characters) so malformed CVSS
# text cannot trigger quadratic backtracking.
CVSS_SCORE_REGEX = re.compile(r"Base Score\s*(\d?\d\.\d).{0,256}Vector:\s*\(([^)]{1,256})\)")

# Matches the product a CPU vulnerability description applies to, e.g.
# "Vulnerability in the MySQL Server, MySQL Cluster product of Oracle MySQL".
PRODUCT_REGEX = re.compile(r"^Vulnerability in the (.+) (component|product) of ")

# Extracts the affected component from a CPU vulnerability description, e.g.
# "(component: Server: DDL)" or "(subcomponent: Server: libmysqld)".
COMPONENT_REGEX = re.compile(r"\((sub)?component: ([^)]+\)?)\)")

month_to_num = {
    "jan": 1,
    "feb": 2,
    "mar": 3,
    "apr": 4,
    "may": 5,
    "jun": 6,
    "jul": 7,
    "aug": 8,
    "sep": 9,
    "oct": 10,
    "nov": 11,
    "dec": 12,
}


def _nearest_tuesday(year, month, day=17):
    """For a given year and month, return nearest Tuesday to the 17th of that month

    "Critical Patch Updates are collections of security fixes for Oracle
    products. They are available to customers with valid support contracts.
    They are released on the Tuesday closest to the 17th day of January, April,
    July and October."
    [https://www.oracle.com/security-alerts/]
    """

    base_date = datetime(year, month, day)

    previous_tuesday = base_date - timedelta(days=((base_date.weekday() + 6) % 7))
    next_tuesday = base_date + timedelta(days=((1 - base_date.weekday()) % 7))

    return (
        next_tuesday
        if next_tuesday - base_date < base_date - previous_tuesday
        else previous_tuesday
    )


def _third_tuesday(year, month):
    """For a given year and month, return the 3rd Tuesday of that month

    "Critical Patch Updates provide security patches for supported Oracle on-premises products.
    They are available to customers with valid support contracts. Starting in April 2022,
    Critical Patch Updates are released on the third Tuesday of January, April, July, and October
    (They were previously published on the Tuesday closest to the 17th day of January, April, July,
     and October). The next four dates are:

    16 July 2024
    15 October 2024
    21 January 2025
    15 April 2025
    "
    [https://www.oracle.com/security-alerts/]
    """

    c = calendar.Calendar()
    monthcal = c.monthdatescalendar(year, month)
    third_tuesday = [
        day
        for week in monthcal
        for day in week
        if day.weekday() == calendar.TUESDAY and day.month == month
    ][2]
    return third_tuesday


def _cpu_date_and_id(month, year):
    """Return the (cpu_date, advisory_id) for a CPU's month and year.

    The month and year are the three-letter month and four-digit year as
    they appear in the CPU URL (e.g. "oct" and "2026"). The CPU release date
    is derived from them since neither the verbose page nor the CSAF document
    contain it.
    """
    if month.lower() not in month_to_num:
        raise AdvisoryParserTextException(
            "Invalid month parsed from advisory URL: {}".format(month)
        )
    month_num = month_to_num[month.lower()]
    year_int = int(year)

    # Starting in April 2022, Critical Patch Updates are released on the third
    # Tuesday of January, April, July, and October (They were previously
    # published on the Tuesday closest to the 17th day of January, April, July,
    # and October).
    # [https://www.oracle.com/security-alerts/]
    if year_int < 2022 or (year_int == 2022 and month_num < 4):
        cpu_date = _nearest_tuesday(year_int, month_num)
    else:
        cpu_date = _third_tuesday(year_int, month_num)

    advisory_id = "CPU {} {}".format(month.capitalize(), year)
    return cpu_date, advisory_id


def create_mariadb_cve_map():
    """Return a map of CVE IDs to MariaDB releases the CVE was fixed in."""
    cve_map = {}

    for page_url in MARIADB_VULN_PAGES:
        page_text = get_request(page_url).decode("utf-8", errors="replace")[:MAX_PAGE_TEXT_CHARS]

        page_cves = 0
        for line in page_text.split("\n"):
            # Data rows of the markdown tables look like:
            # | [CVE-2022-32091](https://www.cve.org/CVERecord?id=...) | 2022-07-06 | 7.5 | [10.9.2](https://mariadb.com/docs/release-notes/community-server/10.9/10.9.2.md) (2022-08-03), ... |
            if not line.startswith("|"):
                continue

            cells = line.split("|")
            if len(cells) < 3:
                continue

            # The CVE is in the first cell and the releases in the last one;
            # account for the empty cell produced by a row's trailing "|".
            releases = cells[-2] if not cells[-1].strip() else cells[-1]

            cve = CVE_REGEX.search(cells[1])
            if not cve:
                continue

            row_versions = []
            for name, href in MARIADB_RELEASE_LINK_REGEX.findall(releases):
                # Skip releases of other products, e.g. connectors, that are
                # sometimes listed alongside the server releases.
                if "/release-notes/" not in href or "/connectors/" in href:
                    continue
                # Skip links that do not name an actual release version.
                if not VERSION_REGEX.search(name):
                    continue
                if name not in row_versions:
                    row_versions.append(name)

            if row_versions:
                versions = cve_map.setdefault(cve.group(0), [])
                for version in row_versions:
                    if version not in versions:
                        versions.append(version)
                page_cves += 1

        if page_cves == 0:
            raise AdvisoryParserTextException(
                "Could not parse the MariaDB CVE list from {}".format(page_url)
            )

    return cve_map


def _mariadb_cve_map_or_warning():
    """Return a (mariadb_cve_map, warnings) tuple for parsing a MySQL advisory.

    The MariaDB CVE list has moved several times over the years; rather than
    failing the entire Oracle CPU parse when it cannot be parsed, continue
    without MariaDB fixed-in versions and report a warning instead.
    """
    try:
        return create_mariadb_cve_map(), []
    except AdvisoryParserTextException as e:
        return {}, ["WARNING: {}; continuing without MariaDB fixed-in versions".format(e)]


def _impact_from_cvss3_score(cvss3_score):
    x = float(cvss3_score)
    if 0.0 < x < 4.0:
        return "low"
    elif 4.0 <= x < 7.0:
        return "moderate"
    elif 7.0 <= x < 9.0:
        return "important"
    else:
        return "critical"


def _flaw_from_cpu_description(
    cve,
    description,
    cvss_text,
    cpu_date,
    advisory_id,
    advisory_url,
    mariadb_cve_map,
    cvss3_fallback=None,
):
    """Create a Flaw from a CPU vulnerability description.

    :param cve: CVE identifier of the vulnerability
    :param description: vulnerability description without the CVSS text
    :param cvss_text: CVSS text of the vulnerability, or None if there is none
    :param cpu_date: release date of the CPU the vulnerability is part of
    :param advisory_id: advisory ID of the CPU, e.g. "CPU Oct 2026"
    :param advisory_url: URL of the CPU advisory page
    :param mariadb_cve_map: map of CVE IDs to MariaDB fixed-in versions
    :param cvss3_fallback: CVSSv3 score and vector in "<score>/<vector>" form
                           to use when the description has no CVSS text
    :return: Tuple of (flaw, warning); exactly one of the two is None
    """
    # Filter out some whitespace
    description = description.replace("\n", " ").replace("  ", " ").strip()

    product = PRODUCT_REGEX.search(description)
    if not product:
        return None, "ERROR: Could not identify product in {}; skipping:\n\n{}\n---".format(
            cve, description
        )

    if "MySQL Server" not in product.group(1) and "MySQL Client" not in product.group(1):
        return None, "ERROR: Skipping {}; does not affect MySQL Server or Client component".format(
            cve
        )

    cvss3 = None
    if cvss_text:
        # Filter out the lines that start with CVSS and find the score + vector
        match = CVSS_SCORE_REGEX.search(cvss_text)
        if not match:
            return None, "ERROR: Could not parse CVSSv3 score in {}; skipping:\n\n{}\n---".format(
                cve, cvss_text
            )
        cvss3 = match.group(1) + "/" + match.group(2)
    elif cvss3_fallback:
        cvss3 = cvss3_fallback

    if not cvss3:
        return None, "ERROR: Could not identify CVSS score in {}; skipping:\n\n{}\n---".format(
            cve, description
        )

    component = COMPONENT_REGEX.search(description)
    if not component:
        return None, "ERROR: Could not identify component in {}; skipping:\n\n{}\n---".format(
            cve, description
        )

    impact = _impact_from_cvss3_score(cvss3.split("/", 1)[0])

    summary = "mysql: {} unspecified vulnerability ({})".format(component.group(2), advisory_id)

    # Flaw descriptions contain vulnerable versions. Fixed versions are usually
    # one version higher.
    vulnerable_versions = VERSION_REGEX.findall(description)
    mysql_fixed_in = []
    for version in vulnerable_versions:
        fixed_version = "{}.{}".format(version.rsplit(".", 1)[0], int(version.split(".")[-1]) + 1)
        mysql_fixed_in.append(fixed_version)

    fixed_in = {"mysql": mysql_fixed_in}

    mariadb_fixed_in = mariadb_cve_map.get(cve)
    if mariadb_fixed_in:
        fixed_in["mariadb"] = mariadb_fixed_in

    return (
        Flaw(
            cves=[cve],
            summary=summary,
            public_date=cpu_date,
            cvss3=cvss3,
            impact=impact,
            description=description,
            fixed_in=fixed_in,
            from_url=advisory_url,
            advisory_id=advisory_id,
        ),
        None,
    )


def parse_mysql_advisory(url):
    # The url passed in can be either the main CPU page, the "Text Form of
    # Risk Matrices" (aka verbose) page, or the CSAF JSON document Oracle
    # publishes for each CPU.

    # Parse url first to get base url and cpu date
    if CSAF_URL_REGEX.search(url):
        return parse_mysql_csaf(url)

    url_match = CPU_URL_REGEX.search(url)
    if not url_match:
        raise AdvisoryParserTextException("Unexpected CPU URL format.")

    # Get base url and determine advisory_url and verbose_url
    url = url[0 : url_match.start() + len("/cpuMMMYYYY")]
    advisory_url = url + ".html#AppendixMSQL"
    verbose_url = url + "verbose.html"

    # Extract the CPU's month and year from the URL since the verbose page has
    # no dates on it
    month, year = url_match.groups()
    cpu_date, advisory_id = _cpu_date_and_id(month, year)

    # Fetch the CPU verbose page
    advisory_html = get_request(verbose_url)
    soup = bs4.BeautifulSoup(advisory_html, "html.parser")

    mysql_table = soup.find(id="MSQL").find_next("table")

    # The first row is the table header so throw that one away
    table_rows = mysql_table.find_all("tr")[1:]

    mariadb_cve_map, warnings = _mariadb_cve_map_or_warning()
    flaws = []
    for row in table_rows:
        # First anchor id contains the CVE
        cve = row.find("a").get("id")

        # Second td contains a description
        description_cell = row.find_all("td")[1].contents

        # Join all contents of the cell into one string
        description = []
        for element in description_cell:
            if isinstance(element, bs4.element.NavigableString) and element.string:
                description.append(element.string)
            elif isinstance(element, bs4.element.Tag) and element.text:
                description.append(element.text)

        description = "\n".join(description)

        # Take the text part only, i.e. anything before the CVSS string
        desc_cvss = CVSS_SPLIT_REGEX.split(description)
        if len(desc_cvss) != 2:
            warnings.append(
                "ERROR: Could not identify CVSS score in {}; skipping:\n\n{}\n---".format(
                    cve, description
                )
            )
            continue
        description, cvss_text = desc_cvss

        flaw, warning = _flaw_from_cpu_description(
            cve, description, cvss_text, cpu_date, advisory_id, advisory_url, mariadb_cve_map
        )
        if warning:
            warnings.append(warning)
        else:
            flaws.append(flaw)

    return flaws, warnings


def parse_mysql_csaf(url):
    """Parse MySQL flaws from the CSAF JSON document Oracle publishes for a CPU.

    In addition to the HTML pages, each Critical Patch Update is published as
    a CSAF 2.0 document, e.g.
    https://www.oracle.com/docs/tech/security-alerts/cpuoct2026csaf.json
    """
    url_match = CSAF_URL_REGEX.search(url)
    if not url_match:
        raise AdvisoryParserTextException("Unexpected CPU CSAF URL format.")

    # Extract the CPU's month and year from the URL since the CSAF document
    # has no release date in it
    month, year = url_match.groups()
    cpu_date, advisory_id = _cpu_date_and_id(month, year)
    advisory_url = "https://www.oracle.com/security-alerts/cpu{}{}.html#AppendixMSQL".format(
        month, year
    )

    # Fetch the CPU's CSAF document
    try:
        csaf = json.loads(get_request(url))
    except ValueError:
        raise AdvisoryParserTextException("Could not parse the CSAF document from {}".format(url))

    mariadb_cve_map, warnings = _mariadb_cve_map_or_warning()
    flaws = []
    for vuln in csaf.get("vulnerabilities", []):
        cve = vuln.get("cve")
        note = next(
            (n.get("text") for n in vuln.get("notes", []) if n.get("category") == "description"),
            None,
        )
        if not note:
            continue

        # The CSAF document covers every Oracle product, whereas the HTML
        # parser only ever sees the MySQL risk matrix. Skip anything that does
        # not affect the MySQL Server or MySQL Client products silently.
        product = PRODUCT_REGEX.search(note)
        if not product or (
            "MySQL Server" not in product.group(1) and "MySQL Client" not in product.group(1)
        ):
            continue

        if not cve:
            warnings.append(
                "ERROR: Could not identify CVE in CSAF entry; skipping:\n\n{}\n---".format(note)
            )
            continue

        # Split the note into the flaw description and its CVSS text. The
        # notes are a single line of text, so the newline-anchored
        # CVSS_SPLIT_REGEX cannot be used here.
        cvss_match = CSAF_CVSS_SENTENCE_REGEX.search(note)
        if cvss_match:
            description, cvss_text = note[: cvss_match.start()], note[cvss_match.start() :]
        else:
            description, cvss_text = note, None

        # Fall back to the structured CVSSv3 object for entries whose
        # description does not contain the CVSS sentence.
        cvss3_fallback = None
        if not cvss_text:
            for score in vuln.get("scores", []):
                cvss_v3 = score.get("cvss_v3") or {}
                if cvss_v3.get("baseScore") is not None and cvss_v3.get("vectorString"):
                    cvss3_fallback = "{:.1f}/{}".format(
                        float(cvss_v3["baseScore"]), cvss_v3["vectorString"]
                    )
                    break

        flaw, warning = _flaw_from_cpu_description(
            cve,
            description,
            cvss_text,
            cpu_date,
            advisory_id,
            advisory_url,
            mariadb_cve_map,
            cvss3_fallback=cvss3_fallback,
        )
        if warning:
            warnings.append(warning)
        else:
            flaws.append(flaw)

    return flaws, warnings
