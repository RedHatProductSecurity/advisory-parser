# Copyright (c) 2019 Red Hat, Inc.
# Author: Martin Prpič, Red Hat Product Security
# License: LGPLv3+

import re
from datetime import datetime, timedelta, timezone

from advisory_parser.exceptions import AdvisoryParserTextException
from advisory_parser.flaw import Flaw
from .utils import get_text_from_url, get_blog_post_dates, CVE_REGEX

# Chromium does not publish CVSS scores with their CVEs so these values are
# best-effort guesses based on impact.
CVSS3_MAP = {
    # Score: 9.6
    "critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H",
    # Score: 8.8
    "important": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
    # Score: 6.5
    "moderate": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
    # Score: 4.3
    "low": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:L",
}

# Constants for Chrome advisory parsing
SECURITY_FIXES_HEADER = "Security Fixes"
LABELS_FOOTER = "Labels:\nStable updates"
DATE_FORMAT = "%A, %B %d, %Y"
CHROME_VERSION_REGEX = r"\d{2,3}\.\d\.\d{4}\.\d{2,3}"
CHROMIUM_ISSUE_BASE_URL = "https://issues.chromium.org/issues/"

# The blog displays dates in US Pacific time, so the day-precision public
# date parsed from the post text is interpreted in that timezone before
# being converted to UTC.
try:
    from zoneinfo import ZoneInfo

    PACIFIC_TZ = ZoneInfo("America/Los_Angeles")
except (ImportError, KeyError):
    # Python < 3.9 or no tz database available: fall back to a fixed offset,
    # which is at most one hour off (PST vs PDT) for a day-precision date.
    PACIFIC_TZ = timezone(timedelta(hours=-8))


def parse_chrome_advisory(url):
    advisory_text = get_text_from_url(url)

    # Workaround for advisories that do not use <div>s for each CVE entry. E.g.:
    # https://chromereleases.googleblog.com/2018/04/stable-channel-update-for-desktop.html
    advisory_text = re.sub(r"(.)\[\$", r"\1\n[$", advisory_text)
    # 2026+ posts concatenate CVE entries on one line using [TBD][bugid],
    # [N/A][bugid], or [$reward][bugid]. Split them into separate lines.
    advisory_text = re.sub(r"(?<=\S)(\[(?:TBD|N/A|\$\d+)\]\[)", r"\n\1", advisory_text)

    if SECURITY_FIXES_HEADER not in advisory_text:
        raise AdvisoryParserTextException("No security fixes found in {}".format(url))

    # Throw away parts of the text after the blog post
    flaws_text = advisory_text.split(LABELS_FOOTER)[0].strip()

    flaws, warnings = [], []

    # Public date: prefer the exact publish timestamp from the blog's JSON
    # feed and fall back to the date shown in the post text.
    public_date = None
    post_dates = get_blog_post_dates(url)
    if post_dates is not None:
        published, updated = post_dates
        public_date = published
        if updated > published:
            warnings.append(
                "Advisory post was edited after publication "
                "(published {}, updated {}): {}".format(
                    published.isoformat(), updated.isoformat(), url
                )
            )

    if public_date is None:
        # Day-precision fallback: the blog displays dates in US Pacific
        # time, so attach that timezone before converting to UTC to keep
        # the calendar day intact.
        match = re.search("^Stable Channel Update for Desktop\n(.+)", flaws_text, re.MULTILINE)
        if not match:
            raise AdvisoryParserTextException("Could not find public date in {}".format(url))

        try:
            public_date = (
                datetime.strptime(match.group(1), DATE_FORMAT)
                .replace(tzinfo=PACIFIC_TZ)
                .astimezone(timezone.utc)
            )
        except ValueError:
            raise AdvisoryParserTextException(
                "Could not parse public date ({}) from {}".format(match.group(1), url)
            )

    # Find Chrome version, e.g. 46.0.2490.71
    try:
        fixed_in = re.search(CHROME_VERSION_REGEX, flaws_text).group(0)
    except (AttributeError, ValueError):
        raise AdvisoryParserTextException("Could not find fixed-in version in {}".format(url))

    # Filter out lines that contain CVEs
    cve_lines = [line.strip() for line in flaws_text.split("\n") if CVE_REGEX.search(line)]
    if not cve_lines:
        raise AdvisoryParserTextException("Could not find any CVEs in {}".format(url))
    for line in cve_lines:
        # Parse each line containing information about a CVE, e.g.:
        # [$7500][590275] High CVE-2016-1652: XSS in X. Credit to anonymous.
        # First, split into two groups by first encountered colon.
        metadata, text = line.split(":", maxsplit=1)
        if not metadata or not text:
            warnings.append("Could not parse line: {}".format(line))
            continue

        # If a line contains Various, it describes internal fixes, e.g.:
        # [563930] CVE-2015-6787: Various fixes from internal audits...
        if "Various" in text:
            impact = "important"
        else:
            match = re.search(r"(Critical|High|Medium|Low)", metadata)
            if not match:
                warnings.append("Could not find impact; skipping: {}".format(line))
                continue
            else:
                impact = match.group(1)

            impact = impact.lower()
            impact = impact.replace("high", "important")
            impact = impact.replace("medium", "moderate")

        # Extract all text within brackets to find 6+ digit Chromium bug
        # IDs, using a negative lookbehind to exclude bounty amounts.
        bug_ids = re.findall(r"(?<!\$)\b\d{6,}\b", " ".join(re.findall(r"\[(.*?)\]", metadata)))

        cves = CVE_REGEX.findall(metadata)
        if not bug_ids and not cves:
            warnings.append("Could not find CVEs or bugs; skipping: {}".format(line))
            continue

        summary = text.split(".")[0].strip()
        if " in " in summary:
            issue, component = summary.split(" in ", 1)
            article = "An" if issue.lower()[0] in "aeiou" else "A"
            description = (
                "{} {} flaw was found in the {} component of the Chromium browser.".format(
                    article, issue.lower(), component
                )
            )

        elif "various fixes" in summary.lower():
            description = summary + "."
            summary = "various fixes from internal audits"

        else:
            description = "The following flaw was identified in the Chromium browser: {}.".format(
                summary
            )

        description += "\n\nUpstream bug(s):\n"
        for bug in bug_ids:
            description += "\n" + CHROMIUM_ISSUE_BASE_URL + bug

        com_url = (
            url if "blogspot.com" in url else re.sub(r"blogspot\.[^/]*/", "blogspot.com/", url)
        )
        cvss3 = CVSS3_MAP[impact]

        flaws.append(
            Flaw(
                from_url=com_url,
                cves=cves,
                summary=summary,
                public_date=public_date,
                cvss3=cvss3,
                impact=impact,
                fixed_in={"chromium-browser": [fixed_in]},
                description=description,
            )
        )

    return flaws, warnings
