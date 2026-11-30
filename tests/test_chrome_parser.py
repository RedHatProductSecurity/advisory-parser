import datetime
from io import open
from os import path

try:
    from unittest.mock import patch
except ImportError:
    from mock import patch

from advisory_parser.exceptions import AdvisoryParserGetContentException
from advisory_parser.parsers.chrome import parse_chrome_advisory
from advisory_parser.parsers.utils import get_blog_post_dates

# Publish time of the 2017-06-15 blog post as served by Blogger's per-post
# JSON feed (2017-06-15T11:47:00.000-07:00), normalized to UTC.
CHROME_2017_PUBLISHED = datetime.datetime(2017, 6, 15, 18, 47, tzinfo=datetime.timezone.utc)

# The same post was edited after publication (2017-06-15T17:17:25.124-07:00).
CHROME_2017_UPDATED = datetime.datetime(
    2017, 6, 16, 0, 17, 25, 124000, tzinfo=datetime.timezone.utc
)


def load_test_data(fname):
    file_dir = path.abspath(path.dirname(__file__))
    with open(path.join(file_dir, "test_data", fname), "r", encoding="utf-8") as f:
        testing_text = f.read()
    return testing_text


@patch("advisory_parser.parsers.chrome.get_blog_post_dates")
@patch("advisory_parser.parsers.chrome.get_text_from_url")
def test_parser(get_text_from_url, get_blog_post_dates):
    get_text_from_url.return_value = load_test_data("chrome_2017-06-15.txt")
    get_blog_post_dates.return_value = (CHROME_2017_PUBLISHED, CHROME_2017_PUBLISHED)
    url = "https://chromereleases.googleblog.com/2017/06/stable-channel-update-for-desktop_15.html"
    flaws, warnings = parse_chrome_advisory(url)

    assert not warnings
    assert len(flaws) == 3
    assert vars(flaws[0]) == {
        "summary": "Sandbox Escape in IndexedDB",
        "cvss3": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
        "description": "A sandbox escape flaw was found in the IndexedDB component of the Chromium browser.\n\nUpstream bug(s):\n\nhttps://issues.chromium.org/issues/725032",
        "from_url": "https://chromereleases.googleblog.com/2017/06/stable-channel-update-for-desktop_15.html",
        "fixed_in": {"chromium-browser": ["59.0.3071.104"]},
        "cvss2": None,
        "advisory_id": None,
        "impact": "important",
        "cves": ["CVE-2017-5087"],
        "public_date": CHROME_2017_PUBLISHED,
    }
    assert vars(flaws[1]) == {
        "summary": "Out of bounds read in V8",
        "cvss3": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
        "description": "An out of bounds read flaw was found in the V8 component of the Chromium browser.\n\nUpstream bug(s):\n\nhttps://issues.chromium.org/issues/729991",
        "from_url": "https://chromereleases.googleblog.com/2017/06/stable-channel-update-for-desktop_15.html",
        "fixed_in": {"chromium-browser": ["59.0.3071.104"]},
        "cvss2": None,
        "advisory_id": None,
        "impact": "important",
        "cves": ["CVE-2017-5088"],
        "public_date": CHROME_2017_PUBLISHED,
    }
    assert vars(flaws[2]) == {
        "summary": "Domain spoofing in Omnibox",
        "cvss3": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
        "description": "A domain spoofing flaw was found in the Omnibox component of the Chromium browser.\n\nUpstream bug(s):\n\nhttps://issues.chromium.org/issues/714196",
        "from_url": "https://chromereleases.googleblog.com/2017/06/stable-channel-update-for-desktop_15.html",
        "fixed_in": {"chromium-browser": ["59.0.3071.104"]},
        "cvss2": None,
        "advisory_id": None,
        "impact": "moderate",
        "cves": ["CVE-2017-5089"],
        "public_date": CHROME_2017_PUBLISHED,
    }


@patch("advisory_parser.parsers.chrome.get_blog_post_dates")
@patch("advisory_parser.parsers.chrome.get_text_from_url")
def test_parser_multi_cve(get_text_from_url, get_blog_post_dates):
    get_text_from_url.return_value = load_test_data("chrome_2020-02-04.txt")
    published = datetime.datetime(2020, 2, 4, 19, 11, tzinfo=datetime.timezone.utc)
    get_blog_post_dates.return_value = (published, published)
    url = "https://chromereleases.googleblog.com/2017/06/stable-channel-update-for-desktop_15.html"
    flaws, warnings = parse_chrome_advisory(url)

    assert not warnings
    assert len(flaws) == 41
    assert flaws[5].cves == ["CVE-2019-19880", "CVE-2019-19925"]


@patch("advisory_parser.parsers.chrome.get_blog_post_dates")
@patch("advisory_parser.parsers.chrome.get_text_from_url")
def test_parser_falls_back_to_date_in_post_text(get_text_from_url, get_blog_post_dates):
    get_text_from_url.return_value = load_test_data("chrome_2017-06-15.txt")
    get_blog_post_dates.return_value = None
    url = "https://chromereleases.googleblog.com/2017/06/stable-channel-update-for-desktop_15.html"
    flaws, warnings = parse_chrome_advisory(url)

    assert not warnings
    # The date shown in the post text is in US Pacific time and June 15 is
    # during PDT (UTC-7), so Pacific midnight is 07:00 UTC.
    assert all(
        flaw.public_date == datetime.datetime(2017, 6, 15, 7, 0, tzinfo=datetime.timezone.utc)
        for flaw in flaws
    )


@patch("advisory_parser.parsers.chrome.get_blog_post_dates")
@patch("advisory_parser.parsers.chrome.get_text_from_url")
def test_parser_warns_when_post_edited_after_publication(get_text_from_url, get_blog_post_dates):
    get_text_from_url.return_value = load_test_data("chrome_2017-06-15.txt")
    # The real 2017-06-15 post was edited roughly 5.5 hours after publication.
    get_blog_post_dates.return_value = (CHROME_2017_PUBLISHED, CHROME_2017_UPDATED)
    url = "https://chromereleases.googleblog.com/2017/06/stable-channel-update-for-desktop_15.html"
    flaws, warnings = parse_chrome_advisory(url)

    assert len(warnings) == 1
    assert "edited after publication" in warnings[0]
    assert all(flaw.public_date == CHROME_2017_PUBLISHED for flaw in flaws)


@patch("advisory_parser.parsers.utils.get_request")
def test_get_blog_post_dates(get_request):
    get_request.return_value = load_test_data("chrome_blog_feed_2017-06-15.json").encode("utf-8")
    url = "https://chromereleases.googleblog.com/2017/06/stable-channel-update-for-desktop_15.html"

    published, updated = get_blog_post_dates(url)

    assert published == CHROME_2017_PUBLISHED
    assert updated == CHROME_2017_UPDATED

    # The feed must be queried against the canonical host with alt=json and
    # the post path as the filter.
    feed_url = get_request.call_args[0][0]
    assert feed_url == (
        "https://chromereleases.googleblog.com/feeds/posts/default"
        "?alt=json&path=/2017/06/stable-channel-update-for-desktop_15.html"
    )


@patch("advisory_parser.parsers.utils.get_request")
def test_get_blog_post_dates_queries_canonical_host_for_blogspot_urls(get_request):
    get_request.return_value = load_test_data("chrome_blog_feed_2017-06-15.json").encode("utf-8")
    url = "https://chromereleases.blogspot.com/2017/06/stable-channel-update-for-desktop_15.html"

    get_blog_post_dates(url)

    feed_url = get_request.call_args[0][0]
    assert feed_url.startswith("https://chromereleases.googleblog.com/feeds/posts/default")


@patch("advisory_parser.parsers.utils.get_request")
def test_get_blog_post_dates_returns_none_on_http_error(get_request):
    get_request.side_effect = AdvisoryParserGetContentException("Failed to GET ...")
    url = "https://chromereleases.googleblog.com/2017/06/stable-channel-update-for-desktop_15.html"

    assert get_blog_post_dates(url) is None


@patch("advisory_parser.parsers.utils.get_request")
def test_get_blog_post_dates_returns_none_on_feed_without_entries(get_request):
    get_request.return_value = b'{"feed": {}}'
    url = "https://chromereleases.googleblog.com/2017/06/stable-channel-update-for-desktop_15.html"

    assert get_blog_post_dates(url) is None
