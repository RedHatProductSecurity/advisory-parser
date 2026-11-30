# Copyright (c) 2017 Red Hat, Inc.
# Author: Martin Prpič,, Red Hat Product Security
# License: LGPLv3+

import re
import gzip
import json
import logging
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import urlopen, Request

from bs4 import BeautifulSoup

from advisory_parser.exceptions import AdvisoryParserGetContentException

logger = logging.getLogger(__name__)

CVE_REGEX = re.compile(r"CVE-\d{4}-\d{4,}")


def get_request(url):
    headers = {
        "User-Agent": "Advisory-Parser/1.0",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Encoding": "gzip, deflate",
    }
    request = Request(url, None, headers)
    try:
        res = urlopen(request, timeout=30)
        data = res.read()

        # Handle gzip-compressed responses
        if res.headers.get("Content-Encoding") == "gzip":
            data = gzip.decompress(data)
    except HTTPError as e:
        error_msg = "Failed to GET {} with status code: {}".format(url, e.code)
        raise AdvisoryParserGetContentException(error_msg)
    except URLError as e:
        error_msg = "Failed to establish connection to {}: {}".format(url, e.reason)
        raise AdvisoryParserGetContentException(error_msg)
    except ValueError:
        raise AdvisoryParserGetContentException("Invalid URL specified: {}".format(url))
    else:
        return data


def get_text_from_url(url):
    html = get_request(url)
    soup = BeautifulSoup(html, "html.parser")

    # Remove script and style tags and their contents
    for script in soup(["script", "style"]):
        script.decompose()

    text = soup.get_text()

    # Filter out blank lines and leading/trailing spaces
    text = "\n".join(line.strip() for line in text.splitlines() if line)

    return text


def find_tag_by_text(url, tag, text):
    html = get_request(url)
    soup = BeautifulSoup(html, "html.parser")
    return soup.find(tag, text=text)


def find_tag_by_id(url, tag, tag_id):
    html = get_request(url)
    soup = BeautifulSoup(html, "html.parser")
    return soup.findAll(tag, id=tag_id)


def _to_utc(dt):
    """Normalize a datetime to tz-aware UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def get_blog_post_dates(url):
    """Return the (published, updated) times of a Chrome Releases blog post.

    Both datetimes are tz-aware and normalized to UTC. The blog's HTML
    contains no JSON-LD and no ISO-8601 timestamps, so we use Blogger's
    per-post JSON feed instead. NOTE: alt=json is required -- the plain
    Atom feed redirects to FeedBurner, which drops the path filter and
    returns the 25 most recent posts.

    :param url: URL of the blog post; only its path is used, and it is
                always queried against the canonical googleblog.com host
                (which also covers chromereleases.blogspot.com URLs)
    :return: Tuple of (published, updated) datetimes, or None if the
             post's dates could not be determined
    """
    feed_url = (
        "https://chromereleases.googleblog.com/feeds/posts/default"
        "?alt=json&path={}".format(urlparse(url).path)
    )

    try:
        feed = json.loads(get_request(feed_url))
        entry = feed["feed"]["entry"][0]
        published = datetime.fromisoformat(entry["published"]["$t"])
        updated = datetime.fromisoformat(entry["updated"]["$t"])
    except (
        AdvisoryParserGetContentException,
        KeyError,
        IndexError,
        TypeError,
        ValueError,
        OSError,
    ) as e:
        logger.warning("Failed to look up blog post dates for %s: %r", url, e)
        return None

    return _to_utc(published), _to_utc(updated)
