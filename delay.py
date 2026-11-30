import json
import re
import statistics
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo
import urllib.parse
import urllib.request

CVELIST_2026 = Path("/home/jshepher/projects/cvelistV5/cves/2026")
BLOG_TS_CACHE: dict[str, datetime] = {}


def get_blog_published_dt(url: str) -> datetime | None:
    """Return the publish time of a chromereleases.googleblog.com post.

    The blog's HTML contains no JSON-LD and no ISO-8601 timestamps, so we use
    Blogger's per-post JSON feed instead. NOTE: alt=json is required -- the
    plain Atom feed redirects to FeedBurner, which drops the path filter and
    returns the 25 most recent posts.
    """
    if url in BLOG_TS_CACHE:
        return BLOG_TS_CACHE[url]

    # Primary: per-post JSON feed with the exact ISO-8601 publish time.
    try:
        post_path = urllib.parse.urlparse(url).path
        feed_url = (
            "https://chromereleases.googleblog.com/feeds/posts/default"
            f"?alt=json&path={post_path}"
        )
        body = json.loads(
            urllib.request.urlopen(feed_url, timeout=30).read().decode("utf-8", "ignore")
        )
        entry = body["feed"]["entry"][0]
        dt = datetime.fromisoformat(entry["published"]["$t"])
        BLOG_TS_CACHE[url] = dt
        return dt
    except Exception as e:
        print(f"JSON feed lookup failed for {url}: {e!r}")

    # Fallback: day-precision date embedded in the post HTML microdata, e.g.
    #   <span class='publishdate' itemprop='datePublished'>Tuesday, January 13, 2026</span>
    # The blog displays dates in US Pacific time, so attach that tz to keep the
    # datetime offset-aware (CVE timestamps are UTC-aware).
    try:
        html = urllib.request.urlopen(url, timeout=30).read().decode("utf-8", "ignore")
        m = re.search(
            r"itemprop=['\"]datePublished['\"]\s*>\s*"
            r"([A-Za-z]+,\s+[A-Za-z]+\s+\d{1,2},\s+\d{4})",
            html,
        )
        if m:
            dt = datetime.strptime(m.group(1), "%A, %B %d, %Y").replace(
                tzinfo=ZoneInfo("America/Los_Angeles")
            )
            BLOG_TS_CACHE[url] = dt
            return dt
    except Exception as e:
        print(f"HTML fallback failed for {url}: {e!r}")

    return None


delays_hours: list[float] = []

for path in CVELIST_2026.rglob("CVE-2026-*.json"):
    data = json.loads(path.read_text())
    meta = data.get("cveMetadata", {})
    if meta.get("assignerShortName") != "Chrome" or meta.get("state") != "PUBLISHED":
        continue
    cve_pub = datetime.fromisoformat(meta["datePublished"].replace("Z", "+00:00"))
    refs = data.get("containers", {}).get("cna", {}).get("references", [])
    blog_url = next(
        (r["url"] for r in refs if "chromereleases.googleblog.com" in r.get("url", "")),
        None,
    )
    if not blog_url:
        continue
    blog_pub = get_blog_published_dt(blog_url)
    if blog_pub:
        delays_hours.append((cve_pub - blog_pub).total_seconds() / 3600.0)
    else:
        print("didn't find published_dt")

print(f"deploy hours len: {len(delays_hours)}")
delays_hours.sort()
if delays_hours:
    print(f"Sample size: {len(delays_hours)} CVEs")
    print(f"Mean delay:   {statistics.mean(delays_hours):.2f} hours")
    print(f"Median delay: {statistics.median(delays_hours):.2f} hours")
    print(f"P95 delay:    {delays_hours[int(len(delays_hours) * 0.95)]:.2f} hours")
    print(f"Max delay:    {max(delays_hours):.2f} hours")
else:
    print("No blog publish dates found; delay_hours is empty")
