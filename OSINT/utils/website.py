import requests
import socket
import re
import time

from bs4 import BeautifulSoup
from urllib.parse import urlparse, urljoin


# ---------------------------------------------------
# Helper Functions
# ---------------------------------------------------

def get_meta_content(soup, attrs):
    tag = soup.find("meta", attrs=attrs)
    if tag:
        return tag.get("content", "Not Found")
    return "Not Found"


def detect_technology(headers, html):
    technologies = []

    html = html.lower()

    server = headers.get("Server", "").lower()
    powered = headers.get("X-Powered-By", "").lower()

    if "cloudflare" in server:
        technologies.append("Cloudflare")

    if "nginx" in server:
        technologies.append("Nginx")

    if "apache" in server:
        technologies.append("Apache")

    if "iis" in server:
        technologies.append("Microsoft IIS")

    if "php" in powered:
        technologies.append("PHP")

    signatures = {
        "WordPress": "wp-content",
        "Bootstrap": "bootstrap",
        "jQuery": "jquery",
        "React": "react",
        "Vue.js": "vue",
        "Angular": "angular",
        "Tailwind CSS": "tailwind",
        "Google Analytics": "gtag(",
        "Google Tag Manager": "googletagmanager",
        "Font Awesome": "font-awesome"
    }

    for tech, signature in signatures.items():
        if signature.lower() in html:
            technologies.append(tech)

    return sorted(list(set(technologies)))


def check_resource(url):
    """
    Check if robots.txt or sitemap.xml exists.
    """

    try:
        response = requests.get(url, timeout=5)

        if response.status_code == 200:
            return True

    except:
        pass

    return False


def security_headers(headers):

    lower = {k.lower() for k in headers.keys()}

    return {

        "Strict-Transport-Security":
            "strict-transport-security" in lower,

        "Content-Security-Policy":
            "content-security-policy" in lower,

        "X-Frame-Options":
            "x-frame-options" in lower,

        "X-Content-Type-Options":
            "x-content-type-options" in lower,

        "Referrer-Policy":
            "referrer-policy" in lower,

        "Permissions-Policy":
            "permissions-policy" in lower,

        "Cross-Origin-Resource-Policy":
            "cross-origin-resource-policy" in lower
    }


def calculate_security_score(headers, https_enabled, robots, sitemap):

    score = 0

    if https_enabled:
        score += 20

    if robots:
        score += 10

    if sitemap:
        score += 10

    for present in headers.values():
        if present:
            score += 10

    if score > 100:
        score = 100

    return score


# ---------------------------------------------------
# Main Analyzer
# ---------------------------------------------------

def analyze_website(url):

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    browser_headers = {

        "User-Agent":
        (
            "Mozilla/5.0 "
            "(Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 "
            "Chrome/126.0 Safari/537.36"
        )

    }

    start = time.time()

    response = requests.get(

        url,

        headers=browser_headers,

        timeout=10,

        allow_redirects=True

    )

    elapsed = round(time.time() - start, 3)

    response.raise_for_status()

    soup = BeautifulSoup(response.text, "html.parser")

    parsed = urlparse(response.url)

    domain = parsed.netloc

    hostname = parsed.hostname

    https_enabled = response.url.startswith("https://")

    try:
        ip = socket.gethostbyname(hostname)
    except:
        ip = "Unavailable"

    robots = check_resource(
        urljoin(response.url, "/robots.txt")
    )

    sitemap = check_resource(
        urljoin(response.url, "/sitemap.xml")
    )

    technologies = detect_technology(
        response.headers,
        response.text
    )

    sec_headers = security_headers(
        response.headers
    )

    security_score = calculate_security_score(
        sec_headers,
        https_enabled,
        robots,
        sitemap
    )

    title = (
        soup.title.string.strip()
        if soup.title
        else "Not Found"
    )

    description = get_meta_content(
        soup,
        {"name": "description"}
    )

    keywords = get_meta_content(
        soup,
        {"name": "keywords"}
    )

    robots_meta = get_meta_content(
        soup,
        {"name": "robots"}
    )

    generator = get_meta_content(
        soup,
        {"name": "generator"}
    )

    language = (
        soup.html.get("lang")
        if soup.html
        else "Unknown"
    )

    charset = "Unknown"

    charset_tag = soup.find("meta", charset=True)

    if charset_tag:
        charset = charset_tag["charset"]

    canonical = "Not Found"

    link = soup.find("link", rel="canonical")

    if link:
        canonical = link.get("href")

    favicon = "Not Found"

    icon = soup.find(
        "link",
        rel=lambda x: x and "icon" in x.lower()
    )

    if icon:
        favicon = urljoin(
            response.url,
            icon.get("href")
        )


    # ---------------------------------------------------
    # Open Graph Metadata
    # ---------------------------------------------------

    open_graph = {}

    for tag in soup.find_all("meta"):
        prop = tag.get("property")

        if prop and prop.startswith("og:"):
            open_graph[prop] = tag.get("content", "")

    # ---------------------------------------------------
    # Twitter Cards
    # ---------------------------------------------------

    twitter_cards = {}

    for tag in soup.find_all("meta"):
        name = tag.get("name")

        if name and name.startswith("twitter:"):
            twitter_cards[name] = tag.get("content", "")

    # ---------------------------------------------------
    # Email Extraction
    # ---------------------------------------------------

    emails = sorted(
        list(
            set(
                re.findall(
                    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
                    response.text
                )
            )
        )
    )

    # ---------------------------------------------------
    # Phone Number Extraction
    # ---------------------------------------------------

    phones = sorted(
        list(
            set(
                re.findall(
                    r"\+?\d[\d\s().-]{7,}\d",
                    response.text
                )
            )
        )
    )

    # ---------------------------------------------------
    # Link Analysis
    # ---------------------------------------------------

    internal_links = []
    external_links = []

    for tag in soup.find_all("a", href=True):

        href = urljoin(response.url, tag["href"])

        if urlparse(href).netloc == domain:
            internal_links.append(href)
        else:
            external_links.append(href)

    internal_links = sorted(set(internal_links))
    external_links = sorted(set(external_links))

    # ---------------------------------------------------
    # Security Recommendations
    # ---------------------------------------------------

    recommendations = []

    if not https_enabled:
        recommendations.append(
            "Enable HTTPS to encrypt communication."
        )

    if not robots:
        recommendations.append(
            "robots.txt file is missing."
        )

    if not sitemap:
        recommendations.append(
            "sitemap.xml file is missing."
        )

    if not sec_headers["Content-Security-Policy"]:
        recommendations.append(
            "Add a Content-Security-Policy header."
        )

    if not sec_headers["Strict-Transport-Security"]:
        recommendations.append(
            "Enable HSTS (Strict-Transport-Security)."
        )

    if not sec_headers["X-Frame-Options"]:
        recommendations.append(
            "Add X-Frame-Options to prevent clickjacking."
        )

    if not sec_headers["X-Content-Type-Options"]:
        recommendations.append(
            "Add X-Content-Type-Options to prevent MIME sniffing."
        )

    if not sec_headers["Referrer-Policy"]:
        recommendations.append(
            "Configure a Referrer-Policy header."
        )

    if not recommendations:
        recommendations.append(
            "No major security issues detected."
        )

    # ---------------------------------------------------
    # Risk Level
    # ---------------------------------------------------

    if security_score >= 85:
        risk = "Low"

    elif security_score >= 60:
        risk = "Medium"

    else:
        risk = "High"

    # ---------------------------------------------------
    # Return JSON
    # ---------------------------------------------------

    return {

        "requested_url": url,

        "final_url": response.url,

        "status_code": response.status_code,

        "response_time": f"{elapsed} sec",

        "ip_address": ip,

        "title": title,

        "description": description,

        "keywords": keywords,

        "robots": robots_meta,

        "generator": generator,

        "charset": charset,

        "language": language,

        "canonical": canonical,

        "favicon": favicon,

        "https_enabled": https_enabled,

        "robots_txt": robots,

        "sitemap_xml": sitemap,

        "technologies": technologies,

        "security_headers": sec_headers,

        "security_score": security_score,

        "risk_level": risk,

        "recommendations": recommendations,

        "open_graph": open_graph,

        "twitter_cards": twitter_cards,

        "emails": emails,

        "phone_numbers": phones,

        "internal_links": internal_links,

        "external_links": external_links,

        "http_headers": dict(response.headers)
    }