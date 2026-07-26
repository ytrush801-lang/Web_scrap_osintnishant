# api.py
#
# Safe wrapper around web_fucker.py for authorized/owned websites.
# Install:
#   pip install fastapi uvicorn
#
# Run:
#   python api.py
#
# API:
#   GET  /health
#   POST /extract
#
# Example:
#   curl -X POST http://127.0.0.1:8000/extract \
#        -H "Content-Type: application/json" \
#        -d '{"url":"https://example.com"}'

import os
import re
import json
import time
import hashlib
import ssl
import threading
import urllib.request
import urllib.parse
import html.parser

from datetime import datetime
from pathlib import Path
from urllib.parse import urljoin, urlparse, urldefrag

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field, HttpUrl


# ============================================================
# CONFIG
# ============================================================

APP_NAME = "Website Extractor API"
VERSION = "1.0.0"

BASE_OUTPUT = Path("api_output")
BASE_OUTPUT.mkdir(exist_ok=True)

MAX_DEPTH = 2
MAX_FILES = 100
REQUEST_TIMEOUT = 10


# ============================================================
# API
# ============================================================

app = FastAPI(
    title=APP_NAME,
    version=VERSION,
    description="Website resource extractor for authorized targets."
)


class ExtractRequest(BaseModel):
    url: HttpUrl
    max_depth: int = Field(default=2, ge=0, le=3)


# ============================================================
# HTML PARSER
# ============================================================

class SimpleHTMLParser(html.parser.HTMLParser):

    def __init__(self):
        super().__init__()

        self.links = []
        self.scripts = []
        self.styles = []
        self.images = []

    def handle_starttag(self, tag, attrs):

        attrs = dict(attrs)

        if tag == "a" and attrs.get("href"):
            self.links.append(attrs["href"])

        elif tag == "script" and attrs.get("src"):
            self.scripts.append(attrs["src"])

        elif tag == "link":
            href = attrs.get("href")
            rel = attrs.get("rel", "")

            if href and "stylesheet" in rel:
                self.styles.append(href)

        elif tag in ("img", "source") and attrs.get("src"):
            self.images.append(attrs["src"])

        elif tag == "iframe" and attrs.get("src"):
            self.links.append(attrs["src"])


# ============================================================
# EXTRACTOR
# ============================================================

class WebsiteExtractor:

    FILE_EXTENSIONS = {

        "html": [
            ".html", ".htm"
        ],

        "css": [
            ".css"
        ],

        "js": [
            ".js", ".mjs"
        ],

        "images": [
            ".jpg", ".jpeg", ".png",
            ".gif", ".svg", ".webp",
            ".bmp", ".ico"
        ],

        "pdf": [
            ".pdf"
        ],

        "documents": [
            ".doc", ".docx",
            ".xls", ".xlsx",
            ".ppt", ".pptx",
            ".txt"
        ],

        "media": [
            ".mp3", ".mp4",
            ".webm", ".wav",
            ".ogg"
        ],

        "fonts": [
            ".ttf", ".otf",
            ".woff", ".woff2"
        ],

        "json": [
            ".json"
        ],

        "xml": [
            ".xml", ".rss", ".atom"
        ]
    }

    def __init__(self, target_url, max_depth=2):

        self.target_url = str(target_url)
        self.parsed = urlparse(self.target_url)

        self.domain = self.parsed.netloc.lower()

        self.max_depth = max_depth

        timestamp = datetime.now().strftime(
            "%Y%m%d_%H%M%S_%f"
        )

        safe_domain = re.sub(
            r"[^a-zA-Z0-9._-]",
            "_",
            self.domain
        )

        self.output_dir = (
            BASE_OUTPUT /
            f"{safe_domain}_{timestamp}"
        )

        self.output_dir.mkdir(
            parents=True,
            exist_ok=True
        )

        self.visited = set()
        self.downloaded_hashes = set()

        self.files = []

        self.stats = {
            "found": 0,
            "downloaded": 0,
            "failed": 0,
            "bytes": 0
        }

    # --------------------------------------------------------

    def same_domain(self, url):

        try:
            parsed = urlparse(url)

            return (
                parsed.scheme in ("http", "https")
                and parsed.netloc.lower() == self.domain
            )

        except Exception:

            return False

    # --------------------------------------------------------

    def fetch(self, url):

        headers = {
            "User-Agent":
                "Mozilla/5.0 "
                "(compatible; AuthorizedWebsiteExtractor/1.0)",
            "Accept": "*/*"
        }

        request = urllib.request.Request(
            url,
            headers=headers
        )

        context = ssl.create_default_context()

        try:

            with urllib.request.urlopen(
                request,
                timeout=REQUEST_TIMEOUT,
                context=context
            ) as response:

                content = response.read()

                content_type = (
                    response.headers
                    .get("Content-Type", "")
                    .lower()
                )

                return content, content_type

        except Exception:

            return None, ""

    # --------------------------------------------------------

    def file_type(self, url, content_type=""):

        path = urlparse(url).path.lower()

        for category, extensions in self.FILE_EXTENSIONS.items():

            for extension in extensions:

                if path.endswith(extension):
                    return category

        if "text/html" in content_type:
            return "html"

        if "text/css" in content_type:
            return "css"

        if "javascript" in content_type:
            return "js"

        if "json" in content_type:
            return "json"

        return "other"

    # --------------------------------------------------------

    def filename(self, url):

        path = urlparse(url).path

        name = os.path.basename(path)

        if not name:
            name = "index.html"

        name = name.split("?")[0]

        name = re.sub(
            r'[^a-zA-Z0-9._-]',
            "_",
            name
        )

        return name[:180]

    # --------------------------------------------------------

    def save(self, url, content, content_type):

        digest = hashlib.sha256(content).hexdigest()

        if digest in self.downloaded_hashes:
            return None

        self.downloaded_hashes.add(digest)

        category = self.file_type(
            url,
            content_type
        )

        directory = self.output_dir / category

        directory.mkdir(
            parents=True,
            exist_ok=True
        )

        filename = self.filename(url)

        destination = directory / filename

        # Avoid filename collisions.
        if destination.exists():

            stem = destination.stem
            suffix = destination.suffix

            destination = (
                directory /
                f"{stem}_{digest[:8]}{suffix}"
            )

        try:

            destination.write_bytes(content)

        except Exception:

            self.stats["failed"] += 1

            return None

        size = len(content)

        self.stats["downloaded"] += 1
        self.stats["bytes"] += size

        record = {
            "url": url,
            "filename": destination.name,
            "category": category,
            "size": size,
            "sha256": digest
        }

        self.files.append(record)

        return record

    # --------------------------------------------------------

    def extract_links(self, content, base_url):

        try:

            text = content.decode(
                "utf-8",
                errors="ignore"
            )

            parser = SimpleHTMLParser()

            parser.feed(text)

            raw_links = (
                parser.links +
                parser.scripts +
                parser.styles +
                parser.images
            )

            result = set()

            for raw in raw_links:

                absolute = urljoin(
                    base_url,
                    raw
                )

                absolute = urldefrag(
                    absolute
                )[0]

                if self.same_domain(absolute):
                    result.add(absolute)

            return result

        except Exception:

            return set()

    # --------------------------------------------------------

    def crawl(self, url, depth=0):

        if depth > self.max_depth:
            return

        if url in self.visited:
            return

        if len(self.files) >= MAX_FILES:
            return

        if not self.same_domain(url):
            return

        self.visited.add(url)

        content, content_type = self.fetch(url)

        if not content:
            self.stats["failed"] += 1
            return

        self.stats["found"] += 1

        saved = self.save(
            url,
            content,
            content_type
        )

        # Only parse HTML pages.
        if (
            "text/html" not in content_type
            and not urlparse(url).path.endswith(
                (".html", ".htm")
            )
        ):
            return

        links = self.extract_links(
            content,
            url
        )

        for link in links:

            if len(self.files) >= MAX_FILES:
                break

            self.crawl(
                link,
                depth + 1
            )

    # --------------------------------------------------------

    def run(self):

        started = time.time()

        self.crawl(
            self.target_url,
            depth=0
        )

        elapsed = round(
            time.time() - started,
            3
        )

        report = {

            "target_url":
                self.target_url,

            "domain":
                self.domain,

            "completed_at":
                datetime.now().isoformat(),

            "duration_seconds":
                elapsed,

            "output_directory":
                str(self.output_dir),

            "stats":
                self.stats,

            "files":
                self.files
        }

        report_path = (
            self.output_dir /
            "report.json"
        )

        report_path.write_text(
            json.dumps(
                report,
                indent=2
            ),
            encoding="utf-8"
        )

        return report


# ============================================================
# API ENDPOINTS
# ============================================================

@app.get("/")
def root():

    return {
        "name": APP_NAME,
        "version": VERSION,
        "status": "online"
    }


@app.get("/health")
def health():

    return {
        "status": "ok",
        "service": APP_NAME,
        "time": datetime.now().isoformat()
    }


@app.post("/extract")
def extract(request: ExtractRequest):

    url = str(request.url)

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise HTTPException(
            status_code=400,
            detail="Only HTTP/HTTPS URLs are supported."
        )

    extractor = WebsiteExtractor(
        url,
        max_depth=request.max_depth
    )

    try:

        result = extractor.run()

        return {
            "success": True,
            "result": result
        }

    except Exception as exc:

        raise HTTPException(
            status_code=500,
            detail=f"Extraction failed: {exc}"
        )


# ============================================================
# LOCAL SERVER
# ============================================================

if __name__ == "__main__":

    import uvicorn

    uvicorn.run(
        "api:app",
        host="127.0.0.1",
        port=8000,
        reload=False
    )