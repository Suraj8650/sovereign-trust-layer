import unittest
from html.parser import HTMLParser
from pathlib import Path


class WebsiteParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.ids = set()
        self.links = []
        self.tags = []
        self.title_text = []
        self.in_title = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.tags.append(tag)
        if attrs.get("id"):
            self.ids.add(attrs["id"])
        if tag == "a" and attrs.get("href"):
            self.links.append(attrs["href"])
        if tag == "title":
            self.in_title = True

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title:
            self.title_text.append(data)


class PublicWebsiteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.path = Path(__file__).resolve().parents[1] / "web" / "index.html"
        cls.html = cls.path.read_text(encoding="utf-8")
        cls.parser = WebsiteParser()
        cls.parser.feed(cls.html)
        cls.parser.close()

    def test_document_has_accessible_structure(self):
        self.assertIn("<!doctype html>", self.html.lower())
        self.assertIn('lang="en"', self.html)
        self.assertIn("viewport", self.html)
        self.assertIn("description", self.html)
        self.assertIn("main", self.parser.tags)
        self.assertIn("nav", self.parser.tags)
        self.assertTrue("".join(self.parser.title_text).strip())

    def test_internal_navigation_targets_exist(self):
        for href in self.parser.links:
            if href.startswith("#") and len(href) > 1:
                self.assertIn(href[1:], self.parser.ids, f"Missing anchor target: {href}")

    def test_external_links_use_https(self):
        for href in self.parser.links:
            if href.startswith("http://"):
                self.fail(f"External link must use HTTPS: {href}")

    def test_site_does_not_claim_customer_portal_is_live(self):
        self.assertIn("not live yet", self.html)
        self.assertIn("not a certification", self.html.lower())


if __name__ == "__main__":
    unittest.main()
