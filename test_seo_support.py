"""Offline SEO regressions: never imports app or connects to production."""
from copy import deepcopy
import json
from pathlib import Path
import re
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from xml.etree import ElementTree as ET

from flask import Flask, Response, render_template

from homepage_cache import PublicDataCache
from seo_support import (HOME_TITLE, SITE, image_url, page_metadata, plain_text,
                         product_metadata, public_sitemap, register_seo, sitemap_xml)
from test_admin_dashboard import extract


ROOT = Path(__file__).parent


class SeoTests(unittest.TestCase):
    def setUp(self):
        self.product = dict(id=7, name='私密慕斯 "Rose"', intro="<p>日常清潔</p><p>商品介紹</p>",
                            price=720, discount_price=600, stock=3, options=[],
                            image="/static/uploads/rose.jpg", images=[], product_type="single")
        self.app = Flask(__name__, template_folder=str(ROOT / "templates"))
        self.app.secret_key = "offline-seo-only"
        register_seo(self.app)

    def test_product_reads_but_never_mutates_catalog(self):
        original = deepcopy(self.product)
        seo = product_metadata(self.product)
        self.assertEqual(seo["canonical"], SITE + "/product/7")
        self.assertEqual(seo["description"], "日常清潔 商品介紹")
        self.assertEqual(seo["structured_data"]["offers"]["price"], "600")
        self.assertEqual(seo["structured_data"]["offers"]["availability"], "https://schema.org/InStock")
        self.assertEqual(self.product, original)
        for invented in ("aggregateRating", "review", "gtin", "brand"):
            self.assertNotIn(invented, seo["structured_data"])

    def test_option_price_range_matches_selectable_prices(self):
        self.product["options"] = [{"name": "50mL", "price": 350, "discount_price": None},
                                   {"name": "120mL", "price": 720, "discount_price": 600}]
        offer = product_metadata(self.product)["structured_data"]["offers"]
        self.assertEqual(offer["@type"], "AggregateOffer")
        self.assertEqual((offer["lowPrice"], offer["highPrice"], offer["offerCount"]), ("350", "600", 2))

    def test_unpriced_legacy_options_keep_product_price(self):
        for options in (["Rose", "Herb"], [{"name": "Rose", "price": None}], "Rose,Herb"):
            self.product["options"] = options
            self.assertEqual(product_metadata(self.product)["structured_data"]["offers"]["price"], "600")

    def test_invalid_option_discount_does_not_replace_base(self):
        self.product["options"] = [{"name": "Rose", "price": 350, "discount_price": 900}]
        self.assertEqual(product_metadata(self.product)["structured_data"]["offers"]["price"], "350")

    def test_bundle_price_takes_precedence_without_changing_bundle(self):
        self.product["product_type"] = "bundle"
        bundle = {"price": 950, "compare_at": 1160}
        original = deepcopy(bundle)
        self.assertEqual(product_metadata(self.product, bundle)["structured_data"]["offers"]["price"], "950")
        self.assertEqual(bundle, original)

    def test_unknown_stock_omits_availability_and_zero_is_out_of_stock(self):
        self.product["stock"] = None
        self.assertNotIn("availability", product_metadata(self.product)["structured_data"]["offers"])
        self.product["stock"] = 0
        self.assertEqual(product_metadata(self.product)["structured_data"]["offers"]["availability"], "https://schema.org/OutOfStock")

    def test_invalid_prices_are_not_published_as_fake_zero(self):
        for value in (None, "bad", "NaN", "Infinity", -1):
            self.product.update(price=value, discount_price=None)
            self.assertNotIn("offers", product_metadata(self.product)["structured_data"])

    def test_description_strips_markup_and_scripts_and_limits_length(self):
        self.assertEqual(plain_text('<p>A &amp; B</p><script>secret</script><style>hidden</style>'), "A & B")
        self.assertLessEqual(len(plain_text("文" * 300)), 160)
        self.product["intro"] = "<img src='x'>"
        self.assertIn("商品介紹", product_metadata(self.product)["description"])

    def test_only_http_images_and_no_duplicate_images(self):
        for value in ("javascript:alert(1)", "data:image/png;base64,test", "http://[bad", "https://user:secret@example.com/a"):
            self.assertIsNone(image_url(value))
        self.product["images"] = [self.product["image"], "https://cdn.example.com/second.jpg"]
        self.assertEqual(len(product_metadata(self.product)["structured_data"]["image"]), 2)

    def test_metadata_escapes_html_and_json_script_injection(self):
        self.product["name"] = '</script><script>alert("x")</script>Rose'
        self.product["intro"] = '&lt;/script&gt;&lt;script&gt;alert(1)&lt;/script&gt;'
        seo = product_metadata(self.product)
        with self.app.test_request_context("/product/7?utm_source=fb&ref=Mini"):
            html = render_template("_seo_head.html", seo=seo)
        self.assertNotIn('<script>alert', html)
        self.assertNotIn("utm_source", html)
        raw = re.search(r'<script type="application/ld\+json">(.*?)</script>', html, re.S).group(1)
        self.assertEqual(json.loads(raw)["@type"], "Product")
        self.assertIn('rel="canonical" href="https://herset.co/product/7"', html)

    def test_home_and_public_page_metadata_are_distinct(self):
        self.assertEqual(page_metadata("/")["title"], HOME_TITLE)
        self.assertNotEqual(page_metadata("/about")["description"], page_metadata("/")["description"])

    def test_private_headers_do_not_change_checkout_payload_or_status(self):
        for path in ("/admin0363/dashboard", "/cart", "/member/wallet", "/choose-payment",
                     "/linepay/confirm", "/ecpay/return", "/order-history", "/profile-data", "/thank-you"):
            with self.app.test_request_context(path):
                response = self.app.process_response(Response("original", status=201))
                self.assertEqual(response.headers["X-Robots-Tag"], "noindex, nofollow")
                self.assertEqual(response.get_data(as_text=True), "original")
                self.assertEqual(response.status_code, 201)
        for path in ("/", "/product/7", "/payment", "/about"):
            with self.app.test_request_context(path):
                self.assertNotIn("X-Robots-Tag", self.app.process_response(Response("ok")).headers)

    def test_sitemap_contains_only_public_pages_and_visible_products(self):
        xml = sitemap_xml([{"id": 7}, {"id": 8, "is_hidden": True}, {"id": 9, "is_hidden": False}, {"id": 7}])
        root = ET.fromstring(xml)
        urls = [node.text for node in root.findall(".//{*}loc")]
        self.assertEqual(len(urls), len(set(urls)))
        self.assertIn(SITE + "/product/7", urls)
        self.assertNotIn(SITE + "/product/8", urls)
        self.assertIn(SITE + "/product/9", urls)
        for path in ("/cart", "/login", "/admin0363", "/member/wallet", "/thank-you"):
            self.assertNotIn(SITE + path, urls)
        self.assertNotIn(b"lastmod", xml)

    def test_sitemap_paginates_minimal_public_fields_and_caches(self):
        db = Mock()
        query = db.table.return_value.select.return_value.not_.is_.return_value.order.return_value
        query.range.return_value.execute.side_effect = [SimpleNamespace(data=[{"id": i} for i in range(500)]),
                                                        SimpleNamespace(data=[{"id": 501}])]
        with patch("seo_support._sitemap_cache", PublicDataCache(300)):
            first = public_sitemap(db)
            self.assertEqual(public_sitemap(db), first)
        self.assertEqual(query.range.call_count, 2)
        self.assertEqual(query.range.call_args_list[0].args, (0, 499))
        self.assertEqual(query.range.call_args_list[1].args, (500, 999))
        self.assertEqual(db.table.return_value.select.call_count, 2)
        self.assertTrue(all(call.args == ("id,is_hidden",) for call in db.table.return_value.select.call_args_list))
        self.assertEqual({call.args[0] for call in db.table.call_args_list}, {"products"})

    def test_failed_sitemap_load_is_not_cached_and_recovers(self):
        db = Mock()
        query = db.table.return_value.select.return_value.not_.is_.return_value.order.return_value.range.return_value
        query.execute.side_effect = [RuntimeError("offline"), SimpleNamespace(data=[])]
        with patch("seo_support._sitemap_cache", PublicDataCache(300)):
            with self.assertRaises(RuntimeError):
                public_sitemap(db)
            self.assertIn(b"urlset", public_sitemap(db))

    def test_sitemap_route_returns_xml_or_retryable_failure(self):
        provider = Mock(return_value=sitemap_xml([]))
        route = extract("sitemap", dict(public_sitemap=provider, supabase=Mock(), app=self.app, Response=Response))
        with self.app.test_request_context("/sitemap.xml"):
            self.assertEqual(route().mimetype, "application/xml")
            provider.side_effect = RuntimeError("private detail")
            response = route()
            self.assertEqual(response.status_code, 503)
            self.assertEqual(response.headers["Retry-After"], "300")
            self.assertNotIn("private detail", response.get_data(as_text=True))

    def test_product_template_renders_metadata_without_extra_db_work(self):
        product = dict(self.product, tags=[], video="", spec="", ingredient="")
        with self.app.test_request_context("/product/7?ref=Mini"):
            html = render_template("product.html", product=product, bundle=None, cart_count=0,
                                   total_mode=False, required_total=0, pool_products=[], slot_allowed={})
        self.assertIn('rel="canonical" href="https://herset.co/product/7"', html)
        self.assertIn('application/ld+json', html)
        self.assertIn('class="product-title"', html)

    def test_robots_points_to_canonical_host(self):
        robots = (ROOT / "robots.txt").read_text(encoding="utf-8-sig")
        self.assertIn("Sitemap: https://herset.co/sitemap.xml", robots)
        self.assertNotIn("www.herset.co", robots)


if __name__ == "__main__":
    unittest.main()
