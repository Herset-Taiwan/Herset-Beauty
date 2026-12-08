"""Read-only search metadata. Never reads customer, payment or wallet data."""
from decimal import Decimal, InvalidOperation
from html.parser import HTMLParser
from urllib.parse import quote, urljoin, urlsplit
from xml.etree import ElementTree as ET

from flask import request
from homepage_cache import PublicDataCache

SITE = "https://herset.co"
HOME_TITLE = "HERSET 呵設｜私密清潔慕斯、身體保養與生活香氛"
HOME_DESCRIPTION = "探索 HERSET 草本精油舒緩私密慕斯，依日常需求挑選私密清潔、身體保養與生活香氛商品。官網提供商品介紹、規格與購買資訊。"
PUBLIC_PAGES = {
    "/": (HOME_TITLE, HOME_DESCRIPTION),
    "/about": ("關於 HERSET 呵設｜品牌介紹", "認識 HERSET 的品牌理念，探索私密清潔、身體保養與生活香氛商品。"),
    "/contact": ("聯絡我們｜HERSET 呵設", "HERSET 官網聯絡資訊與客服管道，協助處理商品與訂購相關問題。"),
    "/payment": ("付款方式｜HERSET 呵設", "查看 HERSET 官網提供的付款方式與訂購說明。"),
    "/delivery": ("配送方式｜HERSET 呵設", "查看 HERSET 官網的配送方式、運費與收件相關說明。"),
    "/return": ("退貨退款說明｜HERSET 呵設", "查看 HERSET 商品退貨、退款與售後服務相關說明。"),
    "/privacy": ("隱私權政策｜HERSET 呵設", "了解 HERSET 官網的個人資料蒐集、使用與隱私保護說明。"),
    "/terms": ("服務條款｜HERSET 呵設", "查看 HERSET 官網購物及使用網站的服務條款。"),
}
PRIVATE_PREFIXES = ("/admin0363", "/admin", "/member", "/login", "/register",
                    "/cart", "/checkout", "/choose-payment", "/process_payment",
                    "/payment_cancel", "/ecpay", "/linepay", "/thank", "/order",
                    "/forgot", "/reset", "/verify", "/auth", "/analytics",
                    "/profile", "/get_profile", "/internal", "/logout", "/reorder")


class PlainText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts, self.hidden = [], 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.hidden += 1
        if tag in ("p", "div", "br", "li", "h1", "h2", "h3"):
            self.parts.append(" ")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self.hidden:
            self.hidden -= 1
        self.parts.append(" ")

    def handle_data(self, value):
        if not self.hidden:
            self.parts.append(value)


def plain_text(value, limit=160):
    parser = PlainText()
    parser.feed(str(value or ""))
    text = " ".join("".join(parser.parts).split())
    return text if len(text) <= limit else text[:limit - 1].rstrip() + "…"


def page_metadata(path):
    title, description = PUBLIC_PAGES.get(path, (HOME_TITLE, HOME_DESCRIPTION))
    return {"title": title, "description": description,
            "canonical": SITE + quote(path, safe="/"), "type": "website"}


def money(value):
    try:
        number = Decimal(str(value))
        return number if number.is_finite() and number >= 0 else None
    except (InvalidOperation, ValueError, TypeError):
        return None


def image_url(value):
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        url = urljoin(SITE + "/", value.strip())
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in ("https", "http") or not parts.netloc or parts.username or parts.password:
        return None
    return url


def product_metadata(product, bundle=None):
    """Build metadata from displayed catalog values without mutating them."""
    name = plain_text(product.get("name"), 120) or "HERSET 商品"
    description = plain_text(product.get("intro")) or f"{name}｜查看 HERSET 官網商品介紹、規格與購買資訊。"
    canonical = SITE + "/product/" + quote(str(product.get("id", "")), safe="")
    images = []
    values = [product.get("image")] + (product.get("images") if isinstance(product.get("images"), list) else [])
    for value in values:
        url = image_url(value)
        if url and url not in images:
            images.append(url)
    data = {"@context": "https://schema.org", "@type": "Product", "name": name,
            "description": description, "url": canonical}
    if images:
        data["image"] = images
    # No inferred manufacturer, reviews, sales counts or medical claims.
    price = money(product.get("price"))
    discounted = money(product.get("discount_price"))
    current = discounted if discounted else price
    prices = []
    if product.get("product_type") == "bundle":
        bundle_price = money((bundle or {}).get("price"))
        current = bundle_price if bundle_price else price
    else:
        options = product.get("options")
        if isinstance(options, list):
            for option in options:
                if not isinstance(option, dict):
                    if current is not None:
                        prices.append(current)
                    continue
                base = money(option.get("price"))
                discount = money(option.get("discount_price"))
                if base is not None and base > 0:
                    prices.append(discount if discount and discount < base else base)
                elif current is not None:
                    prices.append(current)
    if not prices and current is not None:
        prices = [current]
    if prices:
        offer = {"@type": "Offer", "priceCurrency": "TWD", "url": canonical,
                 "price": format(min(prices), "f")}
        if len(set(prices)) > 1:
            offer = {"@type": "AggregateOffer", "priceCurrency": "TWD", "url": canonical,
                     "lowPrice": format(min(prices), "f"), "highPrice": format(max(prices), "f"),
                     "offerCount": len(prices)}
        stock = money(product.get("stock"))
        if stock is not None:
            offer["availability"] = "https://schema.org/" + ("InStock" if stock > 0 else "OutOfStock")
        data["offers"] = offer
    result = {"title": f"{name}｜HERSET 呵設", "description": description,
              "canonical": canonical, "type": "product", "structured_data": data}
    if images:
        result["image"] = images[0]
    return result


def sitemap_xml(products):
    namespace = "http://www.sitemaps.org/schemas/sitemap/0.9"
    ET.register_namespace("", namespace)
    root = ET.Element("{" + namespace + "}urlset")
    urls = [SITE + path for path in PUBLIC_PAGES]
    urls.extend(SITE + "/product/" + quote(str(row["id"]), safe="")
                for row in products if row.get("id") is not None and row.get("is_hidden") is not True)
    for url in dict.fromkeys(urls):
        item = ET.SubElement(root, "{" + namespace + "}url")
        ET.SubElement(item, "{" + namespace + "}loc").text = url
    # Do not invent lastmod dates on pages whose modification time is unknown.
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


_sitemap_cache = PublicDataCache(300)


def public_sitemap(db):
    def load():
        rows, start = [], 0
        while True:
            batch = (db.table("products").select("id,is_hidden")
                     .not_.is_("is_hidden", "true").order("id")
                     .range(start, start + 499).execute().data or [])
            rows.extend(batch)
            if len(batch) < 500:
                return sitemap_xml(rows)
            start += 500
    return _sitemap_cache.get(load)


def register_seo(app):
    @app.context_processor
    def seo_context():
        return {"page_seo": page_metadata(request.path), "product_seo": product_metadata}

    @app.after_request
    def private_search_headers(response):
        if request.path.startswith(PRIVATE_PREFIXES):
            response.headers["X-Robots-Tag"] = "noindex, nofollow"
        return response
