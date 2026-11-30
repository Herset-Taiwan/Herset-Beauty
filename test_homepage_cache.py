"""Offline regression tests; no credentials or production DB access needed."""
import ast
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from homepage_cache import PublicDataCache


def app_function(name, namespace):
    tree = ast.parse(Path(__file__).with_name("app.py").read_text(encoding="utf-8-sig"))
    node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name)
    node.decorator_list = []
    exec(compile(ast.Module(body=[node], type_ignores=[]), "app.py", "exec"), namespace)
    return namespace[name]


class HomepageCacheTests(unittest.TestCase):
    def test_homepage_reuses_catalog_but_not_cart_or_category(self):
        db = Mock()
        products = Mock()
        products.select.return_value.not_.is_.return_value.execute.return_value.data = [
            {"id": 1, "product_type": "bundle", "categories": ["A"], "options": []},
            {"id": 2, "categories": ["B"], "options": []},
        ]
        bundles = Mock()
        bundles.select.return_value.execute.return_value.data = [
            {"id": 10, "shell_product_id": 1, "price": 950, "compare_at": 1160}
        ]
        db.table.side_effect = lambda name: {"products": products, "bundles": bundles}[name]
        req = SimpleNamespace(args={"category": "A"})
        ns = {"request": req, "supabase": db,
              "_homepage_products_cache": PublicDataCache(30),
              "_homepage_bundles_cache": PublicDataCache(30),
              "session": {"cart": [{"qty": 2}]},
              "normalize_product_options": lambda options: options,
              "render_template": lambda template, **data: data,
              "get_active_banners": lambda: [], "app": Mock()}
        index = app_function("index", ns)
        first = index()
        self.assertEqual(first["cart_count"], 2)
        self.assertEqual(first["products"][0]["bundle_price"], 950)
        req.args = {"category": "B"}
        ns["session"] = {"cart": []}
        second = index()
        self.assertEqual(second["cart_count"], 0)
        self.assertEqual([p["id"] for p in second["products"]], [2])
        self.assertEqual(db.table.call_count, 2)
        products.select.return_value.not_.is_.assert_called_once_with("is_hidden", "true")

    def test_empty_data_is_cached_and_expires(self):
        cache = PublicDataCache(30)
        loader = Mock(return_value=[])
        with patch("homepage_cache.monotonic", return_value=100):
            self.assertEqual(cache.get(loader), [])
            self.assertEqual(cache.get(loader), [])
        loader.assert_called_once()
        with patch("homepage_cache.monotonic", return_value=131):
            cache.get(loader)
        self.assertEqual(loader.call_count, 2)

    def test_nested_product_changes_do_not_leak(self):
        loader = Mock(return_value=[{"options": [{"name": "Rose"}]}])
        cache = PublicDataCache(30)
        first = cache.get(loader)
        first[0]["options"][0]["name"] = "Changed"
        self.assertEqual(cache.get(loader)[0]["options"][0]["name"], "Rose")

    def test_failed_refresh_is_not_cached(self):
        cache = PublicDataCache(30)
        loader = Mock(side_effect=[RuntimeError("DB unavailable"), [1]])
        with self.assertRaises(RuntimeError):
            cache.get(loader)
        self.assertEqual(cache.get(loader), [1])

    def test_concurrent_visitors_share_one_load(self):
        cache = PublicDataCache(30)
        loader = Mock(return_value=[1])
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: cache.get(loader), range(40)))
        self.assertEqual(results, [[1]] * 40)
        loader.assert_called_once()

    def test_wallet_skips_assets_but_refreshes_home_cart_and_checkout(self):
        refresh = Mock()
        req = SimpleNamespace(endpoint="static", path="/static/photo.jpg")
        ns = {"request": req, "session": {"member_id": "member-A"},
              "_refresh_wallet_badge": refresh}
        hook = app_function("_ensure_wallet_badge", ns)
        hook()
        refresh.assert_not_called()
        for path in ("/", "/cart", "/checkout"):
            req.endpoint, req.path = "page", path
            hook()
        self.assertEqual(refresh.call_count, 3)
        refresh.assert_called_with("member-A")
        ns["session"] = {"member_id": "member-B"}
        hook()
        refresh.assert_called_with("member-B")
        ns["session"] = {}
        hook()
        self.assertEqual(ns["session"]["wallet_balance_cents"], 0)

    def test_reply_badge_uses_current_members_session(self):
        ns = {"session": {"has_new_reply": True}}
        badge = app_function("inject_has_new_reply", ns)
        self.assertEqual(badge(), {"has_new_reply": True})
        ns["session"] = {}
        self.assertEqual(badge(), {"has_new_reply": False})

    def test_banner_empty_result_uses_cache(self):
        db = Mock()
        query = db.table.return_value
        query.select.return_value.eq.return_value.order.return_value.execute.return_value.data = []
        ns = {"supabase": db, "_banner_cache": PublicDataCache(300)}
        banners = app_function("get_active_banners", ns)
        self.assertEqual(banners(), [])
        self.assertEqual(banners(), [])
        db.table.assert_called_once_with("banners")


if __name__ == "__main__":
    unittest.main()
