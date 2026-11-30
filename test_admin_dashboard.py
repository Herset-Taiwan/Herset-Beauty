"""Offline admin regressions: no application import or production connections."""
import ast
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from flask import Flask, render_template, request, session


ROOT = Path(__file__).parent


def extract(name, namespace):
    tree = ast.parse((ROOT / "app.py").read_text(encoding="utf-8-sig"))
    node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name)
    node.decorator_list = []
    exec(compile(ast.Module(body=[node], type_ignores=[]), "app.py", "exec"), namespace)
    return namespace[name]


class Query:
    def __init__(self, db, table):
        self.db, self.table = db, table
        self.rows = deepcopy(db.rows.get(table, []))
        self.columns, self.bounds, self.count = "*", None, None

    def select(self, columns, count=None):
        self.columns, self.count = columns, count
        return self

    def order(self, column, desc=False):
        self.rows.sort(key=lambda r: str(r.get(column) or ""), reverse=desc)
        return self

    def range(self, start, end):
        self.bounds = (start, end)
        return self

    def limit(self, size):
        return self.range(0, size - 1)

    def in_(self, column, values):
        self.rows = [r for r in self.rows if r.get(column) in values]
        return self

    def or_(self, expression):
        if expression == "is_replied.eq.false,is_replied.is.null":
            self.rows = [r for r in self.rows if not r.get("is_replied")]
        else:
            raise AssertionError("Unexpected filter: " + expression)
        return self

    def execute(self):
        self.db.calls.append((self.table, self.columns, self.bounds, self.count))
        total = len(self.rows)
        rows = self.rows
        if self.bounds is not None:
            rows = rows[self.bounds[0]:self.bounds[1] + 1]
        if self.columns != "*":
            columns = [c.strip() for c in self.columns.split(",")]
            rows = [{c: r.get(c) for c in columns} for r in rows]
        return SimpleNamespace(data=rows, count=total if self.count else None)


class Database:
    def __init__(self, rows):
        self.rows, self.calls = rows, []

    def table(self, name):
        return Query(self, name)


class AdminDashboardTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__, template_folder=str(ROOT / "templates"))
        self.app.secret_key = "offline-test-only"
        self.db = Database({
            "products": [{"id": 1, "name": "Spray", "categories": ["Care"], "options": []}],
            "members": [{"id": "m1", "name": "Test", "account": "tester", "created_at": "2026-11-30T00:00:00Z"}],
            "orders": [{"id": "o1", "member_id": "m1", "status": "paid", "payment_status": "paid",
                        "created_at": "2026-11-30T00:00:00Z", "total_amount": 1180,
                        "affiliate_code": "Mini", "landing_page_id": 1}],
            "order_items": [{"order_id": "o1", "product_name": "Spray", "quantity": 2, "price": 590}],
            "wallet_credits": [{"related_order_id": "o1", "amount_cents": -10000},
                               {"related_order_id": "o1", "amount_cents": 2000}],
            "affiliates": [{"code": "mini", "name": "Partner"}],
            "messages": [{"id": 1, "member_id": "m1", "is_replied": False,
                          "type": "商品問題", "created_at": "2026-11-30T00:00:00Z"}],
        })
        self.ns = dict(session=session, request=request, supabase=self.db,
                       normalize_product_options=lambda value: value or [],
                       render_template=lambda template, **data: data,
                       redirect=lambda url: ("redirect", url), app=self.app)
        self.route = extract("admin_dashboard", self.ns)

    def run_tab(self, tab, seen=True, query=""):
        with self.app.test_request_context("/admin0363/dashboard?tab=" + tab + query):
            session.update(admin_logged_in=True, seen_orders=seen, seen_messages=seen)
            return self.route()

    def test_unauthorized_never_queries(self):
        with self.app.test_request_context("/admin0363/dashboard"):
            self.assertEqual(self.route(), ("redirect", "/admin0363"))
        self.assertEqual(self.db.calls, [])

    def test_products_does_not_load_customer_or_payment_records(self):
        data = self.run_tab("products")
        self.assertEqual([c[0] for c in self.db.calls], ["products", "bundles"])
        self.assertEqual(data["product_total_count"], 1)
        self.assertEqual(data["category_counts"], {"Care": 1})
        self.assertEqual(data["orders"], [])

    def test_members_search_and_pagination_are_preserved(self):
        data = self.run_tab("members", query="&member_keyword=test&member_page_size=1")
        self.assertEqual([c[0] for c in self.db.calls], ["members"])
        self.assertEqual(data["members"][0]["created_at"], "2026-11-30 08:00:00")
        self.assertEqual(data["member_total_count"], 1)
        self.assertEqual(data["member_total_pages"], 1)

    def test_orders_preserve_live_payment_wallet_and_fulfilment(self):
        data = self.run_tab("orders")
        self.assertEqual([c[0] for c in self.db.calls],
                         ["orders", "affiliates", "wallet_credits", "order_items", "members"])
        self.assertEqual(self.db.calls[0], ("orders", "*", (0, 19), "exact"))
        order = data["orders"][0]
        self.assertEqual(order["wallet_used_cents"], 8000)
        self.assertEqual(order["wallet_used_nt"], 80)
        self.assertEqual(order["payment_status"], "paid")
        self.assertEqual(order["total_amount"], 1180)
        self.assertEqual(order["affiliate_name_text"], "Partner")
        self.assertEqual(order["member"]["name"], "Test")
        self.assertEqual(data["order_total_count"], 1)
        self.db.rows["orders"][0]["payment_status"] = "refunded"
        self.assertEqual(self.run_tab("orders")["orders"][0]["payment_status"], "refunded")

    def test_orders_page_count_includes_rows_outside_page(self):
        data = self.run_tab("orders", query="&order_page=2&order_page_size=1")
        self.assertEqual(data["orders"], [])
        self.assertEqual(data["order_total_count"], 1)

    def test_messages_does_not_fetch_unused_5000_member_options(self):
        data = self.run_tab("messages")
        self.assertEqual([c[0] for c in self.db.calls], ["messages", "members"])
        self.assertEqual(data["messages"][0]["member_name"], "Test")
        self.assertEqual(data["unreplied_count"], 1)
        self.assertEqual(data["member_options"], [])

    def test_alerts_use_only_small_projections_on_other_tabs(self):
        data = self.run_tab("products", seen=False)
        self.assertTrue(data["new_order_alert"])
        self.assertTrue(data["new_message_alert"])
        self.assertIn(("orders", "status", (0, 19), None), self.db.calls)
        self.assertIn(("messages", "id", (0, 0), None), self.db.calls)
        self.assertNotIn("wallet_credits", [c[0] for c in self.db.calls])

    def test_invalid_tab_uses_products(self):
        self.assertEqual(self.run_tab("invalid")["tab"], "products")

    def test_all_tabs_render_with_empty_unselected_sections(self):
        self.ns["render_template"] = render_template
        for tab in ("products", "members", "orders", "messages"):
            with self.subTest(tab=tab):
                html = self.run_tab(tab)
                self.assertIn('<div id="' + tab + '"', html)
                self.assertIn("let allOrders =", html)

    def test_dashboard_does_not_check_frontend_reply_badge(self):
        db = Mock()
        hook = extract("check_member_messages", dict(request=request, session=session, supabase=db))
        with self.app.test_request_context("/admin0363/dashboard"):
            session.update(member_id="m1", has_new_reply=True)
            hook()
            self.assertTrue(session["has_new_reply"])
        db.table.assert_not_called()

    def test_wallet_badge_skips_only_dashboard_not_checkout(self):
        refresh = Mock()
        hook = extract("_ensure_wallet_badge", dict(request=request, session=session,
                                                   _refresh_wallet_badge=refresh))
        with self.app.test_request_context("/admin0363/dashboard"):
            session["member_id"] = "m1"
            hook()
        refresh.assert_not_called()
        with self.app.test_request_context("/checkout"):
            session["member_id"] = "m1"
            hook()
        refresh.assert_called_once_with("m1")


if __name__ == "__main__":
    unittest.main()
