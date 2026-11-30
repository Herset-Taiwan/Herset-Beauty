"""Offline conversion regression tests. Never imports app or contacts production."""
import ast
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from flask import Flask, jsonify
from meta_tracking import purchase_event, session_purchase

ROOT = Path(__file__).parent


def route_function(name, namespace):
    tree = ast.parse((ROOT / "app.py").read_text(encoding="utf-8-sig"))
    node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name)
    node.decorator_list = []
    exec(compile(ast.Module(body=[node], type_ignores=[]), "app.py", "exec"), namespace)
    return namespace[name]


class MetaTrackingTests(unittest.TestCase):
    def order(self, **overrides):
        return dict(id=123, member_id="member-A", payment_status="paid",
                    total_amount="1180.00", **overrides)

    def db(self, order):
        db = Mock()
        query = db.table.return_value.select.return_value
        query.eq.return_value.limit.return_value.execute.return_value.data = [order] if order else []
        return db

    def test_purchase_has_actual_value_currency_and_no_private_details(self):
        order = self.order()
        order.update(receiver_phone="private", receiver_name="private", product_name="private")
        event = purchase_event(order)
        self.assertEqual(set(event), {"event_id", "value", "currency"})
        self.assertEqual(event["value"], 1180)
        self.assertEqual(event["currency"], "TWD")
        self.assertEqual(len(event["event_id"]), 64)
        self.assertEqual(event["event_id"], purchase_event(order)["event_id"])

    def test_unpaid_failed_cancelled_and_invalid_amounts_never_count(self):
        for status in ("pending", "unpaid", "failed", "pending_confirm_failed", "cancelled"):
            order = self.order()
            order["payment_status"] = status
            self.assertIsNone(purchase_event(order))
        for amount in (None, "", "bad", "NaN", "Infinity", "-1"):
            order = self.order()
            order["total_amount"] = amount
            self.assertIsNone(purchase_event(order))
        self.assertIsNone(purchase_event(None))

    def test_paid_zero_total_is_valid(self):
        order = self.order()
        order["total_amount"] = 0
        self.assertEqual(purchase_event(order)["value"], 0)

    def test_no_session_does_not_query_or_accept_url_order(self):
        db = self.db(self.order())
        self.assertIsNone(session_purchase(db, {}))
        db.table.assert_not_called()

    def test_member_ownership_and_guest_cookie_binding(self):
        order = self.order()
        db = self.db(order)
        self.assertIsNotNone(session_purchase(db, {"meta_checkout_order_id": 123, "member_id": "member-A"}))
        self.assertIsNone(session_purchase(db, {"meta_checkout_order_id": 123, "member_id": "member-B"}))
        self.assertIsNone(session_purchase(db, {"meta_checkout_order_id": 123}))
        order["member_id"] = None
        db = self.db(order)
        self.assertIsNotNone(session_purchase(db, {"pending_order_id": 123}))
        self.assertIsNone(session_purchase(db, {"meta_checkout_order_id": 123}))
        db.table.return_value.update.assert_not_called()
        db.table.return_value.insert.assert_not_called()

    def test_member_legacy_checkout_trade_number(self):
        db = self.db(self.order())
        self.assertIsNotNone(session_purchase(db, {"current_trade_no": "trade", "member_id": "member-A"}))
        db.table.return_value.select.return_value.eq.assert_called_with("MerchantTradeNo", "trade")

    def test_tracking_failure_never_breaks_thank_you_page(self):
        fn = route_function("thank_you", {"session_purchase": Mock(side_effect=RuntimeError()),
            "supabase": Mock(), "session": {}, "app": Mock(),
            "render_template": lambda name, **values: (name, values)})
        self.assertEqual(fn(), ("thank_you.html", {"meta_purchase": None}))

    def test_status_is_read_only_cookie_bound_and_not_cacheable(self):
        app = Flask(__name__)
        loader = Mock(return_value=None)
        fn = route_function("meta_purchase_status", {"session_purchase": loader,
            "supabase": Mock(), "session": {}, "app": app, "jsonify": jsonify})
        with app.test_request_context('/meta/purchase-status?order_id=999'):
            result = fn()
        self.assertEqual(result.json, {"purchase": None})
        self.assertIn("no-store", result.headers["Cache-Control"])
        self.assertEqual(loader.call_args.args[1], {})

    def test_all_legacy_pixels_replaced_by_shared_include(self):
        for name in ("base", "product", "cart", "login", "register", "order_detail", "choose_payment", "thank_you", "landing_page"):
            source = (ROOT / "templates" / (name + ".html")).read_text(encoding="utf-8-sig")
            self.assertEqual(source.count("include '_meta_pixel.html'"), 1, name)
            self.assertNotIn("fbq('init'", source)
            self.assertNotIn("ev=Purchase", source)
        app = Flask(__name__)
        app.add_url_rule('/', endpoint='index', view_func=lambda: '')
        with app.test_request_context('/'):
            from flask import render_template
            html = render_template("thank_you.html", meta_purchase=None)
        self.assertIn('window.hersetMetaPurchase = null', html)
        self.assertNotIn("fbq('track', 'Purchase')", html)


if __name__ == "__main__":
    unittest.main()
