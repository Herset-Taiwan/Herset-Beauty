"""Announcement feedback regressions; no production app import or DB access."""
from pathlib import Path
import unittest
from unittest.mock import Mock

from flask import Flask, flash, get_flashed_messages, redirect, render_template, request, session

from test_admin_dashboard import extract


class AnnouncementNoticeTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__, template_folder=str(Path(__file__).parent / "templates"))
        self.app.secret_key = "offline-announcement-test"
        self.db = Mock()
        ns = dict(session=session, request=request, redirect=redirect, flash=flash,
                  render_template=render_template, supabase=self.db)
        for name in ("_admin_required", "_none_if_blank", "admin_features_announcements",
                     "admin_announcement_create", "admin_announcement_update", "admin_announcement_edit"):
            extract(name, ns)
        self.app.add_url_rule("/admin0363/announcements", view_func=ns["admin_announcement_create"], methods=["POST"])
        self.app.add_url_rule("/admin0363/announcements/<int:ann_id>/update", view_func=ns["admin_announcement_update"], methods=["POST"])
        self.app.add_url_rule("/admin0363/announcements/<int:ann_id>/edit", view_func=ns["admin_announcement_edit"])
        self.app.add_url_rule("/admin0363/features/announcements", view_func=ns["admin_features_announcements"])
        self.app.add_url_rule("/frontend-probe", view_func=lambda: "|".join(str(m) for m in get_flashed_messages()))
        self.client = self.app.test_client()
        with self.client.session_transaction() as state:
            state["admin_logged_in"] = True

    def test_create_displays_once_in_admin_and_not_frontend(self):
        response = self.client.post("/admin0363/announcements", data={"title": "Test", "is_active": "on"}, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("公告已新增", response.get_data(as_text=True))
        self.db.table.return_value.insert.assert_called_once_with(dict(title="Test", content="", start_at=None, end_at=None, is_active=True))
        self.assertNotIn("公告已新增", self.client.get("/admin0363/features/announcements").get_data(as_text=True))
        self.assertEqual(self.client.get("/frontend-probe").get_data(as_text=True), "")

    def test_update_displays_in_admin_without_leaking(self):
        response = self.client.post("/admin0363/announcements/7/update", data={"title": "Updated"}, follow_redirects=True)
        self.assertIn("公告已更新", response.get_data(as_text=True))
        self.db.table.return_value.update.return_value.eq.assert_called_once_with("id", 7)
        self.assertEqual(self.client.get("/frontend-probe").get_data(as_text=True), "")

    def test_empty_input_keeps_validation_and_correct_flash_format(self):
        response = self.client.post("/admin0363/announcements", data={})
        self.assertTrue(response.location.endswith("/announcements/new"))
        self.db.table.assert_not_called()
        with self.client.session_transaction() as state:
            self.assertEqual(state["_flashes"], [("error", "請至少輸入標題或內容")])

    def test_missing_announcement_error_displays_in_admin(self):
        self.db.table.return_value.select.return_value.eq.return_value.single.return_value.execute.return_value.data = None
        response = self.client.get("/admin0363/announcements/7/edit", follow_redirects=True)
        self.assertIn("找不到公告", response.get_data(as_text=True))
        self.assertIn("ann-notice-error", response.get_data(as_text=True))
        self.assertEqual(self.client.get("/frontend-probe").get_data(as_text=True), "")

    def test_legacy_tuple_notices_render_safely_and_are_consumed(self):
        with self.client.session_transaction() as state:
            state["_flashes"] = [("message", ("success", "公告已新增<script>alert(1)</script>"))]
        html = self.client.get("/admin0363/features/announcements").get_data(as_text=True)
        self.assertIn("公告已新增&lt;script&gt;", html)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertEqual(self.client.get("/frontend-probe").get_data(as_text=True), "")

    def test_unauthenticated_cannot_write_or_consume_feedback(self):
        with self.client.session_transaction() as state:
            state.clear()
        for path, method in [("/admin0363/announcements", "post"),
                             ("/admin0363/announcements/7/update", "post"),
                             ("/admin0363/features/announcements", "get")]:
            self.assertEqual(getattr(self.client, method)(path).status_code, 302)
        self.db.table.assert_not_called()


if __name__ == "__main__":
    unittest.main()
