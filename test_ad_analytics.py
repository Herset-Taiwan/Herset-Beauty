"""Offline tests; no production app import, secrets, DB, orders or real payments."""
import unittest
from unittest.mock import Mock, patch
from pathlib import Path
from flask import Flask
import ad_analytics as analytics


class AnalyticsTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.app.secret_key = 'test-only-secret'
        self.app.register_blueprint(analytics.bp)
        self.client = self.app.test_client()
        self.body = dict(id='a19e30ef-584d-4a1e-97fc-8d628c6ba523', path='/product/78',
                         source='ig', medium='paid_social', campaign='test', content='03_brand', mobile=True)
        self.db = Mock()
        self.patcher = patch.object(analytics, 'database', return_value=self.db)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)
        gate_patch = patch.object(analytics, '_collection_gate', analytics.CollectionGate())
        gate_patch.start()
        self.addCleanup(gate_patch.stop)

    def post(self, body=None, **headers):
        return self.client.post('/analytics/collect', base_url='https://herset.co', json=body or self.body,
            headers={'Origin': 'https://herset.co', **headers})

    def test_new_visit_then_other_page_keeps_attribution(self):
        response = self.post()
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json['ok'])
        self.assertIn('Secure', response.headers['Set-Cookie'])
        self.assertIn('HttpOnly', response.headers['Set-Cookie'])
        self.assertIn('no-store', response.headers['Cache-Control'])
        visit_insert = self.db.table('ad_visits').insert
        self.assertEqual(visit_insert.call_count, 1)
        stored = visit_insert.call_args.args[0]
        self.assertEqual(stored['source'], 'ig')
        self.assertNotIn('ip', stored)
        other = dict(self.body, id='e19e30ef-584d-4a1e-97fc-8d628c6ba523', path='/cart', campaign='', source='', content='', medium='')
        self.post(other)
        self.assertEqual(visit_insert.call_count, 1)
        self.assertTrue(self.db.table('ad_pageviews').upsert.call_args.kwargs['ignore_duplicates'])

    def test_invalid_private_path_and_cross_origin_are_rejected(self):
        for path in ('/admin0363', '/order/123', '/login', '/product/78?email=private', '/whoami'):
            self.assertEqual(self.post(dict(self.body, path=path)).status_code, 400)
        response = self.client.post('/analytics/collect', base_url='https://herset.co', json=self.body,
            headers={'Origin': 'https://evil.example'})
        self.assertEqual(response.status_code, 400)
        self.db.table.assert_not_called()

    def test_optout_and_admin_not_tracked(self):
        self.assertFalse(self.post(DNT='1').json['ok'])
        self.assertFalse(self.post(**{'Sec-GPC': '1'}).json['ok'])
        with self.client.session_transaction(base_url='https://herset.co') as session:
            session['admin_logged_in'] = True
        self.assertFalse(self.post().json['ok'])
        self.db.table.assert_not_called()

    def test_unattributed_and_invalid_events_do_not_write(self):
        self.assertFalse(self.post(dict(self.body, campaign='')).json['ok'])
        self.assertEqual(self.post(dict(self.body, id='invalid')).status_code, 400)
        self.db.table.assert_not_called()

    def test_engagement_is_cookie_scoped_and_clamped(self):
        token = self.post().json['visit_token']
        self.post(dict(self.body, kind='engagement', visit_token=token, seconds=999999, scroll=99999))
        args = self.db.rpc.call_args.args
        self.assertEqual(args[0], 'ad_record_engagement')
        self.assertEqual(args[1]['p_seconds'], 1800)
        self.assertEqual(args[1]['p_scroll'], 100)
        self.assertIn('p_visit', args[1])

    def test_tracking_failure_never_writes_orders_or_exposes_exception(self):
        with patch.object(analytics, 'database', side_effect=RuntimeError('secret')):
            response = self.post()
            self.assertEqual(response.status_code, 503)
            self.assertNotIn('secret', response.get_data(as_text=True))
        with self.app.test_request_context('/checkout'):
            analytics.link_order(42)  # no attribution: no DB call
        self.db.table.assert_not_called()

    def test_report_requires_admin_and_limits_dates(self):
        response = self.client.get('/admin0363/ad-performance')
        self.assertEqual(response.status_code, 302)
        with self.client.session_transaction() as session:
            session['admin_logged_in'] = True
        response = self.client.get('/admin0363/ad-performance?start=2026-01-01&end=2026-12-31')
        self.assertIn('1～31'.encode(), response.data)
        self.assertIn('no-store', response.headers['Cache-Control'])

    def test_report_failure_and_empty_state_render_without_fabricated_stats(self):
        with self.client.session_transaction() as session:
            session['admin_logged_in'] = True
        with patch.object(analytics, 'database', side_effect=RuntimeError('private')):
            response = self.client.get('/admin0363/ad-performance')
            self.assertIn('尚未就緒'.encode(), response.data)
            self.assertNotIn(b'private</', response.data)
        self.db.table.return_value.select.return_value.order.return_value.limit.return_value.execute.return_value.data = []
        with patch.object(analytics, 'read_rows', return_value=([], False)):
            response = self.client.get('/admin0363/ad-performance')
        self.assertEqual(response.status_code, 200)
        self.assertIn('尚無已記錄'.encode(), response.data)
        self.assertIn('尚未串接 Meta API'.encode(), response.data)

    def test_post_csrf_required(self):
        with self.client.session_transaction() as session:
            session['admin_logged_in'] = True
        response = self.client.post('/admin0363/ad-performance', data={'name':'bad'})
        self.assertEqual(response.status_code, 403)
        self.db.table.assert_not_called()

    def test_paid_order_aggregation_and_distinct_page_continuation(self):
        visits = [dict(id='v1', visitor_id='u1', started_at='2026-11-30T01:00:00Z', source='ig', campaign='campaign', content='03', device='手機'),
                  dict(id='v2', visitor_id='u1', started_at='2026-11-30T02:00:00Z', source='fb', campaign='campaign', content='03', device='桌機／平板')]
        pages = [dict(visit_id='v1', path='/product/78', viewed_at='2026-11-30T01:00:00Z', active_seconds=30, scroll_percent=80),
                 dict(visit_id='v1', path='/choose-payment', viewed_at='2026-11-30T01:02:00Z', active_seconds=20, scroll_percent=100)]
        links = [dict(visit_id='v1', order_id='1'), dict(visit_id='v2', order_id='2')]
        orders = [dict(id=1, payment_status='paid', total_amount=600), dict(id=2, payment_status='unpaid', total_amount=1200)]
        report = analytics.summarize(visits, pages, links, orders)
        self.assertEqual((report['visitors'], report['visits'], report['views']), (1,2,2))
        self.assertEqual((report['continued'], report['checkout'], report['orders'], report['paid'], report['revenue']), (1,1,2,1,600))
        self.assertEqual(report['daily'], [('2026-11-30', 2)])
        self.assertEqual(report['sources'], [('ig', 1), ('fb', 1)])
        self.assertEqual(report['devices'], [('手機', 1), ('桌機／平板', 1)])

    def test_redesigned_report_keeps_private_forms_and_safe_chart_payload(self):
        from flask import render_template
        import json
        import re
        data = analytics.summarize([], [], [], [])
        data['sources'] = [('</script><script>alert(1)</script>', 1)]
        with self.app.test_request_context('/'):
            html = render_template('admin_ad_performance.html', data=data, plans=[], error=None,
                truncated=False, csrf='test-csrf', start='2026-11-21', end='2026-11-30',
                source='', campaign='', generated_at='11/30 17:30')
        payload = re.search(r'id="report-chart-data">(.*?)</script>', html, re.S).group(1)
        self.assertNotIn('</script>', payload)
        self.assertEqual(json.loads(payload)['visits'], 0)
        self.assertIn('name="csrf" value="test-csrf"', html)
        self.assertEqual(html.count('data-panel='), 4)
        self.assertIn('data-journey-filter="continued"', html)
        self.assertNotIn('http://cdn', html)

    def test_old_tab_beacon_never_changes_new_campaign_cookie(self):
        old_token = self.post().json['visit_token']
        self.post(dict(self.body, campaign='new-campaign'))
        response = self.post(dict(self.body, kind='engagement', visit_token=old_token, seconds=20))
        self.assertFalse(any('herset_ad_visit=' in value for value in response.headers.getlist('Set-Cookie')))
        self.assertEqual(self.db.table('ad_visits').insert.call_count, 2)

    def test_privacy_optout_stops_collection(self):
        response = self.client.post('/analytics/preferences', base_url='https://herset.co',
            data={'choice':'off'}, headers={'Origin':'https://herset.co'})
        self.assertEqual(response.status_code, 303)
        self.assertFalse(self.post().json['ok'])
        self.db.table.assert_not_called()

    def test_collection_abuse_limit_never_queries_database(self):
        with patch.object(analytics._collection_gate, 'admit', return_value=False):
            response = self.post()
        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.headers['Retry-After'], '60')
        self.db.table.assert_not_called()

    def test_rate_gate_is_bounded_and_recovers(self):
        clock = [0]
        gate = analytics.CollectionGate(clock=lambda: clock[0])
        for _ in range(20):
            self.assertTrue(gate.admit('visitor'))
        self.assertFalse(gate.admit('visitor'))
        clock[0] = 61
        self.assertTrue(gate.admit('visitor'))
        self.assertEqual(len(gate.requests), 1)
        fresh = analytics.CollectionGate(clock=lambda: 0)
        for i in range(120):
            self.assertTrue(fresh.admit(str(i), new_visit=True))
        self.assertFalse(fresh.admit('over-limit', new_visit=True))
        self.assertLessEqual(len(fresh.visitors), 120)

    def test_tracking_added_without_moving_existing_checkout_logic(self):
        root = Path(__file__).parent
        self.assertIn('廣告成效', (root/'templates/admin.html').read_text(encoding='utf-8-sig'))
        self.assertEqual((root/'app.py').read_text(encoding='utf-8-sig').count('link_ad_order(order_id)'), 1)
        self.assertEqual((root/'landing_module.py').read_text(encoding='utf-8-sig').count('link_ad_order(order_id)'), 1)
        migration = (root/'migrations/20261130_ad_analytics.sql').read_text()
        self.assertNotIn('alter table public.orders', migration)
        self.assertIn('enable row level security', migration)


if __name__ == '__main__':
    unittest.main()
