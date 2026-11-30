"""First-party, pseudonymous ad analytics. Separate tables; never updates orders."""
import os
import base64
import json
import re
import secrets
import uuid
import hashlib
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone
from threading import Lock
from time import monotonic
from zoneinfo import ZoneInfo

from flask import Blueprint, current_app, jsonify, redirect, render_template, request, session
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

bp = Blueprint('ad_analytics', __name__)
TW = ZoneInfo('Asia/Taipei')
_client = None
_lock = Lock()
PAGE_LIMIT = 20000


class CollectionGate:
    """Bounded, process-local abuse protection. No IP or device fingerprint storage."""
    def __init__(self, clock=monotonic):
        self.clock = clock
        self.lock = Lock()
        self.requests = deque()
        self.starts = deque()
        self.visitors = {}

    def admit(self, identity, new_visit=False):
        now = self.clock()
        with self.lock:
            for queue in (self.requests, self.starts):
                while queue and queue[0] <= now - 60:
                    queue.popleft()
            for key in list(self.visitors):
                queue = self.visitors[key]
                while queue and queue[0] <= now - 60:
                    queue.popleft()
                if not queue:
                    del self.visitors[key]
            if len(self.requests) >= 600 or (new_visit and len(self.starts) >= 120):
                return False
            if identity not in self.visitors and len(self.visitors) >= 2000:
                return False
            queue = self.visitors.setdefault(identity, deque())
            if len(queue) >= 20:
                return False
            queue.append(now)
            self.requests.append(now)
            if new_visit:
                self.starts.append(now)
            return True


_collection_gate = CollectionGate()


def database():
    global _client
    key = os.getenv('SUPABASE_SERVICE_ROLE_KEY')
    # Reuse the existing server-only key only if it is actually a service key.
    if not key:
        candidate = os.getenv('SUPABASE_KEY', '')
        try:
            payload = candidate.split('.')[1]
            if json.loads(base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4))).get('role') == 'service_role':
                key = candidate
        except (IndexError, ValueError, TypeError):
            pass
    if not key:
        raise RuntimeError('analytics database not configured')
    with _lock:
        if _client is None:
            from supabase import create_client, ClientOptions
            _client = create_client(os.environ['SUPABASE_URL'], key, options=ClientOptions(postgrest_client_timeout=3))
    return _client


def signer():
    secret = os.getenv('SUPABASE_SERVICE_ROLE_KEY') or os.getenv('SUPABASE_KEY') or current_app.secret_key
    derived = hashlib.sha256(('herset-analytics-signing:' + str(secret)).encode()).digest()
    return URLSafeTimedSerializer(derived, salt='herset-ad-analytics-v1')


def cookie_data(name, age):
    try:
        return signer().loads(request.cookies.get(name, ''), max_age=age)
    except (BadSignature, SignatureExpired):
        return None


def clean(value, maximum=100):
    # UTM identifiers only: no email addresses, free-form URLs or query strings.
    value = str(value or '')[:maximum]
    return re.sub(r'[^\w .|＋：\-]', '', value, flags=re.UNICODE)


def public_path(path):
    return bool(re.fullmatch(r'/(?:|product/\d+|landing/[\w-]+|cart|choose-payment|thank-you|products|about|contact)', str(path)))


def same_origin():
    origin = request.headers.get('Origin', '')
    return origin == request.host_url.rstrip('/') and request.headers.get('Sec-Fetch-Site', 'same-origin') == 'same-origin'


def private_response(payload, status=200):
    response = jsonify(payload)
    response.status_code = status
    response.headers['Cache-Control'] = 'private, no-store'
    return response


@bp.post('/analytics/collect')
def collect():
    if not same_origin() or request.content_length is None or request.content_length > 4096:
        return private_response({'ok': False}, 400)
    if session.get('admin_logged_in') or request.cookies.get('herset_analytics_optout') == '1' or request.headers.get('DNT') == '1' or request.headers.get('Sec-GPC') == '1':
        return private_response({'ok': False})
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or not public_path(body.get('path')):
        return private_response({'ok': False}, 400)
    try:
        page_id = str(uuid.UUID(body.get('id', '')))
        seconds = max(0, min(1800, int(body.get('seconds', 0))))
        scroll = max(0, min(100, int(body.get('scroll', 0))))
    except (ValueError, TypeError, AttributeError):
        return private_response({'ok': False}, 400)
    engagement = body.get('kind') == 'engagement'
    cookie_visit = cookie_data('herset_ad_visit', 1800)
    visit = cookie_visit
    if engagement:
        try:
            visit = signer().loads(body.get('visit_token', ''), max_age=1800)
        except (BadSignature, SignatureExpired):
            return private_response({'ok': False}, 400)
    attribution = {key: clean(body.get(key)) for key in ('source', 'medium', 'campaign', 'content')}
    # Only start an attributed visit when a URL has an explicit campaign marker.
    new_campaign = not engagement and attribution['campaign'] and (not visit or any(attribution[k] != visit.get(k) for k in attribution))
    if not visit and not attribution['campaign']:
        return private_response({'ok': False})
    visitor = cookie_data('herset_ad_visitor', 180 * 86400) or str(uuid.uuid4())
    if not _collection_gate.admit(visit['id'] if visit else visitor, bool(not visit or new_campaign)):
        response = private_response({'ok': False}, 429)
        response.headers['Retry-After'] = '60'
        return response
    try:
        db = database()
        if not visit or new_campaign:
            visit = dict(id=str(uuid.uuid4()), **attribution)
            db.table('ad_visits').insert(dict(
                id=visit['id'], visitor_id=visitor, **attribution,
                landing_path=body['path'], device='手機' if body.get('mobile') is True else '桌機／平板'
            )).execute()
        # Duplicate start/beacon/retry cannot create duplicate pageviews or steal another visit's row.
        if engagement:
            db.rpc('ad_record_engagement', {'p_page': page_id, 'p_visit': visit['id'], 'p_seconds': seconds, 'p_scroll': scroll}).execute()
        else:
            db.table('ad_pageviews').upsert(dict(id=page_id, visit_id=visit['id'], path=body['path']), on_conflict='id', ignore_duplicates=True).execute()
        response = private_response({'ok': True, 'visit_token': signer().dumps(visit)})
        # An old tab's beacon must not overwrite attribution from a newer ad tab.
        if not engagement or (cookie_visit and cookie_visit['id'] == visit['id']):
            response.set_cookie('herset_ad_visit', signer().dumps(visit), max_age=1800, secure=True, httponly=True, samesite='Lax')
        response.set_cookie('herset_ad_visitor', signer().dumps(visitor), max_age=180 * 86400, secure=True, httponly=True, samesite='Lax')
        return response
    except Exception:
        # Analytics is optional: no raw exception/credentials/customer data in logs or responses.
        current_app.logger.warning('Ad analytics collection unavailable')
        return private_response({'ok': False}, 503)


@bp.post('/analytics/preferences')
def preferences():
    if not same_origin():
        return private_response({'ok': False}, 403)
    response = redirect('/privacy#cookie', code=303)
    response.headers['Cache-Control'] = 'private, no-store'
    if request.form.get('choice') == 'off':
        response.set_cookie('herset_analytics_optout', '1', max_age=180*86400, secure=True, httponly=True, samesite='Lax')
        response.delete_cookie('herset_ad_visit', secure=True, httponly=True, samesite='Lax')
        response.delete_cookie('herset_ad_visitor', secure=True, httponly=True, samesite='Lax')
    elif request.form.get('choice') == 'on':
        response.delete_cookie('herset_analytics_optout', secure=True, httponly=True, samesite='Lax')
    return response


def link_order(order_id):
    """Best effort, only after an order is created. No order/payment/wallet mutation."""
    visit = cookie_data('herset_ad_visit', 1800)
    if not visit or session.get('admin_logged_in') or request.cookies.get('herset_analytics_optout') == '1':
        return
    try:
        database().table('ad_order_links').upsert(
            {'order_id': str(order_id), 'visit_id': visit['id']},
            on_conflict='order_id', ignore_duplicates=True).execute()
    except Exception:
        current_app.logger.warning('Ad analytics order attribution unavailable')


def read_rows(query, limit=PAGE_LIMIT):
    result = []
    while len(result) < limit:
        rows = query.range(len(result), min(len(result) + 999, limit - 1)).execute().data or []
        result.extend(rows)
        if len(rows) < 1000:
            return result, False
    return result, True


def summarize(visits, pages, links, orders):
    by_visit = defaultdict(list)
    for page in pages:
        by_visit[page['visit_id']].append(page)
    order_map = {str(row['id']): row for row in orders}
    linked = defaultdict(list)
    for row in links:
        if str(row['order_id']) in order_map:
            linked[row['visit_id']].append(order_map[str(row['order_id'])])
    groups = {}
    daily = Counter()
    paths = defaultdict(lambda: {'views': 0, 'seconds': 0, 'scroll': 0, 'visits': set()})
    details = []
    paid_ids, all_ids, buyers = set(), set(), set()
    revenue = 0
    for visit in visits:
        vid = visit['id']
        vp = sorted(by_visit[vid], key=lambda row: row['viewed_at'])
        key = (visit['source'], visit['campaign'], visit['content'])
        group = groups.setdefault(key, dict(source=key[0], campaign=key[1], content=key[2], visits=0, visitors=set(), views=0, continued=0, checkout=0, orders=set(), paid=set(), revenue=0))
        group['visits'] += 1
        group['visitors'].add(visit['visitor_id'])
        group['views'] += len(vp)
        group['continued'] += int(len({p['path'] for p in vp}) > 1)
        group['checkout'] += int(any(p['path'] == '/choose-payment' for p in vp))
        day = datetime.fromisoformat(visit['started_at'].replace('Z', '+00:00')).astimezone(TW).strftime('%Y-%m-%d')
        daily[day] += 1
        for page in vp:
            row = paths[page['path']]
            row['views'] += 1
            row['seconds'] += page['active_seconds']
            row['scroll'] += page['scroll_percent']
            row['visits'].add(vid)
        for order in linked[vid]:
            oid = str(order['id'])
            group['orders'].add(oid)
            all_ids.add(oid)
            if order.get('payment_status') == 'paid':
                amount = max(0, float(order.get('total_amount') or 0))
                group['paid'].add(oid)
                group['revenue'] += amount
                if oid not in paid_ids:
                    paid_ids.add(oid)
                    revenue += amount
                buyers.add(vid)
        details.append(dict(time=datetime.fromisoformat(visit['started_at'].replace('Z', '+00:00')).astimezone(TW).strftime('%Y-%m-%d %H:%M'),
            source=visit['source'], campaign=visit['campaign'], content=visit['content'], device=visit['device'],
            short_id=vid[:8], pages=vp, orders=len(linked[vid]), paid=sum(o.get('payment_status') == 'paid' for o in linked[vid])))
    return dict(visits=len(visits), visitors=len({v['visitor_id'] for v in visits}), views=len(pages),
        continued=sum(g['continued'] for g in groups.values()), checkout=sum(g['checkout'] for g in groups.values()),
        orders=len(all_ids), paid=len(paid_ids), revenue=revenue, buyers=len(buyers),
        sources=sorted(Counter(v.get('source') or '未標記' for v in visits).items(), key=lambda row: -row[1]),
        devices=sorted(Counter(v.get('device') or '未標記' for v in visits).items(), key=lambda row: -row[1]),
        groups=list(groups.values()), daily=sorted(daily.items()),
        paths=[dict(path=k, views=v['views'], visits=len(v['visits']), seconds=round(v['seconds']/v['views']), scroll=round(v['scroll']/v['views'])) for k,v in sorted(paths.items(), key=lambda item: -item[1]['views'])],
        details=sorted(details, key=lambda row: row['time'], reverse=True)[:100])


@bp.route('/admin0363/ad-performance', methods=['GET', 'POST'])
def report():
    if not session.get('admin_logged_in'):
        return redirect('/admin0363')
    csrf = session.setdefault('ad_report_csrf', secrets.token_urlsafe(32))
    error = None
    data = None
    plans = []
    truncated = False
    today = datetime.now(TW).date()
    start_text = request.args.get('start', (today - timedelta(days=9)).isoformat())
    end_text = request.args.get('end', today.isoformat())
    source = clean(request.args.get('source'))
    campaign = clean(request.args.get('campaign'))
    try:
        start = datetime.strptime(start_text, '%Y-%m-%d').replace(tzinfo=TW)
        end = datetime.strptime(end_text, '%Y-%m-%d').replace(tzinfo=TW) + timedelta(days=1)
        if not 0 < (end - start).days <= 31:
            raise ValueError('一次可查詢 1～31 天，避免報表拖慢資料庫。')
        db = database()
        if request.method == 'POST':
            if not secrets.compare_digest(request.form.get('csrf', ''), csrf):
                return private_response({'error': '請重新整理後再試'}, 403)
            starts = datetime.fromisoformat(request.form.get('starts_at', '')).replace(tzinfo=TW)
            ends = datetime.fromisoformat(request.form.get('ends_at', '')).replace(tzinfo=TW)
            budget = float(request.form.get('budget') or 0)
            spend = float(request.form['spend']) if request.form.get('spend') else None
            import math
            if ends <= starts or not math.isfinite(budget) or budget < 0 or (spend is not None and (not math.isfinite(spend) or spend < 0)):
                raise ValueError('請確認日期、預算及花費。')
            name, tag = clean(request.form.get('name')), clean(request.form.get('campaign'))
            if not name or not tag:
                raise ValueError('請填寫名稱及 UTM campaign。')
            db.table('ad_campaign_plans').insert(dict(id=str(uuid.uuid4()), name=name, campaign=tag,
                content=clean(request.form.get('content')), starts_at=starts.isoformat(), ends_at=ends.isoformat(),
                budget=budget, spend=spend, note=clean(request.form.get('note'), 300))).execute()
            return redirect('/admin0363/ad-performance')
        query = db.table('ad_visits').select('*').gte('started_at', start.astimezone(timezone.utc).isoformat()).lt('started_at', end.astimezone(timezone.utc).isoformat()).order('started_at').order('id')
        if source:
            query = query.eq('source', source)
        if campaign:
            query = query.eq('campaign', campaign)
        visits, truncated = read_rows(query)
        pages, links, orders = [], [], []
        ids = [v['id'] for v in visits]
        for offset in range(0, len(ids), 100):
            chunk = ids[offset:offset+100]
            found, capped = read_rows(db.table('ad_pageviews').select('*').in_('visit_id', chunk).lt('viewed_at', end.isoformat()).order('viewed_at').order('id'), limit=max(1, PAGE_LIMIT-len(pages)))
            pages.extend(found)
            truncated |= capped
            found_links, capped = read_rows(db.table('ad_order_links').select('order_id,visit_id').in_('visit_id', chunk).order('order_id'))
            links.extend(found_links)
            truncated |= capped
            if len(pages) >= PAGE_LIMIT:
                truncated = True
                break
        order_ids = list({row['order_id'] for row in links})
        for offset in range(0, len(order_ids), 100):
            # Deliberately no customer/contact/product data in analytics.
            orders.extend(db.table('orders').select('id,payment_status,total_amount').in_('id', order_ids[offset:offset+100]).execute().data or [])
        data = summarize(visits, pages, links, orders)
        plans = db.table('ad_campaign_plans').select('*').order('starts_at', desc=True).limit(100).execute().data or []
        for plan in plans:
            for key in ('starts_at', 'ends_at'):
                plan[key] = datetime.fromisoformat(plan[key].replace('Z', '+00:00')).astimezone(TW).strftime('%Y-%m-%d %H:%M')
    except ValueError as exc:
        error = str(exc) if str(exc).startswith(('一次', '請')) else '日期或金額格式錯誤，請重新填寫。'
    except Exception:
        error = '統計尚未就緒：請確認已執行建表檔、設定伺服器專用金鑰並重新部署。這不影響購物與付款。'
        current_app.logger.warning('Ad analytics report unavailable')
    response = current_app.make_response(render_template('admin_ad_performance.html', data=data, plans=plans, error=error,
        truncated=truncated, csrf=csrf, start=start_text, end=end_text, source=source, campaign=campaign,
        generated_at=datetime.now(TW).strftime('%m/%d %H:%M')))
    response.headers['Cache-Control'] = 'private, no-store'
    return response
