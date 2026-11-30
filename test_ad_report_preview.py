"""Local-only UI fixture. Synthetic data; never imports app or reads credentials/DB."""
from flask import Flask, render_template, request
from ad_analytics import summarize

app = Flask(__name__)
app.jinja_env.auto_reload = True


@app.get('/')
def preview():
    visits = [dict(id='preview-'+str(i), visitor_id='browser-'+str(i),
        started_at='2026-11-30T09:13:00Z', source='fb', campaign='herset_mousse_1500_10d',
        content='03_brand_rose', device='手機' if i % 2 else '桌機／平板') for i in range(4)]
    pages = [dict(visit_id=v['id'], path='/product/78', viewed_at='2026-11-30T09:13:00Z',
        active_seconds=2, scroll_percent=27) for v in visits]
    pages.append(dict(visit_id=visits[0]['id'], path='/cart', viewed_at='2026-11-30T09:13:08Z', active_seconds=0, scroll_percent=100))
    data = summarize([], [], [], []) if request.args.get('empty') else summarize(visits, pages, [], [])
    plans = [dict(name='03 品牌質感｜私密慕斯｜1500元10天', campaign='herset_mousse_1500_10d',
        content='03_brand_rose', starts_at='2026-11-30 17:30', ends_at='2026-12-10 17:30', budget=1500,
        spend=None, note='預覽資料，非正式投放狀態。實際投遞以 Meta 審核結果為準。')]
    return render_template('admin_ad_performance.html', data=data, plans=plans, error=None, truncated=False,
        csrf='local-preview-only', start='2026-11-21', end='2026-11-30', source='', campaign='', generated_at='本機預覽')


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5099, load_dotenv=False)
