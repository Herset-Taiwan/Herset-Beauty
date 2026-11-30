(function () {
  'use strict';
  const channelNames = {fb:'Facebook',facebook:'Facebook',ig:'Instagram',instagram:'Instagram',msg:'Messenger',an:'Audience Network',threads:'Threads'};
  function channelName(value) { return channelNames[value] || value || '未標記'; }
  function pageName(path) {
    const names = {'/':'官網首頁','/cart':'購物車','/choose-payment':'選擇付款','/thank-you':'完成頁','/about':'關於品牌'};
    if (names[path]) return names[path];
    if (path.startsWith('/product/')) return '商品 ' + path.split('/').pop();
    if (path.startsWith('/landing/')) return '一頁式商品';
    return path.length > 20 ? path.slice(0,19) + '…' : path;
  }
  function dailySeries(rows, start, end) {
    const counts = new Map(rows);
    const first = new Date(start + 'T00:00:00Z'), last = new Date(end + 'T00:00:00Z');
    if (!Number.isFinite(+first) || !Number.isFinite(+last) || last < first) return [];
    const result = [];
    for (let day = new Date(first); day <= last && result.length < 31; day.setUTCDate(day.getUTCDate()+1)) {
      const key = day.toISOString().slice(0,10);
      result.push({date:key, value:Math.max(0,Number(counts.get(key)) || 0)});
    }
    return result;
  }
  function sourceSeries(rows) {
    const merged = new Map();
    rows.forEach(([name,count]) => { const label = channelName(name); merged.set(label,(merged.get(label)||0)+Math.max(0,Number(count)||0)); });
    return Array.from(merged,([name,value])=>({name,value})).filter(row=>row.value>0).sort((a,b)=>b.value-a.value);
  }
  if (typeof module !== 'undefined' && module.exports) module.exports = {dailySeries,sourceSeries,pageName,channelName};
  if (typeof document === 'undefined') return;
  const root = document.getElementById('ad-report');
  if (!root) return;
  const tabs = Array.from(root.querySelectorAll('[data-tab]'));
  const panels = Array.from(root.querySelectorAll('[data-panel]'));
  let renderCharts = () => {};
  function activate(name, focus=false) {
    const selected = tabs.find(tab=>tab.dataset.tab === name) || tabs[0];
    tabs.forEach(tab=>{const active=tab===selected;tab.classList.toggle('active',active);tab.setAttribute('aria-selected',String(active));tab.tabIndex=active?0:-1;});
    panels.forEach(panel=>{panel.hidden=panel.dataset.panel!==selected.dataset.tab;});
    if (focus) selected.focus();
    if (selected.dataset.tab==='overview') requestAnimationFrame(renderCharts);
  }
  root.querySelector('.report-tabs').setAttribute('role','tablist');
  tabs.forEach((tab,index)=>{
    tab.id='tab-'+tab.dataset.tab;
    tab.setAttribute('role','tab');tab.setAttribute('aria-controls',tab.dataset.tab);
    tab.addEventListener('click',event=>{event.preventDefault();activate(tab.dataset.tab);history.replaceState(null,'','#'+tab.dataset.tab);});
    tab.addEventListener('keydown',event=>{
      const next = event.key==='ArrowRight' ? (index+1)%tabs.length : event.key==='ArrowLeft' ? (index+tabs.length-1)%tabs.length : event.key==='Home' ? 0 : event.key==='End' ? tabs.length-1 : -1;
      if(next>=0){event.preventDefault();tabs[next].click();tabs[next].focus();}
    });
  });
  panels.forEach(panel=>{panel.setAttribute('role','tabpanel');panel.setAttribute('aria-labelledby','tab-'+panel.dataset.panel);});
  activate(location.hash.slice(1));
  root.querySelectorAll('[data-open-tab]').forEach(link=>link.addEventListener('click',event=>{event.preventDefault();activate(link.dataset.openTab,true);history.replaceState(null,'','#'+link.dataset.openTab);}));
  root.querySelector('[data-open-plan]').addEventListener('click',event=>{
    event.preventDefault();const form=root.querySelector('#new-campaign');form.open=true;form.scrollIntoView({block:'center'});form.querySelector('input[name="name"]').focus();
  });
  const definitions = root.querySelector('#definitions');
  root.querySelector('a[href="#definitions"]').addEventListener('click',()=>{definitions.open=true;});
  root.querySelectorAll('[data-range]').forEach(button=>button.addEventListener('click',()=>{
    const form=root.querySelector('#report-filters');const end=new Date(form.elements.end.value+'T00:00:00Z');
    if(!Number.isFinite(+end))return;
    end.setUTCDate(end.getUTCDate()-Number(button.dataset.range)+1);form.elements.start.value=end.toISOString().slice(0,10);form.requestSubmit();
  }));
  root.querySelectorAll('[data-journey-filter]').forEach(button=>button.addEventListener('click',()=>{
    root.querySelectorAll('[data-journey-filter]').forEach(other=>{const active=button===other;other.classList.toggle('selected',active);other.setAttribute('aria-pressed',String(active));});
    let visible=0;
    root.querySelectorAll('[data-journey]').forEach(row=>{row.hidden=button.dataset.journeyFilter!=='all' && row.dataset.journey!==button.dataset.journeyFilter;if(!row.hidden)visible++;});
    root.querySelector('#journey-filter-empty').hidden=visible>0;
  }));
  const payload = root.querySelector('#report-chart-data');
  if (!payload) return;
  let data;
  try { data=JSON.parse(payload.textContent); } catch (_) { return; }
  const SVG='http://www.w3.org/2000/svg';
  function element(tag,attributes={},text) {
    const node=document.createElementNS(SVG,tag);
    Object.entries(attributes).forEach(([key,value])=>node.setAttribute(key,String(value)));
    if(text!==undefined)node.textContent=text;
    return node;
  }
  function html(tag,className,text) { const node=document.createElement(tag);if(className)node.className=className;if(text!==undefined)node.textContent=text;return node; }
  function empty(container,message='尚無已記錄資料') {const node=html('div','chart-empty');node.append(html('strong','',message),html('span','','有紀錄後，圖表會自動呈現。'));container.replaceChildren(node);}
  const palette=['var(--accent)','var(--blue)','var(--green)','var(--gold)','#8d79ac','#8995a6'];
  function color(name,index) {return name==='Facebook'?'var(--blue)':name==='Instagram'?'var(--accent)':palette[index%palette.length];}
  function traffic() {
    const target=root.querySelector('#traffic-chart');
    const rows=dailySeries(data.daily,data.start,data.end);
    if(!rows.length || !data.visits){empty(target,'此期間尚無已記錄進站');return;}
    const w=Math.max(220,target.clientWidth),h=202,left=30,right=14,top=18,bottom=32;
    const step=Math.max(1,Math.ceil(Math.max(...rows.map(row=>row.value))/4)),ceiling=step*4;
    const x=i=>rows.length===1?(w+left-right)/2:left+i*(w-left-right)/(rows.length-1);
    const y=value=>h-bottom-value/ceiling*(h-top-bottom);
    const svg=element('svg',{viewBox:`0 0 ${w} ${h}`,role:'img',tabindex:0,'aria-label':`每日已記錄進站次數，共 ${data.visits} 次。可用左右方向鍵查看各日數值。`});
    svg.append(element('title',{},'每日進站趨勢'));
    for(let i=0;i<=4;i++){const level=i*step;svg.append(element('line',{x1:left,y1:y(level),x2:w-right,y2:y(level),class:'gridline'}),element('text',{x:left-9,y:y(level)+4,'text-anchor':'end'},level));}
    const points=rows.map((row,i)=>`${x(i)},${y(row.value)}`);
    const defs=element('defs');const gradient=element('linearGradient',{id:'traffic-area',x1:0,y1:0,x2:0,y2:1});gradient.append(element('stop',{offset:'0%','stop-color':'var(--accent)','stop-opacity':'.16'}),element('stop',{offset:'100%','stop-color':'var(--accent)','stop-opacity':'.015'}));defs.append(gradient);svg.append(defs);
    svg.append(element('path',{d:`M${x(0)},${h-bottom} L${points.join(' L')} L${x(rows.length-1)},${h-bottom} Z`,fill:'url(#traffic-area)'}));
    svg.append(element('polyline',{points:points.join(' '),class:'line'}));
    const maxTicks=w<420?3:5;const labelIndices=new Set([0,rows.length-1]);for(let i=1;i<maxTicks-1;i++)labelIndices.add(Math.round((rows.length-1)*i/(maxTicks-1)));
    labelIndices.forEach(i=>svg.append(element('text',{x:x(i),y:h-7,'text-anchor':'middle'},rows[i].date.slice(5).replace('-','/'))));
    const markers=rows.map((row,i)=>{const circle=element('circle',{cx:x(i),cy:y(row.value),r:row.value?4:2,class:'point'});circle.append(element('title',{},`${row.date}：${row.value} 次進站`));svg.append(circle);return circle;});
    let selected=rows.length-1;
    function select(index){selected=Math.max(0,Math.min(rows.length-1,index));markers.forEach((point,i)=>point.setAttribute('r',i===selected?6:rows[i].value?4:2));const summary=root.querySelector('[data-trend-summary]');summary.replaceChildren(document.createTextNode(rows[selected].date.replaceAll('-','/')+' · '),html('strong','',String(rows[selected].value)),document.createTextNode(' 次進站'));}
    svg.addEventListener('pointermove',event=>{const rect=svg.getBoundingClientRect();const px=(event.clientX-rect.left)/rect.width*w;select(rows.length===1?0:Math.round((px-left)/(w-left-right)*(rows.length-1)));});
    svg.addEventListener('keydown',event=>{if(event.key==='ArrowRight'||event.key==='ArrowLeft'){event.preventDefault();select(selected+(event.key==='ArrowRight'?1:-1));}});
    svg.addEventListener('focus',()=>select(selected));target.replaceChildren(svg);
  }
  function sources() {
    const target=root.querySelector('#source-chart'),legend=root.querySelector('#source-legend');
    const rows=sourceSeries(data.sources),total=rows.reduce((sum,row)=>sum+row.value,0),r=61,c=2*Math.PI*r;
    const svg=element('svg',{viewBox:'0 0 166 166',role:'img','aria-label':rows.length?rows.map(row=>`${row.name} ${row.value} 次進站`).join('，'):'尚無來源資料'});
    svg.append(element('circle',{cx:83,cy:83,r,fill:'none',stroke:'var(--plot-track)','stroke-width':16}));
    let accumulated=0;legend.replaceChildren();
    rows.forEach((row,i)=>{
      const circle=element('circle',{cx:83,cy:83,r,fill:'none',stroke:color(row.name,i),'stroke-width':16,'stroke-dasharray':`${row.value/total*c} ${c}`,'stroke-dashoffset':-accumulated/total*c,transform:'rotate(-90 83 83)'});circle.append(element('title',{},`${row.name}：${row.value} 次，占 ${(row.value/total*100).toFixed(1)}%`));svg.append(circle);accumulated+=row.value;
      const item=html('div','legend-item'),dot=html('i','legend-dot');dot.style.background=color(row.name,i);dot.setAttribute('aria-hidden','true');item.append(dot,html('span','',row.name),html('strong','',String(row.value)),html('small','',`${Math.round(row.value/total*100)}%`));legend.append(item);
    });
    svg.append(element('text',{x:83,y:82,'text-anchor':'middle',class:'donut-total'},total),element('text',{x:83,y:104,'text-anchor':'middle',class:'donut-unit'},'次進站'));
    target.replaceChildren(svg);if(!rows.length)legend.append(html('span','unit','尚無來源資料'));
  }
  function devices() {
    const target=root.querySelector('#device-chart');target.replaceChildren();
    const total=data.devices.reduce((sum,row)=>sum+row[1],0);if(!total){empty(target,'尚無裝置資料');return;}
    data.devices.forEach(([name,count],i)=>{const row=html('div','device-row'),label=html('div','device-label'),value=html('strong','',`${count} 次`);value.append(html('small','',`${Math.round(count/total*100)}%`));label.append(html('span','',name),value);const track=html('div','progress-track'),bar=html('span');bar.style.width=`${count/total*100}%`;bar.style.background=i?'var(--accent)':'var(--blue)';track.append(bar);row.append(label,track);target.append(row);});
  }
  function pages() {
    const target=root.querySelector('#pages-chart'),rows=data.paths.slice(0,5);
    if(!rows.length){empty(target,'尚無頁面瀏覽資料');return;}
    const w=Math.max(220,target.clientWidth),height=rows.length*54+5,max=Math.max(...rows.map(row=>row.views),1);
    const svg=element('svg',{viewBox:`0 0 ${w} ${height}`,role:'img','aria-label':rows.map(row=>`${pageName(row.path)} ${row.views} 次瀏覽`).join('，')});target.style.height=height+'px';
    rows.forEach((row,i)=>{const y=i*54;svg.append(element('text',{x:0,y:y+15,class:'chart-value'},pageName(row.path)),element('text',{x:w,y:y+15,'text-anchor':'end'},`${row.views} 次瀏覽`));const track=element('rect',{x:0,y:y+27,width:w,height:8,rx:4,fill:'var(--plot-track)'});const bar=element('rect',{x:0,y:y+27,width:row.views/max*w,height:8,rx:4,fill:i?'#bd91a6':'var(--accent)'});bar.append(element('title',{},`${row.path}：${row.views} 次瀏覽，${row.visits} 次進站`));svg.append(track,bar);});target.replaceChildren(svg);
  }
  renderCharts=()=>{if(root.querySelector('#overview').hidden)return;traffic();sources();devices();pages();};
  renderCharts();
  if(typeof ResizeObserver!=='undefined'){
    let frame;const observer=new ResizeObserver(()=>{cancelAnimationFrame(frame);frame=requestAnimationFrame(renderCharts);});
    ['traffic-chart','pages-chart'].forEach(id=>observer.observe(root.querySelector('#'+id)));
  }else window.addEventListener('resize',renderCharts);
})();
