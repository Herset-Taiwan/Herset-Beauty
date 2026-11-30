/* First-party campaign analytics. No form values, query strings, contact data or fingerprinting. */
(function () {
  'use strict';
  if (window.hersetAdAnalyticsLoaded) return;
  window.hersetAdAnalyticsLoaded = true;
  try {
    if (navigator.globalPrivacyControl || navigator.doNotTrack === '1' || localStorage.getItem('hersetAnalyticsOptOut') === '1') return;
  } catch (_) { return; }
  const path = location.pathname;
  if (!/^\/(?:|product\/\d+|landing\/[\w-]+|cart|choose-payment|thank-you|products|about|contact)$/.test(path)) return;
  if (!crypto.randomUUID) return;
  const query = new URLSearchParams(location.search);
  const body = { id: crypto.randomUUID(), path: path, mobile: matchMedia('(max-width: 767px)').matches };
  ['source', 'medium', 'campaign', 'content'].forEach(key => { body[key] = (query.get('utm_' + key) || '').slice(0, 100); });
  let started = false, seconds = 0, maxScroll = 0;
  let visibleAt = document.hidden ? null : performance.now();
  function elapsed() {
    if (visibleAt !== null) { seconds += (performance.now() - visibleAt) / 1000; visibleAt = document.hidden ? null : performance.now(); }
    const height = document.documentElement.scrollHeight;
    maxScroll = Math.max(maxScroll, Math.min(100, Math.round((window.scrollY + innerHeight) / Math.max(1, height) * 100)));
  }
  function send() {
    elapsed();
    if (!started) return;
    const payload = JSON.stringify(Object.assign({}, body, {kind:'engagement', seconds: Math.min(1800, Math.round(seconds)), scroll:maxScroll}));
    try { navigator.sendBeacon('/analytics/collect', new Blob([payload], {type:'application/json'})); } catch (_) { /* analytics never interrupts navigation */ }
  }
  fetch('/analytics/collect', {method:'POST', credentials:'same-origin', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body), keepalive:true})
    .then(response => response.ok ? response.json() : null).then(result => { started = !!(result && result.ok); if (started) body.visit_token = result.visit_token; }).catch(() => {});
  document.addEventListener('visibilitychange', () => { if (document.hidden) send(); else visibleAt = performance.now(); });
  window.addEventListener('pagehide', send);
  const timer = setInterval(() => { if (seconds >= 1800) clearInterval(timer); else if (!document.hidden) send(); }, 30000);
})();
