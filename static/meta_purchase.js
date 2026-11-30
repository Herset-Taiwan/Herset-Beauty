/* Paid orders only. This script cannot update orders or payment state. */
(function () {
  'use strict';
  var initial = window.hersetMetaPurchase || null;
  var attempts = 0;
  var sent = false;
  function send(event) {
    if (sent || !event || !event.event_id || typeof fbq !== 'function') return;
    var key = 'herset-meta-purchase-' + event.event_id;
    try { if (localStorage.getItem(key)) { sent = true; return; } } catch (_) {}
    fbq('trackSingle', window.hersetMetaPixelId, 'Purchase', {
      value: event.value, currency: event.currency
    }, {eventID: event.event_id});
    sent = true;
    try { localStorage.setItem(key, '1'); } catch (_) {}
  }
  function poll() {
    if (sent || attempts++ >= 15) return;
    fetch('/meta/purchase-status', {credentials: 'same-origin', cache: 'no-store'})
      .then(function (r) { if (!r.ok) throw new Error('tracking unavailable'); return r.json(); })
      .then(function (data) { send(data.purchase); })
      .catch(function () { /* Tracking must never interrupt checkout UI. */ })
      .finally(function () { if (!sent) setTimeout(poll, 2000); });
  }
  send(initial);
  // ECPay's server callback may arrive after the customer returns to the page.
  if (!sent) setTimeout(poll, 2000);
})();
