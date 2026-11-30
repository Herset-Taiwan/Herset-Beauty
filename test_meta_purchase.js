const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync(__dirname + '/static/meta_purchase.js', 'utf8');
const store = new Map();
const event = {event_id: 'stable-id', value: 1180, currency: 'TWD'};
function run(initial, storageFails = false, response = null) {
  const calls = [], timers = [];
  const context = {
    window: {hersetMetaPurchase: initial, hersetMetaPixelId: '1676600143940644'},
    fbq: (...args) => calls.push(args),
    localStorage: {
      getItem: k => {if(storageFails) throw Error(); return store.get(k);},
      setItem: (k,v) => {if(storageFails) throw Error(); store.set(k,v);}
    },
    setTimeout: fn => timers.push(fn),
    fetch: () => Promise.resolve({ok:true, json:() => Promise.resolve({purchase:response})})
  };
  vm.runInNewContext(source, context);
  return {calls, timers};
}
(async () => {
  assert.equal(run(null).calls.length, 0, 'unpaid/direct visit must not send Purchase');
  const first = run(event);
  assert.equal(first.calls.length, 1);
  assert.equal(first.calls[0][0], 'trackSingle');
  assert.equal(first.calls[0][1], '1676600143940644');
  assert.equal(first.calls[0][2], 'Purchase');
  assert.equal(first.calls[0][3].value, 1180);
  assert.equal(first.calls[0][4].eventID, 'stable-id');
  assert.equal(run(event).calls.length, 0, 'reload must not resend');
  assert.equal(run(event, true).calls.length, 1, 'blocked storage must not break page');
  store.clear();
  const late = run(null, false, event);
  late.timers.shift()();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(late.calls.length, 1, 'late paid callback should be captured');
  assert.equal(late.timers.length, 0, 'stop polling after paid');
  const unpaid = run(null, false, null);
  for(let i=0;i<17 && unpaid.timers.length;i++) {
    unpaid.timers.shift()();
    await new Promise(resolve => setImmediate(resolve));
  }
  assert.equal(unpaid.calls.length, 0);
  assert.equal(unpaid.timers.length, 0, 'polling must be bounded');
  console.log('Meta purchase browser tests passed');
})();
