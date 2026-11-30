const assert = require('node:assert/strict');
const {dailySeries,sourceSeries,pageName} = require('./static/admin_ad_performance.js');
assert.deepEqual(dailySeries([['2026-11-30',4]],'2026-11-28','2026-11-30'),[
  {date:'2026-11-28',value:0},{date:'2026-11-29',value:0},{date:'2026-11-30',value:4}
]);
assert.deepEqual(dailySeries([['2027-01-01',2]],'2026-12-31','2027-01-01').map(row=>row.date),['2026-12-31','2027-01-01']);
assert.equal(dailySeries([],'2026-01-01','2026-12-31').length,31);
assert.deepEqual(dailySeries([],'bad','2026-11-30'),[]);
assert.deepEqual(dailySeries([],'2026-12-01','2026-11-30'),[]);
assert.deepEqual(sourceSeries([['fb',2],['facebook',3],['ig',1],['threads',0]]),[
  {name:'Facebook',value:5},{name:'Instagram',value:1}
]);
assert.equal(pageName('/product/78'),'商品 78');
assert.equal(pageName('/cart'),'購物車');
assert.equal(pageName('/landing/mini'),'一頁式商品');
console.log('Ad report chart calculations passed');
