const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync('static/ad_analytics.js', 'utf8');
async function scenario(path, optedOut = false) {
  const calls = [], beacons = [], listeners = {};
  const document = {hidden:false, documentElement:{scrollHeight:2000}, addEventListener:(event, fn)=>listeners[event]=fn};
  const window = {scrollY:500, addEventListener:(event, fn)=>listeners[event]=fn};
  const context = {window, document, navigator:{doNotTrack:optedOut?'1':'0', sendBeacon:(url, data)=>beacons.push([url,data])},
    localStorage:{getItem:()=>null}, location:{pathname:path,search:'?utm_source=ig&utm_medium=paid_social&utm_campaign=campaign&utm_content=03&email=PRIVATE'},
    crypto:{randomUUID:()=> 'a19e30ef-584d-4a1e-97fc-8d628c6ba523'}, URLSearchParams, Blob,
    matchMedia:()=>({matches:true}), innerHeight:700, performance:{now:()=>5000},
    fetch:async(url, options)=>{calls.push([url, JSON.parse(options.body)]);return{ok:true,json:async()=>({ok:true,visit_token:'signed-test-token'})};},
    setInterval:()=>1, clearInterval:()=>{}};
  vm.runInNewContext(source, context);
  await new Promise(resolve=>setImmediate(resolve));
  if (listeners.pagehide) listeners.pagehide();
  return {calls, beacons};
}
(async()=>{
  const result = await scenario('/product/78');
  assert.equal(result.calls.length,1);
  assert.equal(result.calls[0][1].campaign,'campaign');
  assert(!JSON.stringify(result.calls).includes('PRIVATE'));
  const beacon = JSON.parse(await result.beacons[0][1].text());
  assert.equal(beacon.visit_token,'signed-test-token');
  assert.equal(beacon.kind,'engagement');
  assert.equal((await scenario('/login')).calls.length,0);
  assert.equal((await scenario('/product/78',true)).calls.length,0);
  console.log('First-party analytics browser tests passed');
})().catch(error=>{console.error(error);process.exitCode=1;});
