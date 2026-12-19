import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { runInNewContext } from 'node:vm';

const page = readFileSync(new URL('../web/console.html', import.meta.url), 'utf8');
async function render({ online = false, unlock = 503, protocol = 'http:', state = 'interrupted' } = {}) {
  const elements = {};
  for (const [tag, id] of page.matchAll(/<[^>]* id="([^"]+)"[^>]*>/g)) elements[id] = { hidden: tag.includes(' hidden'), dataset: {} };
  let mounted = 0;
  elements['console-boot'] = { childNodes: [], replaceWith() {}, remove() {} };
  const requests = [];
  const source = page.split('<script>')[1].split('</script>')[0].replace('const mountControls = null;', 'const mountControls = onMount;');
  await new Promise(resolve => runInNewContext(source, {
    URL, AbortSignal, crypto, location: { protocol, hostname: 'test' }, clearTimeout,
    window: { addEventListener() {} }, document: { getElementById: id => elements[id] },
    onMount() { mounted++; resolve(); }, setTimeout: resolve,
    async fetch(path, options) {
      requests.push([path, options.method]);
      if (path === '/api/health') return Response.json({ status:'ok', maintenance:!online, details:{queue:{status:'up'}} });
      if (path === '/api/system/core-update-progress') return Response.json({version:1, job:{state, id:'job', targetTag:'v0.9.14-rc.2'}});
      if (path === '/api/system-reset/unlock') return Response.json({}, { status:unlock });
      return Response.json({});
    }
  }));
  assert.ok(requests.every(([,method])=>method !== 'POST'));
  return { elements, mounted:()=>mounted };
}
test('offline HTTP shows working server recovery steps and never invents an HTTPS listener', async () => {
  const {elements:e} = await render();
  assert.equal(e.heading.textContent, 'Update interrupted');
  assert.match(e.summary.textContent, /0.9.14 GC\.2/);
  assert.equal(e.terminal.open, true);
  assert.equal(e.controls.hidden, true);
  assert.equal(e.proof, undefined);
  assert.doesNotMatch(page, /Open secure recovery/);
  assert.match(page, /orbis shutdown/);
});
test('maintenance allows a reachable protected console only after explicit navigation', async () => {
  const {elements:e, mounted} = await render({unlock:200});
  assert.equal(mounted(),0);
  assert.equal(e.controls.hidden, false);
  e.controls.onclick({preventDefault(){}});
  assert.equal(mounted(),1);
});
test('HTTPS provides direct terminal instructions and a healthy completed job goes directly to controls', async () => {
  assert.equal((await render({protocol:'https:'})).elements.terminal.open,true);
  assert.doesNotMatch(page, /recovery key|type=.file.|sentinel-recovery/);
  assert.equal((await render({online:true, unlock:200, state:'complete'})).mounted(),1);
});
