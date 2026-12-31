import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { createContext, runInContext, Script } from 'node:vm';

const html = readFileSync(new URL('../internal/admin/index.html', import.meta.url), 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
new Script(script);

function deferred() {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return { promise, resolve };
}

function browser(globals = {}) {
  const values = new Map();
  const nodes = new Map();
  const removed = [];
  const node = id => {
    if (!nodes.has(id)) {
      const classes = new Set(['hidden']);
      nodes.set(id, {
        value: '', textContent: '', disabled: false, style: {}, focus() {},
        classList: {
          add: name => classes.add(name),
          remove: name => classes.delete(name),
          contains: name => classes.has(name),
          toggle: (name, on) => on ? classes.add(name) : classes.delete(name)
        },
        querySelectorAll: selector => [{ remove: () => removed.push(selector) }]
      });
    }
    return nodes.get(id);
  };
  const context = createContext({
    $: node, clearInterval() {}, toast() {}, renderOverview() {}, renderAccounts() {},
    renderSubKeyAccounts() {}, renderExportAccountSelector() {}, renderSidebar() {},
    initPreferences() {}, initBookmarklet() {}, selectTab() {}, resolveTabFromHash() {},
    handleBindWebHash() {}, loadAccess() {}, loadProxies() {}, loadModels() {},
    zhOAuthStatus: String, window: { location: { hash: '' } },
    sessionStorage: {
      getItem: key => values.get(key), setItem: (key, value) => values.set(key, value),
      removeItem: key => values.delete(key)
    },
    ...globals
  });
  const run = code => runInContext(code, context);
  const include = (from, to) => run(script.slice(script.indexOf(from), script.indexOf(to, script.indexOf(from) + 1)));
  include('const state = {', 'function esc(');
  return { include, node, removed, run };
}

test('unlock clears stale errors and ignores an earlier 401', async () => {
  const delayed = deferred();
  const requests = [];
  const response = status => ({
    status, ok: status === 200, headers: { get: () => 'application/json' },
    json: async () => ({ accounts: [] })
  });
  const ui = browser({ fetch: async (path, { headers }) => {
    requests.push(path);
    if (path === '/pending') return delayed.promise;
    return response(headers.Authorization === 'Bearer test-admin' ? 200 : 401);
  } });
  ui.include('function formatApiError(', '/* ---------- Theme & Scale ---------- */');
  ui.include('async function refreshAll(', 'async function loadAccounts(');
  ui.include('async function boot() {', '\nboot();');
  await ui.run('boot()');
  assert.deepEqual(requests, ['/admin/api/overview']);
  assert.equal(ui.node('auth').classList.contains('hidden'), false);

  const beforeLogin = ui.run('api("/pending").catch(err => err.name)');
  ui.run('showError("previous error"); setSessionPassword("test-admin")');
  await ui.run('boot()');
  delayed.resolve(response(401));
  await beforeLogin;
  assert.equal(ui.node('app').classList.contains('hidden'), false);
  assert.equal(ui.node('errorText').textContent, '');
  assert.equal(ui.node('authError').textContent, '');
  assert.ok(ui.removed.includes('.err'));
});

test('late OAuth result cannot change the active flow; manual submit uses only the callback', async () => {
  const delayed = deferred();
  const completion = deferred();
  const submitted = [];
  const ui = browser({
    api: (path, options) => {
      if (path.startsWith('/admin/api/oauth/status')) return delayed.promise;
      submitted.push(JSON.parse(options.body));
      return completion.promise;
    },
    refreshAll() {}, clearError() {}, showError() {}, formatApiError: String
  });
  ui.include('function setOAuthModalError(', 'function initBookmarklet(');
  ui.run('state.sessionId = "old-session"; state.oauthTimer = 1;');
  const previous = ui.run('pollOAuth()');
  ui.run('resetAddFlow(); state.sessionId = "new-session"; state.oauthTimer = 2;');
  ui.node('bindWebInput').value = 'pending local edit';
  delayed.resolve({ id: 'old-session', status: 'completed', accountId: 'old-account' });
  await previous;
  assert.equal(ui.run('state.oauthTimer'), 2);
  assert.equal(ui.node('bindWebInput').value, 'pending local edit');

  ui.node('manualCallback').value = 'http://localhost/callback?state=test-state';
  const pending = ui.run('completeOAuth()');
  await ui.run('completeOAuth()');
  assert.deepEqual(submitted, [{ callbackUrl: ui.node('manualCallback').value }]);
  completion.resolve({ id: 'old-session', status: 'completed', accountId: 'old-account' });
  await pending;
  assert.equal(ui.run('state.webBindAccountId'), 'old-account');
});

test('pasting a login cookie checks quota with one click', async () => {
  const payloads = [];
  const ui = browser({
    api: async (_, options) => { payloads.push(JSON.parse(options.body)); return { account: {} }; },
    refreshAll() {}, showError() {}, esc: String
  });
  ui.include('function setOAuthModalError(', 'function initBookmarklet(');
  assert.doesNotMatch(html.match(/<textarea id="bindWebInput"[^>]*>/)[0], /\boninput=/);
  const cookie = '__Secure-next-auth.session-token=example-test-cookie';
  ui.node('bindWebInput').value = cookie;
  ui.run('state.webBindAccountId = "test-account"');
  assert.equal(payloads.length, 0);
  const primaryAction = html.match(/id="btnSaveWebToken"[^>]* onclick="([^"]+)"/)[1];
  await ui.run(primaryAction);
  assert.equal(ui.node('bindWebInput').value, '');
  ui.node('bindWebInput').value = cookie;
  await ui.run('submitBindWebToken(false)');
  assert.deepEqual(payloads, [
    { webSessionToken: cookie, fetchQuota: true, verifyWebCookie: true },
    { webSessionToken: cookie, fetchQuota: false, verifyWebCookie: false }
  ]);
});

test('binding feedback identifies gaps locally and never displays the pasted secret', async () => {
  let calls = 0;
  const ui = browser({ api: () => { calls++; }, formatApiError: String });
  ui.include('function setOAuthModalError(', 'function initBookmarklet(');
  ui.run('state.webBindAccountId = "test-account"');
  const input = ui.node('bindWebInput');
  const name = '__Secure-next-auth.session-token';
  for (const [value, expected] of [
    [`${name}.0=private\n${name}.2=private`, /缺少分片 .1/],
    [`${name}.0=private\n${name}.0=private`, /重复/],
    [`${name}.0=private`, /只收到/],
    [`${name}=`, /为空/],
    ['another-cookie=private', /未匹配/]
  ]) {
    input.value = value;
    ui.run('updateWebBindHint()');
    assert.match(ui.node('webBindHint').textContent, expected);
    assert.doesNotMatch(ui.node('webBindHint').textContent, /private/);
    await ui.run('submitBindWebToken()');
  }
  input.value = `${name}.1=private\n${name}.0=private`;
  ui.run('updateWebBindHint()');
  assert.match(ui.node('webBindHint').textContent, /2 个连续分片/);
  assert.equal(calls, 0);
});

test('web session import checks account and protects an existing renewable binding', async () => {
  const requests = [];
  const ui = browser({
    api: async (_, options) => {
      requests.push(JSON.parse(options.body));
      return { account: { hasWebSessionCookie: false } };
    },
    confirm: () => false, formatApiError: String, refreshAll() {}
  });
  ui.include('function setOAuthModalError(', 'function initBookmarklet(');
  ui.run('state.webBindAccountId = "a"; state.accounts = [{id:"a",email:"a@example.com",hasWebSessionCookie:true}]');
  const input = ui.node('bindWebInput');
  input.value = '{}';
  await ui.run('submitBindWebToken()');
  assert.match(ui.node('oauthModalError').textContent, /会话为空/);
  input.value = JSON.stringify({ accessToken: 'example', user: { email: 'b@example.com' }, sessionToken: 'example' });
  await ui.run('submitBindWebToken()');
  assert.match(ui.node('oauthModalError').textContent, /邮箱不同/);
  input.value = JSON.stringify({ accessToken: 'example', user: { email: 'a@example.com' } });
  await ui.run('submitBindWebToken()');
  assert.equal(requests.length, 0);
  ui.run('state.accounts[0].hasWebSessionCookie = false');
  await ui.run('submitBindWebToken()');
  assert.equal(requests.length, 1);
  assert.match(ui.node('webBindAccountTag').textContent, /到期需更新/);
});

test('a rejected binding stays editable and can be retried without another login', async () => {
  let attempts = 0;
  const ui = browser({
    api: async () => ++attempts === 1
      ? { webBindingSaved: false, quotaError: 'login cookie expired' }
      : { webBindingSaved: true, account: { hasWebSessionCookie: true } },
    refreshAll() {}, esc: String
  });
  ui.include('function formatApiError(', 'function showError(');
  ui.include('function setOAuthModalError(', 'function initBookmarklet(');
  ui.run('resetAddFlow(); activatePostSIWCWebBind("new-account")');
  ui.node('bindWebInput').value = 'bad-cookie';
  await ui.run('submitBindWebToken()');
  assert.match(ui.node('bindWebResult').innerHTML, /未保存.*Cookie 已失效/);
  assert.equal(ui.node('bindWebInput').value, 'bad-cookie');
  assert.equal(ui.node('btnSaveWebToken').disabled, false);
  ui.node('bindWebInput').value = 'fresh-cookie';
  await ui.run('submitBindWebToken()');
  assert.equal(ui.node('bindWebInput').value, '');
  assert.equal(ui.node('btnFinishWebBind').textContent, '完成');
  assert.equal(ui.node('webBindFields').classList.contains('hidden'), true);
});

test('signing in again reuses the saved cookie for a quota refresh', async () => {
  const requests = [];
  const ui = browser({
    api: async (path, options) => {
      requests.push([path, options.method, options.body]);
      return { account: { hasWebSessionCookie: true } };
    },
    refreshAll() {}, accountName: account => account.id
  });
  ui.include('function setOAuthModalError(', 'function initBookmarklet(');
  ui.run('state.accounts = [{id:"existing", hasWebSessionCookie:true}]');
  ui.run('finishOAuth({status:"completed", accountId:"existing"})');
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(requests, [['/admin/api/accounts/existing/quota', 'POST', '{}']]);
  assert.match(ui.node('webBindAccountTag').textContent, /自动续期/);
});

test('changing usage range or filters supersedes the in-flight response', async () => {
  const requests = [];
  const rendered = [];
  const ui = browser({
    URLSearchParams,
    api: path => {
      const response = deferred();
      requests.push({ path, ...response });
      return response.promise;
    },
    renderUsage: () => rendered.push(ui.run('state.usage.data.summary.requests'))
  });
  ui.include('async function loadUsage(', 'function changeLogPage(');
  const old = ui.run('loadUsage(false)');
  const range = ui.run('setUsageRange("7d")');
  const filter = ui.run('setLogFilter("model", "test-model")');
  assert.equal(requests.length, 3);
  assert.match(requests[2].path, /range=7d.*model=test-model/);
  requests[1].resolve({ summary: { requests: 5 } });
  await range;
  assert.deepEqual(rendered, []);
  assert.equal(ui.run('state.usage.loading'), true);
  requests[2].resolve({ summary: { requests: 2 } });
  await filter;
  requests[0].resolve({ summary: { requests: 4 } });
  await old;
  assert.deepEqual(rendered, [2]);
  assert.equal(ui.run('state.usage.loading'), false);
});

test('api() describes proxy HTML error pages instead of dumping raw markup', async () => {
  const ui = browser({
    fetch: async () => ({
      status: 502, ok: false,
      headers: { get: () => 'text/html' },
      text: async () => '<!DOCTYPE html><html><head><title>Bad gateway</title></head><body>cloudflare</body></html>'
    })
  });
  ui.include('function formatApiError(', '/* ---------- Theme & Scale ---------- */');
  ui.run('setSessionPassword("test-admin")');
  const message = await ui.run('api("/admin/api/accounts/quota-refresh", { method: "POST", body: "{}" }).catch(err => err.message)');
  assert.match(message, /前置代理/);
  assert.match(message, /Bad gateway/);
  assert.ok(!message.includes('<html'), 'message must not contain raw HTML: ' + message);
});

test('client endpoint fields use the HTTPS browser origin, not the backend scheme', async () => {
  const ui = browser({
    window: { location: { hash: '', origin: 'https://gateway.example.com' } },
    api: async () => ({
      baseUrl: 'http://gateway.example.com/v1',
      responsesUrl: 'http://gateway.example.com/v1/responses',
      chatCompletionsUrl: 'http://gateway.example.com/v1/chat/completions',
      apiKeys: []
    }),
    esc: String, renderSnippet() {}, loadSubKeys: async () => {}, showError(error) { throw error; }
  });
  ui.include('function endpointField(', 'let subKeys =');
  ui.include('function clientBaseURL()', 'function buildSnippet(');
  await ui.run('loadAccess()');
  const fields = ui.node('endpointList').innerHTML;
  for (const path of ['/v1', '/v1/responses', '/v1/chat/completions']) {
    const url = 'https://gateway.example.com' + path;
    assert.ok(fields.includes(`value="${url}"`));
    assert.ok(fields.includes(`copyText('${url}')`));
  }
  assert.ok(!fields.includes('http://gateway.example.com'));

  ui.run('window.location.origin = "http://localhost:8787"');
  await ui.run('loadAccess()');
  assert.ok(ui.node('endpointList').innerHTML.includes('value="http://localhost:8787/v1"'));
});

test('generated client snippets use the browser origin behind an HTTPS proxy', () => {
  const ui = browser({ window: { location: { hash: '', origin: 'https://gateway.example.com' } } });
  ui.include('function clientBaseURL(', '/* ---------- Models & Runtime Diagnostics ---------- */');
  ui.run('state.clientConfig = { baseUrl: "http://gateway.example.com/v1" }; state.apiKeys = []; state.models = [];');
  const snippet = ui.run('buildSnippet("codex")');
  assert.match(snippet, /base_url = "https:\/\/gateway\.example\.com\/v1"/);
  assert.ok(!snippet.includes('http://gateway.example.com'));
  assert.match(snippet, /^model_context_window = 512000$/m);
  assert.doesNotMatch(snippet, /^service_tier/m);
  ui.run('state.models = [{id:"test-model", context_window:256000, max_context_window:872000}]');
  const extended = ui.run('buildSnippet("codex")').split('[model_providers.pi-codex]')[0];
  assert.match(extended, /^model_context_window = 512000$/m);
  assert.match(extended, /^# service_tier = "fast"/m);
  assert.doesNotMatch(extended, /^service_tier/m);
  ui.run('state.models = [{id:"small", max_context_window:128000}]');
  assert.match(ui.run('buildSnippet("codex")'), /^model_context_window = 128000$/m);
});

test('webTokenStatus reports auto-renewal when a login cookie is bound', async () => {
  const ui = browser({});
  ui.include('function webTokenStatus(', 'function accountNeedsAttention(');
  const expired = ui.run('webTokenStatus({ hasWebSessionToken: true, hasWebSessionCookie: true, webTokenExpiresAt: "2020-01-01T00:00:00Z" })');
  assert.equal(expired.state, 'ok');
  assert.equal(expired.short, '自动续期');
  const missing = ui.run('webTokenStatus({ hasWebSessionToken: false, hasWebSessionCookie: false })');
  assert.equal(missing.state, 'missing');
});

function rotationPage() {
  const ui = browser();
  ui.include('function esc(', 'function safeUrl(');
  ui.include('function accountIsCooling(', 'function sidebarHTML(');
  ui.include('function fmtNum(', 'function renderOverview(');
  ui.include('function filteredAccounts(', 'function toggleMoreMenu(');
  ui.run(`state.accounts = [
    { id: "idle", enabled: true, quota: { primary_window: {used_percent: 100, reset_at: "2001-01-01T00:00:00Z"} } },
    { id: "limited", enabled: true, label: "Primary", stats: {lastError: "<script>"},
      rotation: {rounds: 2, switches: 3, completed: 10, inputTokens: 200, outputTokens: 100, recent5h: {tokens: 180, completed: 6},
        days: Array.from({length: 7}, (_, index) => ({date: "2026-12-1" + index, rounds: index >= 5 ? 1 : 0, switches: 3, completed: 10}))},
      quota: {primary_window: {used_percent: 30}, secondary_window: {used_percent: 80}} },
    { id: "disabled", enabled: false, quota: {primary_window: {used_percent: 90}} }
  ]`);
  return ui;
}

test('recovery model supports selection, custom IDs and returning to automatic mode', async () => {
  const requests = [];
  const ui = browser({api: async (path, options) => {
    assert.equal(path, '/admin/api/recovery-model');
    assert.equal(options.method, 'PUT');
    const {model} = JSON.parse(options.body);
    requests.push(model);
    return {recoveryModel: model};
  }});
  ui.include('function esc(', 'function safeUrl(');
  ui.include('function renderRecoveryModel(', 'function renderAccounts(');
  ui.run('state.overview = {}; state.models = [{id:"live-model"}, {id:"gpt-5.4-mini"}]; renderRecoveryModel()');
  const select = ui.node('recoveryModel');
  assert.match(select.innerHTML, /live-model/);
  assert.doesNotMatch(select.innerHTML, /gpt-5\.4-mini/);
  select.value = 'live-model';
  await ui.run('editRecoveryModel(); saveRecoveryModel()');
  select.value = '!custom';
  ui.run('editRecoveryModel()');
  assert.equal(ui.node('saveRecoveryModel').disabled, true);
  ui.node('customRecoveryModel').value = 'new-model';
  ui.run('editRecoveryModel(); state.models = []; renderRecoveryModel()');
  assert.equal(select.value, '!custom');
  await ui.run('saveRecoveryModel()');
  assert.equal(select.value, 'new-model');
  assert.match(select.innerHTML, /new-model/);
  select.value = '';
  await ui.run('editRecoveryModel(); saveRecoveryModel()');
  assert.deepEqual(requests, ['live-model', 'new-model', '']);
  assert.equal(ui.node('saveRecoveryModel').disabled, true);
});

test('sub keys default to least usage without changing existing strategies', () => {
  const ui = browser();
  ui.include('function esc(', 'function safeUrl(');
  ui.include('let subKeys =', 'function addSubKeyAccount(');
  ui.run('subKeys = [{id:"old", strategy:"fill_first", accounts:[]}, {id:"new", strategy:"least_usage", accounts:[]}]; editSubKey(0)');
  assert.equal(ui.node('subKeyStrategy').value, 'fill_first');
  assert.match(ui.node('subKeyList').innerHTML, /近期用量最少/);
  ui.run('editSubKey()');
  assert.equal(ui.node('subKeyStrategy').value, 'least_usage');
});

test('rotation summary separates limits and switches and excludes disabled or stale quota', () => {
  const ui = rotationPage();
  ui.run('state.filter.sort = "rounds-desc"; renderAccounts()');
  assert.equal(ui.node('poolRounds').textContent, '2 份');
  assert.equal(ui.node('poolLimitedAccounts').textContent, '涉及 1 个账号');
  assert.equal(ui.node('poolSwitches').textContent, '故障切号 3 次');
  assert.equal(ui.node('poolAvg5h').textContent, '70%');
  assert.equal(ui.node('poolAvg7d').textContent, '20%');
  assert.equal(ui.run('filteredAccounts()[0].id'), 'limited');
  assert.equal(ui.run('state.accounts[0].id'), 'idle');
  assert.equal(ui.run('state.filter.sort = "5h-asc"; filteredAccounts().at(-1).id'), 'idle');
  assert.equal(ui.run('extractQuotaWindows({ primary_window: {} }).win5h'), null);
  for (const view of ['cards', 'table']) {
    ui.run(`state.filter.view = "${view}"; renderAccounts()`);
    assert.match(ui.node('accounts').innerHTML, /近 7 天 · 5h 额度 2 份/);
  }
});

test('rotation details update on refresh, escape diagnostics and close on removal', () => {
  const ui = rotationPage();
  ui.run('openRotation("limited")');
  assert.equal(ui.node('rotationDrawer').classList.contains('open'), true);
  assert.equal(ui.node('rotationSub').textContent, 'Primary');
  const detail = ui.node('rotationBody').innerHTML;
  assert.equal((detail.match(/class="rotation-day[ "]/g) || []).length, 7);
  assert.match(detail, /5 小时额度消耗<\/span><strong>2 份/);
  assert.match(detail, /今天用完<\/span><strong>1 份/);
  assert.doesNotMatch(detail, /命中次数|429 轮数/);
  assert.match(detail, /200 \/ 100 tokens/);
  assert.match(detail, /180 tokens · 6 次/);
  assert.match(detail, /&lt;script&gt;/);
  assert.doesNotMatch(detail, /<script>/);
  ui.run('state.accounts[1].rotation.completed = 42; renderAccounts()');
  assert.match(ui.node('rotationBody').innerHTML, /42 次/);
  ui.run('state.accounts = []; renderAccounts()');
  assert.equal(ui.node('rotationDrawer').classList.contains('open'), false);
  assert.equal(ui.node('rotationBody').innerHTML, '');
});

test('expired cooldown shows ready by default and waits only when automatic verification is enabled', () => {
  const ui = browser({});
  ui.include('function accountIsCooling(', 'function webTokenStatus(');
  ui.run('state.accounts = [{ enabled: true, cooldownSource: "quota", cooldownUntil: "2020-01-01T00:00:00Z" }]');
  assert.equal(ui.run('accountIsCooling(state.accounts[0])'), false);
  ui.run('state.overview = { recoveryEnabled: true }');
  assert.equal(ui.run('accountIsCooling(state.accounts[0])'), true);
  assert.equal(ui.run('cooldownLabel(state.accounts[0])'), '等待自动验证');
  assert.equal(ui.run('accountIsCooling({ enabled: true, cooldownUntil: "0001-01-01T00:00:00Z" })'), false);
});

test('clearcooldown action posts to clear-cooldown endpoint and buttons exist in both views', async () => {
  const requests = [];
  const toasts = [];
  let refreshed = 0;
  const ui = browser({
    api: async (path, options) => {
      requests.push([path, options.method, options.body]);
      return { account: { id: 'acc-1' } };
    },
    clearError() {},
    showError(err) { throw err; },
    toast: msg => toasts.push(msg),
    refreshAll: async () => { refreshed++; }
  });
  ui.include('function handleAccountBtn(', 'function setDrawerError(');
  ui.run('state.accounts = [{ id: "acc-1", enabled: true }]');
  await ui.run('accountAction("clearcooldown", "acc-1", null)');
  assert.deepEqual(requests, [['/admin/api/accounts/acc-1/clear-cooldown', 'POST', '{}']]);
  assert.deepEqual(toasts, ['冷却已解除']);
  assert.equal(refreshed, 1);
  assert.equal((html.match(/data-action="clearcooldown"/g) || []).length, 2);
});
