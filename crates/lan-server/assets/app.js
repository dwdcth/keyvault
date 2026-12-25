/* KeyVault LAN Web UI — 零依赖原生 JS。
 * 防 XSS 铁律：全文无 innerHTML / insertAdjacentHTML / outerHTML / eval；
 * 一切动态内容经 document.createElement + textContent 构造（条目名/用户名/
 * URL/备注等不可信数据永不进入 HTML 解析路径）；URL 仅在 http(s): 协议白名单
 * 下才生成 <a> 链接，其余按纯文本渲染。
 */
'use strict';
(function () {
  var TOKEN_KEY = 'kv_token';
  var state = {
    token: '',
    me: null,
    items: [],
    detail: null,
    selectedId: null,
    totpTimer: null,
    totpAnchor: null,
    totpRemaining: 0,
    searchTimer: null
  };

  function $(id) { return document.getElementById(id); }
  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) { node.className = cls; }
    if (text !== undefined && text !== null) { node.textContent = text; }
    return node;
  }
  function clear(node) { while (node.firstChild) { node.removeChild(node.firstChild); } }

  /* ---------------- API ---------------- */
  function api(path, opts) {
    opts = opts || {};
    var headers = {};
    if (state.token) { headers['Authorization'] = 'Bearer ' + state.token; }
    if (opts.body) { headers['Content-Type'] = 'application/json'; }
    return fetch(path, { method: opts.method || 'GET', headers: headers, body: opts.body })
      .then(function (res) {
        if (res.status === 401 && path !== '/api/pair') { showLogin('会话已失效，请重新配对'); }
        return res;
      });
  }
  function jsonOf(res) {
    return res.text().then(function (t) {
      try { return t ? JSON.parse(t) : null; } catch (e) { return null; }
    });
  }

  /* ---------------- 视图切换 ---------------- */
  function showLogin(msg) {
    stopTotp();
    state.token = '';
    localStorage.removeItem(TOKEN_KEY);
    $('view-main').classList.add('hidden');
    $('view-login').classList.remove('hidden');
    $('login-error').textContent = msg || '';
    var input = $('pair-code');
    input.value = '';
    setTimeout(function () { input.focus(); }, 0);
  }
  function showMain() {
    $('view-login').classList.add('hidden');
    $('view-main').classList.remove('hidden');
  }

  /* ---------------- 登录 / 配对 ---------------- */
  function guessDeviceName() {
    var ua = navigator.userAgent || '';
    var os = '设备';
    if (/Windows/.test(ua)) { os = 'Windows'; }
    else if (/Android/.test(ua)) { os = 'Android'; }
    else if (/iPhone|iPad/.test(ua)) { os = 'iOS'; }
    else if (/Mac OS X/.test(ua)) { os = 'macOS'; }
    else if (/Linux/.test(ua)) { os = 'Linux'; }
    var br = '浏览器';
    if (/Edg\//.test(ua)) { br = 'Edge'; }
    else if (/Chrome\//.test(ua)) { br = 'Chrome'; }
    else if (/Firefox\//.test(ua)) { br = 'Firefox'; }
    else if (/Safari\//.test(ua)) { br = 'Safari'; }
    return br + ' on ' + os;
  }

  function doPair(ev) {
    ev.preventDefault();
    var code = $('pair-code').value.trim();
    var err = $('login-error');
    err.textContent = '';
    if (!/^\d{6}$/.test(code)) { err.textContent = '请输入 6 位数字配对码'; return; }
    var btn = ev.target.querySelector('button[type=submit]');
    btn.disabled = true;
    api('/api/pair', { method: 'POST', body: JSON.stringify({ code: code, name: guessDeviceName() }) })
      .then(function (res) {
        return jsonOf(res).then(function (body) {
          if (res.status === 200 && body && body.token) {
            state.token = body.token;
            localStorage.setItem(TOKEN_KEY, body.token);
            boot();
          } else if (res.status === 429) {
            var ra = res.headers.get('Retry-After');
            err.textContent = '尝试过于频繁，请 ' + (ra || '稍等几秒') + ' 秒后再试';
          } else if (res.status === 401) {
            err.textContent = '配对码错误或已过期';
          } else {
            err.textContent = '配对失败（' + res.status + '）';
          }
        });
      })
      .catch(function () { err.textContent = '网络错误，请检查连接'; })
      .finally(function () { btn.disabled = false; });
  }

  /* ---------------- 主界面 ---------------- */
  function boot() {
    if (!state.token) { showLogin(); return; }
    api('/api/me').then(function (res) {
      if (res.status !== 200) { return null; }
      return jsonOf(res);
    }).then(function (me) {
      if (!me) { return; } // 401 已切回登录页
      state.me = me;
      $('device-name').textContent = me.device_name || '';
      // 权限驱动 UI：read_only / hide_export 任一为真即隐藏导出
      $('btn-export').hidden = me.read_only || me.hide_export;
      showMain();
      refreshList('');
      $('search').focus();
    });
  }

  function refreshList(q) {
    api('/api/items?q=' + encodeURIComponent(q) + '&limit=200').then(function (res) {
      if (res.status !== 200) { return null; }
      return jsonOf(res);
    }).then(function (body) {
      if (!body || !body.items) { return; }
      state.items = body.items;
      renderList();
    });
  }

  function renderList() {
    var list = $('item-list');
    clear(list);
    if (!state.items.length) {
      var li = el('li', 'empty-hint');
      li.textContent = state.searchQ ? '无匹配条目' : '密码库为空';
      list.appendChild(li);
      return;
    }
    state.items.forEach(function (item) {
      var row = el('li', 'item-row' + (item.id === state.selectedId ? ' active' : ''));
      row.setAttribute('role', 'button');
      row.setAttribute('tabindex', '0');
      row.appendChild(el('span', 'fav', item.favorite ? '★' : '·'));
      var meta = el('div', 'meta');
      meta.appendChild(el('div', 'name', item.name));
      meta.appendChild(el('div', 'sub', item.username || ''));
      row.appendChild(meta);
      if (item.has_totp) { row.appendChild(el('span', 'totp-badge', 'TOTP')); }
      function activate() {
        state.selectedId = item.id;
        renderList();
        openDetail(item);
      }
      row.addEventListener('click', activate);
      row.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); activate(); }
      });
      list.appendChild(row);
    });
  }

  /* ---------------- 详情 ---------------- */
  function field(labelText, buildValue) {
    var wrap = el('div', 'field');
    wrap.appendChild(el('div', 'label', labelText));
    var row = el('div', 'value-row');
    row.appendChild(buildValue());
    wrap.appendChild(row);
    return wrap;
  }

  function copyButton(getText) {
    var btn = el('button', 'btn', '复制');
    btn.type = 'button';
    btn.addEventListener('click', function () { copyToClipboard(getText(), btn); });
    return btn;
  }

  function copyToClipboard(text, btn) {
    if (!navigator.clipboard || !navigator.clipboard.writeText) {
      flash(btn, '不支持'); return;
    }
    navigator.clipboard.writeText(text).then(
      function () { flash(btn, '已复制'); },
      function () { flash(btn, '失败'); }
    );
  }
  function flash(btn, msg) {
    var old = btn.textContent;
    btn.textContent = msg;
    btn.classList.add('copied');
    setTimeout(function () {
      btn.textContent = old;
      btn.classList.remove('copied');
    }, 1200);
  }

  function urlNode(url) {
    if (/^https?:\/\//i.test(url)) {
      var a = el('a', null, url);
      a.setAttribute('href', url);
      a.setAttribute('rel', 'noopener noreferrer');
      a.setAttribute('target', '_blank');
      return a;
    }
    return el('span', 'value', url); // 非白名单协议 → 纯文本
  }

  function openDetail(item) {
    stopTotp();
    if (state.me && state.me.read_only) { renderReadOnlyDetail(item); return; }
    api('/api/items/' + encodeURIComponent(item.id)).then(function (res) {
      if (res.status === 401) { return null; }
      if (res.status === 403) { renderReadOnlyDetail(item); return null; }
      if (res.status !== 200) { return null; }
      return jsonOf(res);
    }).then(function (detail) {
      if (detail) { renderFullDetail(detail); }
    });
  }

  function renderReadOnlyDetail(item) {
    state.detail = null;
    var d = $('detail');
    clear(d);
    d.appendChild(el('h2', null, item.name));
    d.appendChild(el('div', 'notice', '只读设备：可搜索、查看元数据与 TOTP，不能查看密码。'));
    if (item.username) { d.appendChild(field('账号', function () { return el('span', 'value', item.username); })); }
    if (item.url) { d.appendChild(field('URL', function () { return urlNode(item.url); })); }
    if (item.has_totp) { startTotp(item.id); }
  }

  function renderFullDetail(detail) {
    state.detail = detail;
    var d = $('detail');
    clear(d);
    d.appendChild(el('h2', null, detail.name));
    d.appendChild(field('账号', function () {
      var row = el('div', 'value-row');
      row.appendChild(el('span', 'value', detail.username || '—'));
      row.appendChild(copyButton(function () { return detail.username || ''; }));
      return row;
    }));
    d.appendChild(field('密码', function () {
      var row = el('div', 'value-row');
      var span = el('span', 'value pw-hidden', '••••••••');
      var shown = false;
      var toggle = el('button', 'btn', '显示');
      toggle.type = 'button';
      toggle.addEventListener('click', function () {
        shown = !shown;
        if (shown) {
          span.textContent = detail.password;
          span.classList.remove('pw-hidden');
          toggle.textContent = '隐藏';
        } else {
          span.textContent = '••••••••';
          span.classList.add('pw-hidden');
          toggle.textContent = '显示';
        }
      });
      row.appendChild(span);
      row.appendChild(toggle);
      row.appendChild(copyButton(function () { return detail.password; }));
      return row;
    }));
    if (detail.url) { d.appendChild(field('URL', function () { return urlNode(detail.url); })); }
    if (detail.notes) { d.appendChild(field('备注', function () { return el('span', 'value', detail.notes); })); }
    if (detail.tags && detail.tags.length) {
      var tags = el('div', 'tags');
      detail.tags.forEach(function (t) { tags.appendChild(el('span', 'tag', t)); });
      d.appendChild(tags);
    }
    d.appendChild(el('div', 'muted small', '更新于 ' + (detail.updated_at || '')));
    if (detail.totp_uri) { startTotp(detail.id); }
  }

  /* ---------------- TOTP 倒计时环 ---------------- */
  var RING_R = 19;
  var RING_C = 2 * Math.PI * RING_R;

  function startTotp(itemId) {
    stopTotp();
    var d = $('detail');
    var row = el('div', 'totp-row');
    var svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('class', 'totp-ring');
    svg.setAttribute('viewBox', '0 0 44 44');
    var track = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
    track.setAttribute('class', 'track');
    track.setAttribute('cx', '22'); track.setAttribute('cy', '22'); track.setAttribute('r', String(RING_R));
    var bar = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
    bar.setAttribute('class', 'bar');
    bar.setAttribute('cx', '22'); bar.setAttribute('cy', '22'); bar.setAttribute('r', String(RING_R));
    bar.setAttribute('stroke-dasharray', String(RING_C));
    svg.appendChild(track);
    svg.appendChild(bar);
    var code = el('div', 'totp-code mono', '······');
    var copyBtn = copyButton(function () { return code.textContent; });
    row.appendChild(svg); row.appendChild(code); row.appendChild(copyBtn);
    d.appendChild(row);

    function fetchCode() {
      api('/api/items/' + encodeURIComponent(itemId) + '/totp').then(function (res) {
        if (res.status !== 200) {
          code.textContent = '不可用';
          code.classList.add('stale');
          return null;
        }
        return jsonOf(res);
      }).then(function (t) {
        if (!t) { return; }
        code.textContent = t.code;
        code.classList.remove('stale');
        state.totpRemaining = t.remaining_secs;
        state.totpAnchor = Date.now();
      });
    }
    fetchCode();
    state.totpTimer = setInterval(function () {
      if (!state.totpAnchor) { return; }
      var elapsed = (Date.now() - state.totpAnchor) / 1000;
      var remain = Math.max(0, state.totpRemaining - elapsed);
      bar.setAttribute('stroke-dashoffset', String(RING_C * (1 - remain / 30)));
      if (remain <= 0.5) { fetchCode(); }
    }, 250);
  }

  function stopTotp() {
    if (state.totpTimer) { clearInterval(state.totpTimer); state.totpTimer = null; }
    state.totpAnchor = null;
  }

  /* ---------------- 生成器 ---------------- */
  function generate() {
    var out = $('gen-value');
    out.textContent = '';
    var params = {
      length: parseInt($('gen-len').value, 10) || 20,
      upper: $('gen-upper').checked,
      lower: $('gen-lower').checked,
      digits: $('gen-digits').checked,
      symbols: $('gen-symbols').checked,
      exclude_ambiguous: $('gen-ambig').checked
    };
    api('/api/generate', { method: 'POST', body: JSON.stringify(params) })
      .then(function (res) { return res.status === 200 ? jsonOf(res) : null; })
      .then(function (body) {
        if (body && body.value) { out.textContent = body.value; }
        else { out.textContent = '生成失败：请至少选择一种字符集'; }
      })
      .catch(function () { out.textContent = '网络错误'; });
  }

  /* ---------------- 导出 / 登出 ---------------- */
  function doExport() {
    api('/api/export').then(function (res) {
      if (res.status !== 200) { return null; }
      return res.blob();
    }).then(function (blob) {
      if (!blob) { return; }
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.setAttribute('href', url);
      a.setAttribute('download', 'keyvault-export.json');
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(function () { URL.revokeObjectURL(url); }, 5000);
    });
  }

  function doLogout() {
    api('/api/logout', { method: 'POST' }).catch(function () {})
      .finally(function () { showLogin(); });
  }

  /* ---------------- 事件绑定 ---------------- */
  $('pair-form').addEventListener('submit', doPair);
  $('pair-code').addEventListener('input', function (ev) {
    ev.target.value = ev.target.value.replace(/\D/g, '').slice(0, 6);
  });
  $('search').addEventListener('input', function (ev) {
    var q = ev.target.value.trim();
    if (state.searchTimer) { clearTimeout(state.searchTimer); }
    state.searchTimer = setTimeout(function () {
      state.searchQ = q;
      refreshList(q);
    }, 200);
  });
  $('btn-gen').addEventListener('click', function () {
    $('generator').classList.toggle('hidden');
  });
  $('btn-generate').addEventListener('click', generate);
  $('btn-gen-copy').addEventListener('click', function () {
    var v = $('gen-value').textContent;
    if (v && v !== '······') { copyToClipboard(v, $('btn-gen-copy')); }
  });
  $('gen-len').addEventListener('input', function (ev) {
    $('gen-len-out').textContent = ev.target.value;
  });
  $('btn-export').addEventListener('click', doExport);
  $('btn-logout').addEventListener('click', doLogout);

  /* ---------------- 启动 ---------------- */
  state.token = localStorage.getItem(TOKEN_KEY) || '';
  boot();
})();
