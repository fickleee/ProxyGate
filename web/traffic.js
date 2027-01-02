const trafficView = (() => {
  const elem = name => $('traffic-' + name);
  const pad = n => String(n).padStart(2, '0');
  const dateKey = d => [d.getFullYear(), pad(d.getMonth() + 1), pad(d.getDate())].join('-');
  const shortDate = s => s.slice(5).replace('-', '/');
  const volume = row => row.up + row.down;
  const filterKeys = {apps:'app', categories:'category', backends:'backend'};
  const labels = {app:'应用', category:'分类', backend:'出口'};
  const filters = {app:'', category:'', backend:''};
  const MUTED_ROWS = new Set(['未识别', '未识别（仅 IP）', '未识别（网关采样）', 'IP 地址']);
  let range = '7', day = '', dimension = 'apps', limit = 10;
  let sourceApp = '', sourceLimit = 5, domainLimit = 5;
  let codexMode = false, sessionLimit = 10;
  let data, timer, revision = 0, fetching = false;

  function bytes(n) {
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0;
    while (n >= 1000 && i < units.length - 1) { n /= 1000; i++; }
    return n.toFixed(i === 0 || n >= 100 ? 0 : n >= 10 ? 1 : 2) + ' ' + units[i];
  }

  function controls() {
    elem('overview-button').setAttribute('aria-pressed', String(!codexMode));
    elem('codex-button').setAttribute('aria-pressed', String(codexMode));
    elem('overview-scope').classList.toggle('hidden', codexMode);
    elem('content').classList.toggle('hidden', !data || codexMode);
    elem('codex').classList.toggle('hidden', !data || !codexMode);
    for (const b of elem('periods').querySelectorAll('button'))
      b.setAttribute('aria-pressed', String(b.dataset.period === range));
    for (const b of elem('dimensions').querySelectorAll('button'))
      b.setAttribute('aria-pressed', String(b.dataset.dimension === dimension));
    elem('date').classList.toggle('active', Boolean(day));
    const active = Object.keys(filters).filter(k => filters[k]);
    const description = k => labels[k] + ' · ' + filters[k];
    elem('filters').classList.toggle('hidden', codexMode || !active.length);
    for (const b of elem('filters').querySelectorAll('[data-remove]')) {
      const k = b.dataset.remove;
      b.classList.toggle('hidden', active.length < 2 || !filters[k]);
      b.textContent = description(k) + ' ×';
      b.setAttribute('aria-label', '移除' + description(k) + '筛选');
    }
    elem('clear').textContent = active.length === 1 ? description(active[0]) + ' × 清除筛选' : '清除全部';
  }

  const shareOf = (amount, total) => total ? Math.min(100, 100 * amount / total) : 0;
  function percent(amount, total) {
    const pct = shareOf(amount, total);
    if (pct > 0 && pct < .1) return '<0.1%';
    if (pct > 99.9 && pct < 100) return '>99.9%';
    return pct.toFixed(pct % 1 ? 1 : 0) + '%';
  }

  function explain(total) {
    const {named, identified, relay, inferred} = data.coverage;
    elem('coverage').textContent = total ?
      '有域名 ' + percent(named, total) + '　应用已确认 ' + percent(identified, total) : '';
    const sampledRow = (data.apps || []).find(r => r.name === '未识别（网关采样）');
    const sampledBytes = sampledRow ? volume(sampledRow) : 0;
    const legacyEl = elem('legacy-note');
    if (legacyEl) {
      if (sampledBytes > 0 && total > 0) {
        const suffix = data.native_metering
          ? '；新版已切为原生应用与域名识别，不会再新增此类条目。'
          : '；当前后台网关尚未切到原生统计，重启或升级后台网关后将自动改用逐连接识别。';
        legacyEl.textContent = '说明：当前时段含 ' + bytes(sampledBytes) + '（' + percent(sampledBytes, total) +
          '）旧版过渡采样记录' + suffix;
        legacyEl.classList.remove('hidden');
      } else {
        legacyEl.textContent = '';
        legacyEl.classList.add('hidden');
      }
    }
    const extra = [
      relay && '中转流量 ' + percent(relay, total),
      inferred && '域名推测 ' + percent(inferred, total)
    ].filter(Boolean).join(' · ');
    const hints = {
      apps: [!filters.app && '点击应用可下钻查看具体访问域名。', extra].filter(Boolean).join(' '),
      categories: filters.category ? '已按分类筛选，可切换维度查看详情。' : '按服务用途归类，点击分类查看具体域名，可叠加应用与出口筛选。',
      destinations: '按访问域名从高到低排列；历史纯 IP 连接无法事后反查域名。',
      backends: filters.backend ? '已按出口筛选。' : '按连接实际使用的代理出口汇总，点击可查看该出口下的访问域名。',
      routes: '展示 macOS 下 Clash Verge 实际命中的出站节点；未识别表示其他出口或未匹配到节点。'
    };
    elem('hint').textContent = hints[dimension] || '';
  }

  function showRows() {
    controls();
    if (!data) return;
    const rows = data[dimension];
    const name = elem('dimensions').querySelector('[aria-pressed="true"]').textContent;
    elem('column').textContent = name;
    const total = volume(data);
    explain(total);
    const key = filterKeys[dimension];
    const html = rows.slice(0, limit).map(r => {
      const share = shareOf(volume(r), total);
      let label = esc(r.name);
      if (key && !filters[key])
        label = '<button class="app-link" data-' + key + '="' + label + '">' + label + ' ›</button>';
      if (dimension === 'destinations' && r.category)
        label += '<span class="traffic-category">' + esc(r.category) + '</span>';
      if (r.name === '未识别（网关采样）')
        label += '<span class="traffic-category legacy">旧版历史</span>';
      else if (r.name === 'Codex 远控（采样）' || r.name === 'Clash · Codex 远控 · 37482')
        label += '<span class="traffic-category">仅被控后台</span>';
      const muted = MUTED_ROWS.has(r.name) ? ' muted' : '';
      return '<tr><td>' + label + '<span class="share-track"><i class="share' + muted + '" style="width:' + share + '%"></i></span></td>' +
        '<td>' + bytes(r.down) + '</td><td>' + bytes(r.up) + '</td><td>' + bytes(volume(r)) + '</td>' +
        '<td>' + esc(percent(volume(r), total)) + '</td></tr>';
    }).join('') || '<tr><td class="empty" colspan="5">该时段暂无流量记录</td></tr>';
    replaceContent(elem('rows'), html);
    elem('more').classList.toggle('hidden', rows.length <= limit);
    if (rows.length > limit) elem('more').textContent = '再显示 ' + Math.min(20, rows.length - limit) + ' 项';
  }

  // Keep focus on the same item even when the ranking changes during a poll.
  function replaceContent(node, html) {
    if (node.lastHTML === html) return;
    const active = node.contains(document.activeElement) ? document.activeElement.dataset : null;
    node.innerHTML = node.lastHTML = html;
    if (active) {
      const key = ['sourceApp','moreDomains','date','slot',filterKeys[dimension]].find(k => active[k] != null);
      const same = key && [...node.querySelectorAll('button,[data-slot]')].find(el =>
        el.dataset[key] === active[key]);
      same?.focus({preventScroll:true});
    }
  }

  function showChart() {
    const hourly = data.days.length === 1;
    const values = hourly ? data.hours : data.days;
    const peak = Math.max(0, ...values.map(volume));
    const begin = data.started_at ? new Date(data.started_at * 1000) : null;
    const firstDay = begin && dateKey(begin);
    const today = dateKey(new Date());
    let peakLabel = '';
    const html = values.map((r,i) => {
      const val = volume(r);
      const date = hourly ? data.days[0].date : r.date;
      const label = hourly ? pad(r.hour) + '时' : shortDate(date);
      const noRecord = !val && firstDay && (date < firstDay ||
        (hourly && date === firstDay && r.hour < begin.getHours()));
      const future = hourly && date === today && r.hour > new Date().getHours();
      const details = label + ' · ' + (noRecord ? '尚未开始记录' : future ? '尚未到达' :
        bytes(val) + '　下载 ' + bytes(r.down) + '　上传 ' + bytes(r.up));
      if (val === peak && !peakLabel) peakLabel = details;
      const tick = hourly ? (i % 3 ? '' : label) :
        values.length <= 7 || i % 5 === 0 || i === values.length - 1 ? label : '';
      const interactive = !hourly && !noRecord;
      const tag = interactive ? 'button' : 'div';
      return '<' + tag + ' class="slot' + (noRecord || future ? ' unavailable' : '') +
        '" data-slot="' + i + '" data-detail="' + esc(details) + '" aria-label="' + esc(details) +
        (interactive ? '，查看每小时流量" data-date="' + esc(date) + '"' : '" tabindex="0" role="img"') +
        '><span class="stack"><span class="bar" style="height:' + (val ? 100 * val / peak : 0) +
        '%"><i class="traffic-up" style="height:' + (val ? 100 * r.up / val : 0) +
        '%"></i><i class="traffic-down" style="height:' + (val ? 100 * r.down / val : 0) +
        '%"></i></span></span><span class="label">' + esc(tick) + '</span></' + tag + '>';
    }).join('');
    const chart = elem('chart');
    chart.setAttribute('aria-label', hourly ? '每小时流量' : '每日流量，选择日期查看每小时流量');
    chart.dataset.summary = peak ? '峰值　' + peakLabel :
      firstDay && data.days[data.days.length - 1].date < firstDay ? '这段时间尚未开始记录' : '';
    replaceContent(chart, html);
    elem('point').textContent = chart.querySelector('.slot:focus, .slot:hover')?.dataset.detail || chart.dataset.summary;
  }

  function stamp(seconds) {
    const d = new Date(seconds * 1000);
    return shortDate(dateKey(d)) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
  }

  // Extension records are a separate sample. Group them locally, outside the gateway filters.
  function showSource() {
    const source = data?.source;
    elem('source').classList.toggle('hidden', !source);
    if (!source) return;
    const {rows = [], total, named, started_at, updated_at, error} = source;
    const status = elem('source-status');
    status.textContent = error || (rows.length ? '' : updated_at ?
      '该时段暂无已结束的连接记录' : '等待首次读取扩展记录…');
    status.classList.toggle('note', Boolean(error));
    status.classList.toggle('hidden', !status.textContent);
    elem('source-record').textContent = [
      started_at && stamp(started_at) + ' 起',
      updated_at && stamp(updated_at) + ' 更新'
    ].filter(Boolean).join(' · ');
    const sourceTotal = elem('source-total');
    sourceTotal.textContent = error
      ? '读取失败'
      : total
        ? '扩展记录 ' + bytes(total) + ' · 有域名 ' + percent(named, total)
        : updated_at
          ? '暂无记录'
          : '等待首次采样';
    sourceTotal.classList.toggle('warn', Boolean(error));
    elem('source-table').classList.toggle('hidden', !rows.length);

    const groups = new Map();
    for (const row of rows) {
      const app = row.app || '未知应用';
      if (!groups.has(app)) groups.set(app, {app, bytes:0, domains:[]});
      const group = groups.get(app);
      group.bytes += row.bytes;
      group.domains.push(row);
    }
    const descending = (a,b) => b.bytes - a.bytes;
    const apps = [...groups.values()].sort(descending);
    const html = apps.slice(0, sourceLimit).map(group => {
      const name = esc(group.app);
      const open = sourceApp === group.app;
      let html = '<tr><td colspan="3"><button class="app-link" data-source-app="' + name +
        '" aria-expanded="' + open + '">' + name + '</button></td><td>' + bytes(group.bytes) + '</td></tr>';
      if (!open) return html;
      for (const row of group.domains.sort(descending).slice(0, domainLimit))
        html += '<tr class="source-detail"><td></td><td>' + esc(row.destination || '未记录域名') +
          '</td><td>' + esc(row.category || '未分类') + '</td><td>' + bytes(row.bytes) + '</td></tr>';
      const more = group.domains.length - domainLimit;
      if (more > 0)
        html += '<tr class="source-detail"><td></td><td colspan="2"><button class="app-link" data-more-domains="' +
          name + '">再显示 ' + Math.min(20, more) + ' 项</button></td><td></td></tr>';
      return html;
    }).join('');
    replaceContent(elem('source-rows'), html);
    elem('source-more').classList.toggle('hidden', apps.length <= sourceLimit);
    if (apps.length > sourceLimit)
      elem('source-more').textContent = '再显示 ' + Math.min(10, apps.length - sourceLimit) + ' 个应用';
  }

  const measured = value => value == null ? '—' : bytes(value);
  const detail = text => '<span class="session-detail">' + esc(text) + '</span>';

  function localTime(seconds) {
    if (!seconds) return '—';
    const date = new Date(seconds * 1000);
    return [date.getHours(), date.getMinutes(), date.getSeconds()].map(pad).join(':') +
      detail(shortDate(dateKey(date)));
  }

  function sessionRow(s, updated) {
    // A null end is open at sampling time. Zero means the end was never observed.
    const open = s.end === null;
    const end = open ? updated : s.end;
    const elapsed = Math.floor(end - s.start);
    const duration = s.start && end && elapsed >= 0 ?
      [Math.floor(elapsed / 3600), Math.floor(elapsed / 60) % 60, elapsed % 60].map(pad).join(':') : '—';
    const kindBadge = s.reconnect == null
      ? '<span class="pill-tag">未确认</span>'
      : s.reconnect
        ? '<span class="pill-tag warn">重连</span>'
        : '<span class="pill-tag info">连接</span>';
    const attempts = s.attempts == null ? '' : detail('尝试 ' + s.attempts + ' 次');
    const history = [s.history_count != null && s.history_count + ' 次', s.partial && '不足 60 秒']
      .filter(Boolean).join(' · ');
    return '<tr><td>' + localTime(s.start) + '</td><td>' +
      (open ? '<span class="pill-tag live-dot">进行中</span>' : s.end ? localTime(s.end) : '未知') +
      '</td><td>' + duration + (open && duration !== '—' ? detail('截至采样') : '') +
      '</td><td>' + kindBadge + attempts + '</td><td>' + (open ? '待结算' : measured(s.bytes)) +
      '</td><td>' + measured(s.history_bytes) + (history ? detail(history) : '') + '</td></tr>';
  }

  function showCodex() {
    if (!data || !codexMode) return;
    const c = data.codex || {error:'当前版本暂无 Codex 分类记录。'};
    const status = elem('codex-status');
    status.textContent = c.error || '';
    status.classList.toggle('hidden', !c.error);
    elem('codex-record').textContent = c.updated_at ? stamp(c.updated_at) + ' 更新' : '';
    for (const key of ['local','remote','hosted','other','other_gateway'])
      elem('codex-' + key.replace('_','-')).textContent = measured(c[key]);
    elem('codex-count').textContent = !c.updated_at ? '' : [
      c.session_count != null && c.session_count + ' 次连接',
      c.reconnects != null && '确认重连 ' + c.reconnects + ' 次'
    ].filter(Boolean).join(' · ');
    const sessions = c.sessions || [];
    const html = sessions.slice(0, sessionLimit).map(s => sessionRow(s, c.updated_at)).join('');
    replaceContent(elem('codex-rows'), html ||
      '<tr><td class="empty" colspan="6">该时段暂无主动远控记录</td></tr>');
    const more = sessions.length - sessionLimit;
    elem('codex-more').classList.toggle('hidden', more <= 0);
    if (more > 0) elem('codex-more').textContent = '再显示 ' + Math.min(20, more) + ' 次连接';
  }

  function render(result) {
    data = result;
    const {days, started_at, updated_at} = data;
    const oldest = new Date();
    oldest.setDate(oldest.getDate() - 29);
    elem('date').min = dateKey(oldest);
    elem('date').max = dateKey(new Date());
    const period = days.length === 1 ? shortDate(days[0].date) :
      shortDate(days[0].date) + ' – ' + shortDate(days[days.length - 1].date);
    elem('range').textContent = period + ' 收发合计';
    elem('source-period').textContent = period;
    elem('codex-period').textContent = period;
    elem('total').textContent = bytes(volume(data));
    elem('up').textContent = bytes(data.up);
    elem('down').textContent = bytes(data.down);
    elem('record').textContent = started_at ? stamp(started_at) + ' 开始记录' +
      (updated_at ? ' · ' + stamp(updated_at) + ' 更新' : '') : '等待首次记录';
    showChart();
    showRows();
    showSource();
    showCodex();
    elem('content').dataset.loaded = 'true';
  }

  function message(text, error) {
    const el = elem('message');
    el.textContent = text;
    el.classList.toggle('note', Boolean(error));
    el.classList.toggle('hidden', !text);
  }

  const visible = () => ready && managerVisible && !document.hidden &&
    !$('page-traffic').classList.contains('hidden');
  async function load(force = false) {
    if ((!force && !visible()) || fetching) return;
    const current = revision;
    fetching = true;
    try {
      const yesterday = new Date();
      yesterday.setDate(yesterday.getDate() - 1);
      const args = [range === 'yesterday' || day ? 1 : Number(range),
        range === 'yesterday' ? dateKey(yesterday) : day, filters.app, filters.category, filters.backend];
      const reader = window.webkit?.messageHandlers?.proxyGateTraffic;
      const result = reader ? JSON.parse(await reader.postMessage(args)) :
        await window.pywebview.api.getTraffic(...args);
      if (current !== revision) return;
      if (result.ok) render(result);
      const warning = result.error || (result.ok ? '' : '暂时无法读取统计数据');
      message(warning || result.notice || '', warning);
    } catch {
      if (current === revision) message('流量读取失败，稍后自动重试。', true);
    } finally {
      fetching = false;
      if (current !== revision) load();
    }
  }

  function reset() {
    revision++;
    data = null;
    limit = 10;
    controls();
    elem('content').dataset.loaded = 'false';
    message('正在读取流量…');
    load();
  }

  function poll() {
    clearInterval(timer);
    if (visible()) {
      load();
      timer = setInterval(load, 10000);
    }
  }

  function chooseDate(period, selected = '') {
    range = period;
    sourceApp = '';
    sourceLimit = domainLimit = 5;
    sessionLimit = 10;
    elem('date').value = day = selected;
    reset();
  }
  elem('overview-button').onclick = () => { codexMode = false; controls(); };
  elem('codex-button').onclick = () => { codexMode = true; controls(); showCodex(); };
  elem('codex-more').onclick = () => { sessionLimit += 20; showCodex(); };
  elem('periods').onclick = e => {
    if (e.target.dataset.period) chooseDate(e.target.dataset.period);
  };
  elem('date').onchange = e => {
    const input = e.target;
    if (!input.checkValidity()) { input.value = day; return; }
    chooseDate(input.value ? '' : '7', input.value);
  };
  elem('chart').onclick = e => {
    const date = e.target.closest('[data-date]')?.dataset.date;
    if (date) chooseDate('', date);
  };
  for (const type of ['mouseover','focusin','mouseleave','focusout']) {
    elem('chart').addEventListener(type, e => {
      const detail = e.target.closest('.slot')?.dataset.detail;
      elem('point').textContent = type !== 'focusout' && detail ? detail : elem('chart').dataset.summary;
    });
  }
  elem('dimensions').onclick = e => {
    if (!e.target.dataset.dimension) return;
    dimension = e.target.dataset.dimension;
    limit = 10;
    showRows();
  };
  elem('rows').onclick = e => {
    const key = filterKeys[dimension];
    const name = key && e.target.closest('button')?.dataset[key];
    if (!name) return;
    filters[key] = name;
    dimension = 'destinations';
    reset();
    elem('clear').focus();
  };
  elem('filters').onclick = e => {
    const key = e.target.dataset.remove;
    if (!key) return;
    filters[key] = '';
    reset();
    elem('clear').focus();
  };
  elem('clear').onclick = () => {
    for (const key of Object.keys(filters)) filters[key] = '';
    dimension = 'apps';
    reset();
    (elem('periods').querySelector('[aria-pressed="true"]') || elem('date')).focus();
  };
  elem('more').onclick = () => { limit += 20; showRows(); };
  elem('source-rows').onclick = e => {
    const action = e.target.closest('button')?.dataset;
    if (action?.sourceApp) {
      sourceApp = sourceApp === action.sourceApp ? '' : action.sourceApp;
      domainLimit = 5;
    } else if (action?.moreDomains) domainLimit += 20;
    else return;
    showSource();
  };
  elem('source-more').onclick = () => { sourceLimit += 10; showSource(); };
  document.addEventListener('visibilitychange', poll);
  document.addEventListener('managervisibilitychange', poll);
  window.addEventListener('pywebviewready', poll);
  return {poll, load};
})();
