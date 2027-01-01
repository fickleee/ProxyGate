const trafficView = (() => {
  const elem = name => $('traffic-' + name);
  const pad = n => String(n).padStart(2, '0');
  const dateKey = d => [d.getFullYear(), pad(d.getMonth() + 1), pad(d.getDate())].join('-');
  const shortDate = s => s.slice(5).replace('-', '/');
  const volume = row => row.up + row.down;
  const hints = {
    apps: '选择应用可查看它的目的地。中转进程或短连接有时无法识别原应用。',
    destinations: '按连接的首个目标域名汇总。数字地址统一显示为「IP 地址」，无法解析的目标计入未识别。',
    backends: '按连接实际使用的本地代理软件汇总。切换出口后，旧连接仍计入原出口。',
    routes: '直连指代理软件选择了直连。未识别表示没有匹配到节点。节点名中的倍率不参与合计。'
  };
  let range = '7', day = '', app = '', dimension = 'apps', limit = 10;
  let data, timer, revision = 0, fetching = false;

  function bytes(n) {
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let i = 0;
    while (n >= 1000 && i < units.length - 1) { n /= 1000; i++; }
    return n.toFixed(i === 0 || n >= 100 ? 0 : n >= 10 ? 1 : 2) + ' ' + units[i];
  }

  function controls() {
    for (const b of elem('periods').querySelectorAll('button'))
      b.setAttribute('aria-pressed', String(b.dataset.period === range));
    for (const b of elem('dimensions').querySelectorAll('button'))
      b.setAttribute('aria-pressed', String(b.dataset.dimension === dimension));
    elem('date').classList.toggle('active', Boolean(day));
    elem('clear').textContent = app + '  ×  清除筛选';
    elem('clear').classList.toggle('hidden', !app);
  }

  function showRows() {
    controls();
    if (!data) return;
    const rows = data[dimension];
    const name = elem('dimensions').querySelector('[aria-pressed="true"]').textContent;
    elem('column').textContent = name;
    elem('hint').textContent = app && dimension === 'apps' ? '已按应用筛选，清除筛选可返回全部应用。' : hints[dimension];
    const total = volume(data);
    const html = rows.slice(0, limit).map(r => {
      const share = total ? Math.min(100, 100 * volume(r) / total) : 0;
      const label = dimension === 'apps' && !app
        ? '<button class="app-link" data-app="' + esc(r.name) + '">' + esc(r.name) + ' ›</button>'
        : esc(r.name);
      return '<tr><td>' + label + '<i class="share" style="width:' + share + '%"></i></td>' +
        '<td>' + bytes(r.down) + '</td><td>' + bytes(r.up) + '</td><td>' + bytes(volume(r)) + '</td>' +
        '<td>' + (share > 0 && share < .1 ? '&lt;0.1' : share.toFixed(1)) + '%</td></tr>';
    }).join('') || '<tr><td class="empty" colspan="5">该时段暂无流量记录</td></tr>';
    replaceContent(elem('rows'), html);
    elem('more').classList.toggle('hidden', rows.length <= limit);
    if (rows.length > limit) elem('more').textContent = '再显示 ' + Math.min(20, rows.length - limit) + ' 项';
  }

  // Keep keyboard focus on the same application or time when totals change.
  function replaceContent(node, html) {
    if (node.lastHTML === html) return;
    const active = node.contains(document.activeElement) ? document.activeElement.dataset : null;
    node.innerHTML = node.lastHTML = html;
    if (active) {
      const same = [...node.querySelectorAll('[data-app],[data-slot]')].find(el =>
        el.dataset.app === active.app && el.dataset.slot === active.slot);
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

  function render(result) {
    data = result;
    const {days, started_at, updated_at} = data;
    const oldest = new Date();
    oldest.setDate(oldest.getDate() - 29);
    elem('date').min = dateKey(oldest);
    elem('date').max = dateKey(new Date());
    elem('range').textContent = (days.length === 1 ? shortDate(days[0].date) :
      shortDate(days[0].date) + ' – ' + shortDate(days[days.length - 1].date)) + ' 收发合计';
    elem('total').textContent = bytes(volume(data));
    elem('up').textContent = bytes(data.up);
    elem('down').textContent = bytes(data.down);
    const stamp = seconds => {
      const d = new Date(seconds * 1000);
      return shortDate(dateKey(d)) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
    };
    elem('record').textContent = started_at ? stamp(started_at) + ' 开始记录' +
      (updated_at ? ' · ' + stamp(updated_at) + ' 更新' : '') : '等待首次记录';
    showChart();
    showRows();
    elem('content').classList.remove('hidden');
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
        range === 'yesterday' ? dateKey(yesterday) : day, app];
      const reader = window.webkit?.messageHandlers?.proxyGateTraffic;
      const result = reader ? JSON.parse(await reader.postMessage(args)) :
        await window.pywebview.api.getTraffic(...args);
      if (current !== revision) return;
      if (result.ok) render(result);
      const warning = result.error || (result.ok ? '' : '暂时无法读取统计数据');
      message(warning, warning);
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
    elem('content').classList.add('hidden');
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
    elem('date').value = day = selected;
    reset();
  }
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
    const name = e.target.closest('[data-app]')?.dataset.app;
    if (!name) return;
    app = name;
    dimension = 'destinations';
    reset();
    elem('clear').focus();
  };
  elem('clear').onclick = () => {
    app = '';
    dimension = 'apps';
    reset();
  };
  elem('more').onclick = () => { limit += 20; showRows(); };
  document.addEventListener('visibilitychange', poll);
  document.addEventListener('managervisibilitychange', poll);
  window.addEventListener('pywebviewready', poll);
  return {poll, load};
})();
