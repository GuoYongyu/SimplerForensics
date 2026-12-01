import { parseIp } from './database.js';
const sources = [
  { id: 'ip2region', name: 'ip2region', caption: '国家 / 省市 / 运营商' },
  { id: 'dbip', name: 'DB-IP Lite Country', caption: '国家 · 2026-11' },
  { id: 'iptoasn', name: 'IPtoASN', caption: 'ASN / 网络组织 / 国家代码' }
];
const input = document.getElementById('ip-input');
const button = document.getElementById('lookup-ip');
const status = document.getElementById('ip-status');
const results = document.getElementById('ip-results');
let worker, queryId = 0, busy = false, matched = 0, failed = 0, activeAddress = '';
const escapeHtml = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const states = source => document.getElementById(`${source}-source`).querySelector('.ip-source-state');
function setBusy(value) {
  busy = value; button.disabled = value;
  button.innerHTML = value ? '<span class="ip-spinner" aria-hidden="true"></span> 查询中…' : '查询位置 <span aria-hidden="true">↗</span>';
  results.setAttribute('aria-busy', String(value));
}
function finishError(message) {
  setBusy(false); status.textContent = message;
  document.querySelectorAll('.ip-result-card.is-loading').forEach(card => { card.classList.remove('is-loading'); card.querySelector('.ip-result-content').textContent = message; card.querySelector('header span').textContent = '查询失败'; });
  sources.forEach(source => { if (states(source.id).textContent.includes('载入') || states(source.id).textContent.includes('加载')) states(source.id).textContent = '查询失败，可重试'; });
}
function getWorker() {
  if (!worker) {
    worker = new Worker(new URL('./worker.js', import.meta.url), { type: 'module' });
    worker.onerror = event => { event.preventDefault(); worker.terminate(); worker = null; finishError('查询器启动失败，请通过项目本地服务器打开页面后重试。'); };
    worker.onmessage = ({ data }) => {
      if (data.id !== queryId) return;
      if (data.type === 'fatal') { finishError(data.error); return; }
      if (data.type === 'done') {
        setBusy(false);
        document.getElementById('loaded-count').textContent = `${sources.length - failed} 个来源已查询`;
        status.textContent = `查询完成（${activeAddress}）：${matched} 个来源命中${failed ? `，${failed} 个来源载入失败，可重新查询` : ''}。各来源结果仅供参考。`;
        return;
      }
      const card = document.getElementById(`result-${data.source}`);
      if (data.type === 'progress') {
        states(data.source).textContent = data.message;
        card.querySelector('.ip-result-content').textContent = data.message;
        return;
      }
      const fields = data.fields;
      const hasFields = fields && Object.values(fields).some(value => value && value !== '0' && value !== 'ZZ');
      if (hasFields) matched++;
      if (data.error) failed++;
      const label = data.error ? '载入失败' : hasFields ? '命中' : '未命中';
      states(data.source).textContent = label;
      card.classList.remove('is-loading');
      card.querySelector('header span').textContent = label;
      card.querySelector('.ip-result-content').innerHTML = data.error ? `<p class="ip-no-hit">${escapeHtml(data.error)}，请重试。</p>` : hasFields ? `<dl>${Object.entries({ 国家: fields.country, 国家代码: fields.countryCode, 地区: fields.region, 城市: fields.city, '运营商 / 组织': fields.isp, ASN: fields.asn }).filter(([,v]) => v && v !== '0').map(([key,value]) => `<div><dt>${key}</dt><dd>${escapeHtml(value)}</dd></div>`).join('')}</dl>` : '<p class="ip-no-hit">此来源暂无该地址的有效记录。</p>';
    };
  }
  return worker;
}
function query() {
  if (busy) return;
  const address = input.value.trim();
  if (!parseIp(address)) { results.hidden = true; status.textContent = '请输入有效的 IPv4 或 IPv6 地址。'; return; }
  matched = 0; failed = 0; queryId++; activeAddress = address;
  setBusy(true); results.hidden = false;
  status.textContent = `正在查询 ${address}，按需载入本地网段数据…`;
  results.innerHTML = sources.map(source => `<article class="ip-result-card is-loading" id="result-${source.id}"><header><strong>${source.name}</strong><span>查询中</span></header><p class="subtle">${source.caption}</p><div class="ip-result-content">等待载入当前网段…</div></article>`).join('');
  sources.forEach(source => { states(source.id).textContent = '等待载入当前网段…'; });
  try { getWorker().postMessage({ id: queryId, address }); } catch (error) { finishError(`查询失败：${error.message}`); }
}
button.addEventListener('click', query);
input.addEventListener('keydown', event => { if (event.key === 'Enter') query(); });
