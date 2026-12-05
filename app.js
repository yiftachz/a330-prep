/* A330 exam practice — offline PWA. Question data is AES-GCM encrypted; the key is derived from the user's password. */
'use strict';
const CFG = {
  systems:     { label: 'Systems',     practice: [10, 25, 50, 100], practiceDefault: 10, exam: 100 },
  performance: { label: 'Performance', practice: [10],              practiceDefault: 10, exam: 10 },
  memory:      { label: 'Memory',      practice: [10],              practiceDefault: 10, exam: 10 },
};
const PASS_MARK = 80;
const LS_PROGRESS = 'a330.progress.v1', LS_SESSION = 'a330.session.v1', LS_PREF = 'a330.pref.v1';
const $ = (s, el = document) => el.querySelector(s);
const view = $('#view');
let META = null, KEY = null, Q = [], QBYID = {};
const imgCache = new Map();

/* ---------------- crypto ---------------- */
const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
async function deriveKey(pw, meta) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: b64(meta.salt), iterations: meta.iter, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
}
async function decrypt(buf, key = KEY) {
  const u = new Uint8Array(buf);
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv: u.slice(0, 12) }, key, u.slice(12));
}
async function fetchBin(path) {
  const r = await fetch(path, { cache: 'no-cache' }).catch(() => null) || await caches.match(path);
  if (!r || !r.ok) throw new Error('missing ' + path);
  return r.arrayBuffer();
}
/* remember the (non-extractable) key in IndexedDB */
function idb() {
  return new Promise((res, rej) => {
    const r = indexedDB.open('a330', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('k');
    r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
  });
}
async function idbGet(k) { const db = await idb(); return new Promise(r => { const t = db.transaction('k').objectStore('k').get(k); t.onsuccess = () => r(t.result); t.onerror = () => r(null); }); }
async function idbSet(k, v) { const db = await idb(); return new Promise(r => { try { const t = db.transaction('k', 'readwrite'); t.objectStore('k').put(v, k); t.oncomplete = () => r(); t.onerror = () => r(); } catch { r(); } }); }
async function idbDel(k) { const db = await idb(); return new Promise(r => { const t = db.transaction('k', 'readwrite'); t.objectStore('k').delete(k); t.oncomplete = () => r(); }); }

async function tryKey(key) {
  const chk = await decrypt(b64(META.check), key);
  if (new TextDecoder().decode(chk) !== 'A330-OK') throw new Error('bad');
  const data = JSON.parse(new TextDecoder().decode(await decrypt(await fetchBin('data/q.bin'), key)));
  KEY = key; Q = data; QBYID = Object.fromEntries(Q.map(q => [q.id, q]));
}
async function imgURL(name) {
  if (imgCache.has(name)) return imgCache.get(name);
  const p = (async () => URL.createObjectURL(new Blob([await decrypt(await fetchBin(`data/img/${name}.bin`))], { type: 'image/webp' })))();
  imgCache.set(name, p); p.catch(() => imgCache.delete(name)); return p;
}

/* ---------------- storage ---------------- */
function loadJSON(k, d) { try { return JSON.parse(localStorage.getItem(k)) || d; } catch { return d; } }
function saveJSON(k, v) { localStorage.setItem(k, JSON.stringify(v)); }
let P = loadJSON(LS_PROGRESS, null) || { v: 1, shown: {}, right: {}, wrong: {}, history: [] };
const saveP = () => saveJSON(LS_PROGRESS, P);
let PREF = loadJSON(LS_PREF, { n: 10 });

/* ---------------- helpers ---------------- */
const esc = s => s.replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
function rich(text, u) {
  let h = esc(text);
  for (const s of u || []) h = h.split(esc(s)).join(`<u>${esc(s)}</u>`);
  return h;
}
const shuffle = a => { for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; };
const pool = set => Q.filter(q => (q.sets || [q.set]).includes(set));
const sizeFor = (set, n) => Math.min(n, pool(set).length);   // a small set (Memory) uses all its questions
const sameSet = (a, b) => a.length === b.length && a.every(x => b.includes(x));
function setTitle(t, home = true) { $('#title').textContent = t; $('#btnHome').hidden = !home; }
function barButtons(html) { $('#barRight').innerHTML = html || ''; }
function pick(set, n) {
  // least-shown first, random tie-break; then random order
  const arr = pool(set).map(q => ({ q, s: P.shown[q.id] || 0, r: Math.random() }));
  arr.sort((a, b) => a.s - b.s || a.r - b.r);
  return shuffle(arr.slice(0, n).map(x => x.q.id));
}

/* ---------------- screens ---------------- */
function lockScreen(msg = '') {
  setTitle('A330 Exam Practice', false); barButtons('');
  view.innerHTML = `<div class="card" style="max-width:420px;margin:2rem auto">
    <h2>Unlock</h2>
    <p class="muted small">The question bank is encrypted. Enter the password to open it on this device.</p>
    <form id="f"><input type="password" id="pw" autocomplete="current-password" placeholder="Password" autofocus>
    <label class="chk"><input type="checkbox" id="rem" checked> Remember on this device</label>
    <div class="err" id="err">${esc(msg)}</div>
    <button class="btn primary" style="width:100%">Open</button></form></div>`;
  $('#f').onsubmit = async e => {
    e.preventDefault(); $('#err').textContent = 'Checking…';
    try {
      const key = await deriveKey($('#pw').value, META);
      await tryKey(key);
      if ($('#rem').checked) { try { await idbSet('key:' + META.salt, key); } catch { /* storage not available */ } }
      home();
    } catch (err) { $('#err').textContent = String(err.message).startsWith('missing') ? 'Data not available offline yet — connect once to download.' : 'Wrong password.'; }
  };
}

function setStats(set) {
  const ids = pool(set).map(q => q.id);
  const seen = ids.filter(id => P.shown[id]).length;
  const min = ids.length ? Math.min(...ids.map(id => P.shown[id] || 0)) : 0;
  const right = ids.reduce((s, id) => s + (P.right[id] || 0), 0), wrong = ids.reduce((s, id) => s + (P.wrong[id] || 0), 0);
  return { total: ids.length, seen, min, acc: right + wrong ? Math.round(100 * right / (right + wrong)) : null };
}

function home() {
  setTitle('A330 Exam Practice', false);
  barButtons(`<button class="barbtn" id="bLock">Lock</button>`);
  $('#bLock').onclick = async () => { await idbDel('key:' + META.salt).catch(() => {}); KEY = null; Q = []; imgCache.clear(); lockScreen(); };
  const sess = loadJSON(LS_SESSION, null);
  let h = '';
  if (sess && !sess.done && sess.ids.every(id => QBYID[id])) {
    h += `<div class="card"><div class="row"><div><b>Unfinished ${CFG[sess.set].label} ${sess.mode}</b>
      <div class="muted small">Question ${sess.i + 1} of ${sess.ids.length}</div></div><span class="spacer"></span>
      <button class="btn" id="discard">Discard</button><button class="btn primary" id="resume">Resume</button></div></div>`;
  }
  for (const set of Object.keys(CFG)) {
    if (!pool(set).length) continue;
    const c = CFG[set], st = setStats(set);
    const nSel = set === 'systems' ? (c.practice.includes(PREF.n) ? PREF.n : c.practiceDefault) : 10;
    h += `<div class="card"><h2>${c.label}</h2>
      <div class="stats"><div><b>${st.total}</b><span class="small muted">questions</span></div>
      <div><b>${st.seen}</b><span class="small muted">seen</span></div>
      <div><b>${st.acc === null ? '–' : st.acc + '%'}</b><span class="small muted">correct</span></div></div>
      <div class="meter" title="seen"><i style="width:${st.total ? 100 * st.seen / st.total : 0}%"></i></div>
      <p class="small muted" style="margin:.2rem 0 .8rem">Every question has been shown at least ${st.min}×. New sessions take the least-shown questions first.</p>
      <div class="modes">
        <div class="mode"><h3>Practice</h3><p class="small muted">Answer is shown after each question.</p>
          ${c.practice.length > 1 ? `<div class="seg" data-set="${set}">${c.practice.map(n => `<button data-n="${n}" class="${n === nSel ? 'on' : ''}">${n}</button>`).join('')}</div>` : `<p class="small"><b>${sizeFor(set, c.practice[0])}</b> questions</p>`}
          <div style="margin-top:.7rem"><button class="btn primary" data-start="${set}" data-mode="practice">Start practice</button></div></div>
        <div class="mode"><h3>Exam</h3><p class="small muted">${sizeFor(set, c.exam)} questions · grade and answers at the end · pass mark ${PASS_MARK}%.</p>
          <div style="margin-top:.7rem"><button class="btn primary" data-start="${set}" data-mode="exam">Start exam</button></div></div>
      </div></div>`;
  }
  h += `<div class="card"><h3>Progress on this device</h3>
    <p class="small muted">Shown-counts and results are stored only in this browser. Export them to move to another device.</p>
    <div class="row"><button class="btn" id="exp">Export</button><button class="btn" id="imp">Import</button>
    <button class="btn ghost" id="hist">History</button><span class="spacer"></span><button class="btn danger ghost" id="reset">Reset</button></div></div>
    <p class="center small muted">Bank v${esc(META.version)} · ${Q.length} questions · sources: ${esc(META.sources || '')}</p>`;
  view.innerHTML = h;
  view.querySelectorAll('.seg').forEach(seg => seg.onclick = e => {
    const b = e.target.closest('button'); if (!b) return;
    PREF.n = +b.dataset.n; saveJSON(LS_PREF, PREF);
    seg.querySelectorAll('button').forEach(x => x.classList.toggle('on', x === b));
  });
  view.querySelectorAll('[data-start]').forEach(b => b.onclick = () => {
    const set = b.dataset.start, mode = b.dataset.mode;
    const n = sizeFor(set, mode === 'exam' ? CFG[set].exam : (set === 'systems' ? (CFG.systems.practice.includes(PREF.n) ? PREF.n : 10) : CFG[set].practice[0]));
    const s = { set, mode, ids: pick(set, n), i: 0, ans: {}, checked: {}, flags: {}, seen: {}, done: false, started: Date.now() };
    saveJSON(LS_SESSION, s); quiz(s);
  });
  if ($('#resume')) { $('#resume').onclick = () => quiz(sess); $('#discard').onclick = () => { localStorage.removeItem(LS_SESSION); home(); }; }
  $('#exp').onclick = exportProgress; $('#imp').onclick = () => $('#importFile').click();
  $('#reset').onclick = () => { if (confirm('Reset all progress (shown-counts, results, history) on this device?')) { P = { v: 1, shown: {}, right: {}, wrong: {}, history: [] }; saveP(); home(); } };
  $('#hist').onclick = historyScreen;
  window.scrollTo(0, 0);
}

function historyScreen() {
  setTitle('History');
  barButtons('');
  const rows = P.history.slice().reverse().map(h => `<div class="res"><b>${CFG[h.set].label} ${h.mode}</b> — ${h.score}/${h.n} (${Math.round(100 * h.score / h.n)}%)
    <div class="small muted">${new Date(h.t).toLocaleString()}</div></div>`).join('');
  view.innerHTML = `<div class="card"><h2>History</h2>${rows || '<p class="muted">No finished sessions yet.</p>'}</div>`;
}

/* ---------------- quiz ---------------- */
let S = null;
function persist() { saveJSON(LS_SESSION, S); }
function markShown(id) {
  if (S.seen[id]) return;
  S.seen[id] = 1; P.shown[id] = (P.shown[id] || 0) + 1; saveP(); persist();
}

async function renderFigs(q, holder, label) {
  if (!q.figs.length) return;
  const wrap = document.createElement('div');
  wrap.className = 'figs collapsible';
  wrap.innerHTML = `<button class="btn figbtn">&#128444; Show figure${q.figs.length > 1 ? 's (' + q.figs.length + ')' : ''}</button>`;
  holder.appendChild(wrap);
  wrap.querySelector('.figbtn').onclick = () => openViewer(q.figs, label);
  for (const f of q.figs) {
    const im = new Image(); im.alt = 'Figure'; im.onclick = () => openViewer(q.figs, label);
    wrap.appendChild(im);
    imgURL(f).then(u => im.src = u).catch(() => { im.alt = 'Figure not available offline'; });
  }
}
async function openViewer(names, cap) {
  const v = $('#viewer'), body = $('#vbody');
  $('#vcap').textContent = cap || ''; body.className = ''; body.innerHTML = '';
  v.hidden = false; document.body.style.overflow = 'hidden';
  for (const n of names) { const im = new Image(); im.alt = 'Image'; body.appendChild(im); imgURL(n).then(u => im.src = u).catch(() => { im.alt = 'Image not available offline'; }); }
}
$('#vclose').onclick = () => { $('#viewer').hidden = true; document.body.style.overflow = ''; };
$('#vzoom').onclick = () => $('#vbody').classList.toggle('zoom');
document.addEventListener('keydown', e => { if (e.key === 'Escape' && !$('#viewer').hidden) $('#vclose').click(); });

function optsHTML(q, chosen, reveal, locked) {
  return q.opts.map((o, i) => {
    const sel = chosen.includes(i), isAns = q.ans.includes(i);
    let cls = 'opt' + (q.multi ? ' multi' : '') + (sel ? ' sel' : '') + (locked ? ' locked' : '');
    let tag = '';
    if (reveal) {
      if (isAns) { cls += ' right'; tag = `<span class="tag ok">correct</span>`; }
      else if (sel) { cls += ' wrong'; tag = `<span class="tag bad">your answer</span>`; }
    }
    return `<button class="${cls}" data-i="${i}"><span class="mk"></span><span class="tx">${rich(o, q.u)}${tag}</span></button>`;
  }).join('');
}
function notes(q) {
  let h = '';
  if (q.flags.includes('conflict')) h += `<div class="note">Sources disagree on the correct answer for this question — every marked version is kept as its own question.</div>`;
  if (q.flags.includes('source_changed')) h += `<div class="note">In the source the marked answer was changed between two screenshots; the final one is used.</div>`;
  if (q.flags.includes('answer_other_copy')) h += `<div class="note">The correct answer is marked in another copy of this question — both are under “View original”.</div>`;
  if (q.flags.includes('fig_partial')) h += `<div class="note">The figure was only partly captured in the source screenshots.</div>`;
  return h;
}
function isRight(q, chosen) { return sameSet(chosen || [], q.ans); }

function quiz(sess) {
  S = sess;
  const q = QBYID[S.ids[S.i]], n = S.ids.length, c = CFG[S.set];
  markShown(q.id);
  const exam = S.mode === 'exam', checked = !!S.checked[q.id], chosen = S.ans[q.id] || [];
  setTitle(`${c.label} · ${exam ? 'Exam' : 'Practice'}`);
  barButtons(exam ? `<button class="barbtn" id="bGrid">Overview</button>` : '');
  const answeredN = S.ids.filter(id => (S.ans[id] || []).length).length;
  let h = `<div class="qhead"><b>${S.i + 1}/${n}</b><div class="meter"><i style="width:${100 * (exam ? answeredN : S.i + (checked ? 1 : 0)) / n}%"></i></div>
    ${exam && S.flags[q.id] ? '<span class="tag" style="background:var(--warnbg);color:var(--warn)">flagged</span>' : ''}</div>
    <div class="card"><div id="figs"></div><div class="qtext">${rich(q.q, q.u)}</div>
    ${q.multi ? '<div class="hint">Select all answers that apply.</div>' : ''}
    <div class="opts">${optsHTML(q, chosen, checked, checked)}</div>`;
  if (checked) {
    const ok = isRight(q, chosen);
    h += `<div class="feedback ${ok ? 'ok' : 'bad'}">${ok ? '✓ Correct' : '✗ Incorrect'}</div>${notes(q)}
      <div class="row" style="margin-top:.5rem"><button class="btn" id="bOrig">View original</button></div><div class="orig" id="orig"></div>`;
  }
  h += `</div>`;
  if (exam) h += `<div class="small muted center">Answered ${answeredN} of ${n}. You can go back and change answers until you submit.</div>`;
  view.innerHTML = h;
  renderFigs(q, $('#figs'), `Question ${S.i + 1}`);
  // dock
  let dock = $('.dock'); if (!dock) { dock = document.createElement('div'); dock.className = 'dock'; document.body.appendChild(dock); }
  if (exam) {
    dock.innerHTML = `<div class="in"><button class="btn" id="bPrev" ${S.i ? '' : 'disabled'}>&#9664; Prev</button>
      <button class="btn ${S.flags[q.id] ? 'flagged' : ''}" id="bFlag">&#9873; Flag</button>
      ${S.i < n - 1 ? `<button class="btn primary" id="bNext">Next &#9654;</button>` : `<button class="btn primary" id="bSubmit">Submit</button>`}</div>`;
  } else {
    dock.innerHTML = `<div class="in">${checked
      ? `<button class="btn primary" id="bNext">${S.i < n - 1 ? 'Next &#9654;' : 'See results'}</button>`
      : `<button class="btn primary" id="bCheck" ${chosen.length ? '' : 'disabled'}>Check answer</button>`}</div>`;
  }
  // events
  if (!checked) view.querySelectorAll('.opt').forEach(b => b.onclick = () => {
    const i = +b.dataset.i; let a = (S.ans[q.id] || []).slice();
    if (q.multi) a = a.includes(i) ? a.filter(x => x !== i) : [...a, i].sort(); else a = [i];
    S.ans[q.id] = a; persist();
    view.querySelectorAll('.opt').forEach(x => x.classList.toggle('sel', a.includes(+x.dataset.i)));
    if ($('#bCheck')) $('#bCheck').disabled = !a.length;
    if (exam) { const an = S.ids.filter(id => (S.ans[id] || []).length).length; $('.qhead .meter i').style.width = (100 * an / n) + '%'; }
  });
  const go = i => { S.i = i; persist(); quiz(S); window.scrollTo(0, 0); };
  if ($('#bCheck')) $('#bCheck').onclick = () => {
    S.checked[q.id] = 1; const ok = isRight(q, S.ans[q.id]);
    (ok ? P.right : P.wrong)[q.id] = ((ok ? P.right : P.wrong)[q.id] || 0) + 1; saveP(); persist(); quiz(S);
  };
  if ($('#bOrig')) $('#bOrig').onclick = () => showOrig(q, $('#orig'), $('#bOrig'));
  if ($('#bNext')) $('#bNext').onclick = () => (!exam && S.i === n - 1) ? finish() : go(S.i + 1);
  if ($('#bPrev')) $('#bPrev').onclick = () => go(S.i - 1);
  if ($('#bFlag')) $('#bFlag').onclick = () => { S.flags[q.id] = !S.flags[q.id]; persist(); quiz(S); };
  if ($('#bSubmit')) $('#bSubmit').onclick = () => submitExam();
  if ($('#bGrid')) $('#bGrid').onclick = () => overview();
}
async function showOrig(q, holder, btn) {
  if (holder.childElementCount) { holder.innerHTML = ''; btn.textContent = 'View original'; return; }
  btn.textContent = 'Hide original';
  holder.innerHTML = `<div class="small muted" style="margin-top:.5rem">Source: ${esc(q.src)}</div>`;
  for (const o of q.orig) { const im = new Image(); im.alt = 'Original'; holder.appendChild(im); im.onclick = () => openViewer(q.orig, 'Original'); imgURL(o).then(u => im.src = u).catch(() => { im.alt = 'Image not available offline'; }); }
}
function overview() {
  const n = S.ids.length;
  setTitle(`${CFG[S.set].label} · Exam overview`);
  barButtons('');
  const un = S.ids.filter(id => !(S.ans[id] || []).length).length, fl = S.ids.filter(id => S.flags[id]).length;
  view.innerHTML = `<div class="card"><h2>Overview</h2><p class="small muted">${n - un} answered · ${un} unanswered · ${fl} flagged. Tap a number to go to it.</p>
    <div class="grid">${S.ids.map((id, i) => `<button data-i="${i}" class="${(S.ans[id] || []).length ? 'ans' : ''} ${S.flags[id] ? 'flag' : ''} ${i === S.i ? 'cur' : ''}">${i + 1}</button>`).join('')}</div></div>`;
  $('.dock').innerHTML = `<div class="in"><button class="btn" id="bBack">Back to question</button><button class="btn primary" id="bSubmit">Submit exam</button></div>`;
  view.querySelectorAll('.grid button').forEach(b => b.onclick = () => { S.i = +b.dataset.i; persist(); quiz(S); });
  $('#bBack').onclick = () => quiz(S); $('#bSubmit').onclick = submitExam;
}
function submitExam() {
  const un = S.ids.filter(id => !(S.ans[id] || []).length).length, fl = S.ids.filter(id => S.flags[id]).length;
  let msg = 'Submit the exam?';
  if (un) msg += `\n${un} question(s) unanswered (they count as wrong).`;
  if (fl) msg += `\n${fl} question(s) flagged.`;
  if (!confirm(msg)) return;
  for (const id of S.ids) { const ok = isRight(QBYID[id], S.ans[id]); (ok ? P.right : P.wrong)[id] = ((ok ? P.right : P.wrong)[id] || 0) + 1; S.checked[id] = 1; }
  saveP(); finish();
}
function finish() {
  S.done = true;
  const ids = S.ids.filter(id => S.mode === 'exam' || S.checked[id]);
  const score = ids.filter(id => isRight(QBYID[id], S.ans[id])).length;
  P.history.push({ t: Date.now(), set: S.set, mode: S.mode, n: ids.length, score }); if (P.history.length > 200) P.history.shift(); saveP();
  localStorage.removeItem(LS_SESSION);
  results(S, ids, score);
}
function results(s, ids, score) {
  const pct = ids.length ? Math.round(100 * score / ids.length) : 0, exam = s.mode === 'exam';
  const passed = ids.length > 0 && score * 100 >= PASS_MARK * ids.length;   // exact, not the rounded %
  setTitle(`${CFG[s.set].label} · Results`);
  barButtons('');
  let h = `<div class="card center"><div class="score ${exam ? (passed ? 'pass' : 'fail') : ''}">${pct}%</div>
    <p>${score} of ${ids.length} correct${exam ? ` — <b class="${passed ? 'pass' : 'fail'}">${passed ? 'PASS' : 'FAIL'}</b> (pass mark ${PASS_MARK}%)` : ''}</p>
    <div class="row" style="justify-content:center"><button class="btn" id="fAll">All</button><button class="btn" id="fWrong">Wrong only</button></div></div>
    <div class="card" id="list">`;
  ids.forEach((id, k) => {
    const q = QBYID[id], a = s.ans[id] || [], ok = isRight(q, a);
    h += `<details class="res" data-ok="${ok ? 1 : 0}"><summary><span class="n">${k + 1}.</span><span style="flex:1">${rich(q.q.split('\n').join(' '), q.u)}</span>
      <span class="tag ${ok ? 'ok' : 'bad'}">${ok ? '✓' : '✗'}</span></summary>
      <div data-id="${id}" class="detail"></div></details>`;
  });
  h += `</div>`;
  view.innerHTML = h;
  let d = $('.dock'); if (!d) { d = document.createElement('div'); d.className = 'dock'; document.body.appendChild(d); }
  d.innerHTML = `<div class="in"><button class="btn primary" id="bHomeEnd">Done</button></div>`;
  $('#bHomeEnd').onclick = () => { d.remove(); home(); };
  view.querySelectorAll('details.res').forEach(det => det.addEventListener('toggle', () => {
    const box = det.querySelector('.detail'); if (!det.open || box.childElementCount) return;
    const q = QBYID[box.dataset.id], a = s.ans[q.id] || [];
    box.innerHTML = `<div id="fx"></div><div class="opts" style="margin-top:.6rem">${optsHTML(q, a, true, true)}</div>${a.length ? '' : '<p class="small bad">Not answered.</p>'}${notes(q)}
      <div class="row" style="margin-top:.5rem"><button class="btn">View original</button></div><div class="orig"></div>`;
    renderFigs(q, box.querySelector('#fx'), 'Figure');
    const btn = box.querySelector('.row .btn'); btn.onclick = () => showOrig(q, box.querySelector('.orig'), btn);
  }));
  $('#fAll').onclick = () => view.querySelectorAll('details.res').forEach(x => x.hidden = false);
  $('#fWrong').onclick = () => view.querySelectorAll('details.res').forEach(x => x.hidden = x.dataset.ok === '1');
  window.scrollTo(0, 0);
}

/* ---------------- export / import ---------------- */
function exportProgress() {
  const blob = new Blob([JSON.stringify({ app: 'a330-practice', exported: new Date().toISOString(), progress: P }, null, 1)], { type: 'application/json' });
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob);
  a.download = `a330-progress-${new Date().toISOString().slice(0, 10)}.json`; document.body.appendChild(a); a.click(); a.remove();
}
$('#importFile').onchange = async e => {
  const f = e.target.files[0]; e.target.value = ''; if (!f) return;
  try {
    const d = JSON.parse(await f.text()), p = d.progress || d;
    if (!p.shown) throw 0;
    for (const k of ['shown', 'right', 'wrong']) for (const [id, v] of Object.entries(p[k] || {})) P[k][id] = Math.max(P[k][id] || 0, v);
    const seen = new Set(P.history.map(h => h.t)); for (const h of p.history || []) if (!seen.has(h.t)) P.history.push(h);
    P.history.sort((a, b) => a.t - b.t); saveP(); alert('Progress imported.'); home();
  } catch { alert('That file is not an A330 progress export.'); }
};

/* ---------------- boot ---------------- */
function updateBanner() {
  if ($('#upd')) return;
  const b = document.createElement('div'); b.id = 'upd'; b.className = 'upd';
  b.innerHTML = `New version downloaded. <button class="btn primary">Reload</button>`;
  b.querySelector('button').onclick = () => location.reload();
  document.body.appendChild(b);
}
$('#btnHome').onclick = () => {
  if (S && !S.done && !confirm('Leave this session? You can resume it from the home screen.')) return;
  const d = $('.dock'); if (d) d.remove(); S = null; home();
};
(async function boot() {
  if ('serviceWorker' in navigator) {
    const hadSW = !!navigator.serviceWorker.controller;
    navigator.serviceWorker.register('sw.js').catch(() => {});
    navigator.serviceWorker.addEventListener('controllerchange', () => { if (hadSW) updateBanner(); });
  }
  try { META = JSON.parse(new TextDecoder().decode(await fetchBin('data/meta.json'))); }
  catch { view.innerHTML = '<p class="center">Could not load the app data. Connect to the internet once and reload.</p>'; return; }
  const k = await idbGet('key:' + META.salt).catch(() => null);
  if (k) { try { await tryKey(k); return home(); } catch { /* fall through */ } }
  lockScreen();
})();
