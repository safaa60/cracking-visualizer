/* Crack visualizer : tout le calcul se fait ici, dans ton navigateur. */
{
const C = window.CV_CONFIG || {}, I = window.CV_I18N, WORDS = window.CV_WORDS || [];
const $ = s => document.querySelector(s);
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
let skipping = false;
const sleep = ms => new Promise(r => setTimeout(r, skipping || calm ? 0 : ms));
const withTimeout = (p, ms) => Promise.race([p, new Promise((_, no) => setTimeout(() => no(new Error('timeout')), ms))]);

let lang = location.hash === '#en' ? 'en' : location.hash === '#fr' ? 'fr' : (navigator.language || 'fr').toLowerCase().startsWith('fr') ? 'fr' : 'en';
const t = (k, vars) => { let s = (I[lang] && I[lang][k]) ?? I.fr[k] ?? k; if (vars && typeof s === 'string') for (const v in vars) s = s.split('{' + v + '}').join(vars[v]); return s; };
const nf = (n, d = 0) => Number(n).toLocaleString(lang === 'fr' ? 'fr-FR' : 'en-US', { maximumFractionDigits: d });

/* ---------- vitesses (essais par seconde), benchmarks hashcat publics RTX 4090 ---------- */
const HASHES = {
  md5: { m: 0, gpu: 164.1e9, cpu: 1 / 80 },
  ntlm: { m: 1000, gpu: 288.5e9, cpu: 1 / 80 },
  sha1: { m: 100, gpu: 50.6e9, cpu: 1 / 80 },
  bcrypt: { m: 3200, gpu: 5.75e3, cpu: 1 / 7 }
};
const HW = [['cpu', h => h.gpu * h.cpu], ['gpu', h => h.gpu], ['rig', h => h.gpu * 8], ['cluster', h => h.gpu * 100]];
let hashSel = 'md5';
const fmtRate = r => { const u = [[1e12, 'T'], [1e9, 'G'], [1e6, 'M'], [1e3, 'k']]; for (const [d, s] of u) if (r >= d) return nf(r / d, r / d < 10 ? 1 : 0) + ' ' + s; return nf(r); };

/* ---------- SHA-1 (WebCrypto, avec repli en JS pur) ---------- */
function sha1js(str) {
  const b = new TextEncoder().encode(str), l = b.length, n = ((l + 8) >> 6) + 1, w = new Uint32Array(n * 16);
  for (let i = 0; i < l; i++) w[i >> 2] |= b[i] << (24 - (i % 4) * 8);
  w[l >> 2] |= 0x80 << (24 - (l % 4) * 8); w[n * 16 - 1] = l * 8;
  let [a, bb, c, d, e] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
  const rol = (x, k) => (x << k) | (x >>> (32 - k)), x = new Uint32Array(80);
  for (let i = 0; i < n * 16; i += 16) {
    for (let j = 0; j < 80; j++) x[j] = j < 16 ? w[i + j] : rol(x[j - 3] ^ x[j - 8] ^ x[j - 14] ^ x[j - 16], 1);
    let [A, B, Cc, D, E] = [a, bb, c, d, e];
    for (let j = 0; j < 80; j++) {
      const f = j < 20 ? (B & Cc) | (~B & D) : j < 40 ? B ^ Cc ^ D : j < 60 ? (B & Cc) | (B & D) | (Cc & D) : B ^ Cc ^ D;
      const k = j < 20 ? 0x5a827999 : j < 40 ? 0x6ed9eba1 : j < 60 ? 0x8f1bbcdc : 0xca62c1d6;
      const tmp = (rol(A, 5) + f + E + k + x[j]) >>> 0; E = D; D = Cc; Cc = rol(B, 30) >>> 0; B = A; A = tmp;
    }
    a = (a + A) >>> 0; bb = (bb + B) >>> 0; c = (c + Cc) >>> 0; d = (d + D) >>> 0; e = (e + E) >>> 0;
  }
  return [a, bb, c, d, e].map(v => v.toString(16).padStart(8, '0')).join('').toUpperCase();
}
async function sha1(str) {
  try { const h = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(str)); return [...new Uint8Array(h)].map(x => x.toString(16).padStart(2, '0')).join('').toUpperCase(); }
  catch { return sha1js(str); }
}

/* ---------- fuites de mots de passe : Pwned Passwords, k-anonymity ---------- */
async function pwnedCount(hash) {
  const p = hash.slice(0, 5), s = hash.slice(5);
  const r = await withTimeout(fetch('https://api.pwnedpasswords.com/range/' + p, { headers: { 'Add-Padding': 'true' }, referrerPolicy: 'no-referrer', cache: 'no-store' }), 8000);
  if (!r.ok) throw new Error('hibp ' + r.status);
  const lines = (await r.text()).split('\n');
  let count = 0, real = 0;
  for (const ln of lines) { const [suf, c] = ln.trim().split(':'); if (+c > 0) real++; if (suf === s) count = +c; }
  return { count, received: real, prefix: p };
}

/* ---------- analyse locale ---------- */
const RANK = new Map(); WORDS.forEach((w, i) => { if (!RANK.has(w)) RANK.set(w, i); });
const LEET = { '4': 'a', '@': 'a', '3': 'e', '1': 'i', '!': 'i', '0': 'o', '$': 's', '5': 's', '7': 't', '+': 't', '8': 'b', '9': 'g', '|': 'l' };
const unleet = (s, one = 'i') => [...s].map(c => c === '1' ? one : LEET[c] || c).join('');
const ROWS = ['azertyuiop', 'qsdfghjklm', 'wxcvbn', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm', 'qwertzuiop', 'yxcvbnm', '1234567890', '1qaz2wsx3edc4rfv', 'azsxdcfvgbhnjk', '147258369', '159357', '741852963'];
const ROWS2 = [...ROWS, ...ROWS.map(r => [...r].reverse().join(''))];

function classes(s) {
  return { lower: /[a-z]/.test(s), upper: /[A-Z]/.test(s), digit: /\d/.test(s), symbol: /[\x21-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e ]/.test(s), other: /[^\x00-\x7f]/.test(s) };
}
function charsetOf(s) { const c = classes(s); return (c.lower ? 26 : 0) + (c.upper ? 26 : 0) + (c.digit ? 10 : 0) + (c.symbol ? 33 : 0) + (c.other ? 100 : 0); }
const capsFactor = s => { const up = (s.match(/[A-Z]/g) || []).length; if (!up) return 1; if (/^[A-Z][^A-Z]*$/.test(s) || up === s.replace(/[^a-zA-Z]/g, '').length) return 2; return 2 ** Math.min(up, 8); };
const leetCount = s => [...s].filter(c => LEET[c]).length;

function dictAndRules(pw) {
  const low = pw.toLowerCase();
  if (RANK.has(low)) {
    const caps = capsFactor(pw), g = (RANK.get(low) + 1) * caps;
    return { stage: caps > 1 ? 'rules' : 'dict', guesses: caps > 1 ? g * 4 : g, word: low, tags: caps > 1 ? [['p_caps']] : [['p_dict', low]] };
  }
  const m = pw.match(/^(.*?)(\d{0,4})([^a-zA-Z0-9]{0,2})$/);
  if (!m || m[1].length < 3) return null;
  const [, core, dg, sy] = m;
  let best = null;
  for (const cand of new Set([core.toLowerCase(), unleet(core.toLowerCase()), unleet(core.toLowerCase(), 'l')])) {
    if (RANK.has(cand) && (best == null || RANK.get(cand) < best.r)) best = { w: cand, r: RANK.get(cand) };
  }
  if (!best) return null;
  const tags = [['p_dict', best.w]];
  let f = capsFactor(core); if (f > 1) tags.push(['p_caps']);
  const lc = leetCount(core.replace(/[A-Za-z]/g, '')); if (lc) { f *= 2 ** Math.min(lc, 6); tags.push(['p_leet']); }
  if (dg.length === 4 && +dg >= 1940 && +dg <= 2039) { f *= 120; tags.push(['p_year', dg]); }
  else if (dg) { f *= 2 * 10 ** dg.length; tags.push(['p_suffix']); }
  if (sy) { f *= 33 ** sy.length; tags.push(['p_symend']); }
  return { stage: 'rules', guesses: (best.r + 1) * f * 4, word: best.w, tags };
}

function validDate(d, m, y) { return d >= 1 && d <= 31 && m >= 1 && m <= 12 && (y == null || (y >= 1900 && y <= 2039)); }
function structure(pw) {
  const s = pw.toLowerCase(), u = unleet(s), L = s.length, M = [];
  for (let i = 0; i < L; i++) for (let j = Math.min(L, i + 24); j >= i + 4; j--) {
    for (const src of [s, u]) { const sub = src.slice(i, j); if (RANK.has(sub)) { M.push({ i, j, g: (RANK.get(sub) + 1) * capsFactor(pw.slice(i, j)) * (src === u && u.slice(i, j) !== s.slice(i, j) ? 8 : 1), tag: ['p_dict', sub] }); break; } }
  }
  for (let i = 0; i < L; i++) for (let j = L; j >= i + 4; j--) { const sub = s.slice(i, j); if (ROWS2.some(r => r.includes(sub))) { M.push({ i, j, g: ROWS2.length * 10 * (j - i), tag: [/^\d+$/.test(sub) ? 'p_seq' : 'p_kb', pw.slice(i, j)] }); break; } }
  for (let i = 0; i < L - 2;) { let j = i + 1; const dlt = s.charCodeAt(i + 1) - s.charCodeAt(i); if (Math.abs(dlt) === 1) { while (j < L && s.charCodeAt(j) - s.charCodeAt(j - 1) === dlt) j++; if (j - i >= 4) M.push({ i, j, g: 200, tag: ['p_seq', pw.slice(i, j)] }); } i = Math.max(i + 1, j - 1); }
  for (const m of s.matchAll(/(.)\1{2,}/g)) M.push({ i: m.index, j: m.index + m[0].length, g: 95 * m[0].length, tag: ['p_rep', m[0]] });
  for (const m of s.matchAll(/(.{2,4})\1+/g)) if (m[0].length >= 6) M.push({ i: m.index, j: m.index + m[0].length, g: charsetOf(m[1]) ** m[1].length * 4, tag: ['p_rep', pw.slice(m.index, m.index + m[0].length)] });
  for (const m of s.matchAll(/\d{4,8}|\d{1,2}[\/.\-]\d{1,2}[\/.\-]\d{2,4}/g)) {
    const v = m[0], dg = v.replace(/\D/g, ''); let g = 0;
    if (/[\/.\-]/.test(v)) { const [a, b, c] = v.split(/[\/.\-]/).map(Number); if (validDate(a, b) || validDate(b, a)) g = 36500 * 3; }
    else if (dg.length === 8) { if (validDate(+dg.slice(0, 2), +dg.slice(2, 4), +dg.slice(4)) || validDate(+dg.slice(6), +dg.slice(4, 6), +dg.slice(0, 4))) g = 36500 * 2; }
    else if (dg.length === 6) { if (validDate(+dg.slice(0, 2), +dg.slice(2, 4))) g = 36500; }
    else if (dg.length === 4 && +dg >= 1940 && +dg <= 2039) g = 100;
    else if (dg.length === 4 && validDate(+dg.slice(0, 2), +dg.slice(2))) g = 366;
    if (g) M.push({ i: m.index, j: m.index + v.length, g, tag: [dg.length === 4 && +dg >= 1940 ? 'p_year' : 'p_date', v] });
  }
  M.sort((a, b) => (b.j - b.i) - (a.j - a.i) || a.g - b.g);
  const used = new Array(L).fill(false), pick = [];
  for (const m of M) { let free = true; for (let k = m.i; k < m.j; k++) if (used[k]) { free = false; break; } if (!free) continue; for (let k = m.i; k < m.j; k++) used[k] = true; pick.push(m); }
  if (!pick.length) return null;
  let g = 1, segs = pick.length, run = '';
  const flush = () => { if (run) { g *= Math.max(10, charsetOf(run)) ** run.length; segs++; run = ''; } };
  for (let k = 0; k < L; k++) { if (used[k]) flush(); else run += pw[k]; }
  flush();
  pick.forEach(m => g *= m.g);
  let fact = 1; for (let k = 2; k <= segs; k++) fact *= k;
  return { stage: 'pat', guesses: g * fact, tags: pick.sort((a, b) => a.i - b.i).map(m => m.tag) };
}

/* phrase de passe : plusieurs mots séparés (cheval-agrafe-pluie) ou collés en CamelCase */
function phrase(pw) {
  let parts = pw.split(/[-_ .+,;:]+/).filter(Boolean);
  if (parts.length < 3) parts = pw.replace(/[^A-Za-zÀ-ÿ]+$/, '').split(/(?=[A-ZÀ-Þ])/).filter(Boolean);
  if (parts.length < 3 || !parts.every(x => /^[a-zA-ZÀ-ÿœŒ']{2,}$/.test(x))) return null;
  let g = /[-_ .+,;:]/.test(pw) ? 6 : 1;
  for (const w of parts) { const l = w.toLowerCase(); g *= RANK.has(l) ? RANK.get(l) + 1 : 20000; }
  if (/[A-Z]/.test(pw) && !/[-_ .+,;:]/.test(pw)) g *= 2;
  const tail = pw.match(/[^A-Za-zÀ-ÿ]+$/); if (tail && !/[-_ .+,;:]/.test(pw)) g *= Math.max(10, charsetOf(tail[0])) ** tail[0].length;
  return { stage: 'pat', guesses: g, tags: [['p_phrase', String(parts.length)]] };
}

function analyze(pw) {
  const L = [...pw].length, cs = Math.max(charsetOf(pw), 1);
  const brute = { stage: 'brute', guesses: Math.max(1, cs ** L / 2), tags: [] };
  const cands = [brute];
  const dr = dictAndRules(pw); if (dr) cands.push(dr);
  const st = structure(pw); if (st) cands.push(st);
  const ph = phrase(pw); if (ph) cands.push(ph);
  const best = cands.reduce((a, b) => b.guesses < a.guesses ? b : a);
  const tags = [];
  const seen = new Set();
  for (const c of [ph, dr, st]) if (c) for (const tg of c.tags) { const k = tg.join('|'); if (!seen.has(k)) { seen.add(k); tags.push(tg); } }
  if (L < 10) tags.push(['p_short']);
  if (/^\d+$/.test(pw)) tags.push(['p_onlydigits']); else if (/^[a-z]+$/.test(pw)) tags.push(['p_onlylow']);
  return { pw, len: L, cs, rawBits: L * Math.log2(cs), brute, dr, st, best, tags, stage: best.stage, guesses: best.guesses };
}

/* ---------- formatage du temps ---------- */
function fmtTime(sec) {
  if (!isFinite(sec) || sec > 4.35e17) return t('t_universe');
  if (sec < 1) return t('instant');
  const Y = 31557600, steps = [[Y * 100, 'u_c'], [Y, 'u_y'], [86400, 'u_d'], [3600, 'u_h'], [60, 'u_m'], [1, 'u_s']];
  const y = sec / Y;
  if (y >= 1e9) return t('t_byears', { n: nf(y / 1e9, y < 1e10 ? 1 : 0) });
  if (y >= 1e6) return t('t_myears', { n: nf(y / 1e6, y < 1e7 ? 1 : 0) });
  for (const [d, k] of steps) if (sec >= d) { const v = sec / d, r = v < 10 ? Math.round(v * 10) / 10 : Math.round(v); return nf(r, 1) + ' ' + t(k)[r >= 2 ? 1 : 0]; }
}
const fmtBig = n => { if (n < 1e6) return nf(Math.round(n)); const e = Math.floor(Math.log10(n)); return nf(n / 10 ** e, 1) + ' × 10^' + e; };
const sup = s => s.replace(/10\^(\d+)/, '10<sup>$1</sup>');

/* ---------- état ---------- */
let R = null, MAIL = null, running = 0, visible = false, demo = true;
const log = $('#log'), bar = $('#bar');

function scoreOf(a, leak) {
  const lg = Math.log10(Math.max(1, a.guesses));
  let s = Math.round((lg - 4) * 100 / 16);
  if (leak && leak.count > 0) s = Math.min(s, 5);
  return Math.max(1, Math.min(100, s));
}
const verdict = s => s >= 75 ? 3 : s >= 50 ? 2 : s >= 25 ? 1 : 0;
const VCOL = ['#ff4d5e', '#ff8a4c', '#ffc857', '#5cf2a0'];
const lvlCol = s => VCOL[verdict(s)];

/* ---------- terminal ---------- */
async function type(el, text) {
  if (calm || skipping) { el.textContent = text; return; }
  for (let i = 0; i < text.length; i += 3) { el.textContent = text.slice(0, i + 3); await sleep(5); }
}
async function line(cls, text, html) {
  const d = document.createElement('div'); d.className = 'ln ' + cls; log.appendChild(d);
  if (html) d.innerHTML = html; else await type(d, text);
  log.scrollTop = log.scrollHeight; return d;
}
const masked = pw => visible ? pw : pw.slice(0, 1) + '•'.repeat(Math.max(0, [...pw].length - 1));
const rnd = a => a[Math.floor(Math.random() * a.length)];
function mutate(w) {
  let s = w; const r = Math.random();
  if (r < .5) s = s[0].toUpperCase() + s.slice(1);
  if (Math.random() < .35) s = s.replace(/a/g, '@').replace(/o/g, '0').replace(/e/g, '3');
  const k = Math.random();
  s += k < .4 ? (1990 + Math.floor(Math.random() * 36)) : k < .7 ? Math.floor(Math.random() * 1000) : '';
  if (Math.random() < .4) s += rnd(['!', '?', '.', '*', '#', '$']);
  return s;
}
const MASKS = () => rnd(['azerty', 'qwerty', '1234', 'azertyuiop', 'wxcvbn', 'qsdf', '0101', '1990', '2005', '3112', 'aaaa', 'abcd']) + rnd(['', '1', '12', '123', '!', '2024', '01']);
const RAND = n => { const cs = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%&*?'; let s = ''; for (let i = 0; i < n; i++) s += cs[Math.floor(Math.random() * cs.length)]; return s; };

async function flicker(gen, ms, me) {
  const d = await line('cand', '', '&nbsp;');
  const t0 = performance.now();
  while (performance.now() - t0 < ms && !skipping && !calm && me === running) { d.textContent = '    ' + gen(); await new Promise(r => setTimeout(r, 38)); }
  d.remove();
}

async function attack(pw) {
  const me = ++running; skipping = false;
  const H = HASHES[hashSel], a = analyze(pw);
  log.textContent = ''; bar.style.width = '0';
  $('#status').textContent = t('running'); document.body.classList.add('scanning'); $('#skip').hidden = calm;
  const stop = () => me !== running;
  // 1. hash + fuites
  await line('dim', `$ echo -n '${masked(pw)}' | sha1sum`);
  const hash = await sha1(pw); if (stop()) return;
  await line('val', '', `    <b class="pre">${hash.slice(0, 5)}</b><span class="blur">${hash.slice(5)}</span>`);
  await line('ok', '[*] ' + t('l_hibp'));
  await line('cmd', `$ curl https://api.pwnedpasswords.com/range/${hash.slice(0, 5)}`);
  let leak = null;
  try { leak = await pwnedCount(hash); } catch { leak = null; }
  if (stop()) return;
  bar.style.width = '18%';
  if (!leak) await line('val mid', '    → ' + t('l_hibp_err'));
  else {
    await line('dim', '    ← ' + t('l_recv', { n: nf(leak.received), p: leak.prefix }));
    await line(leak.count ? 'val hi' : 'val lo', '    → ' + (leak.count ? t('l_pwned', { n: nf(leak.count) }) : t('l_clean')));
  }
  let stage = a.stage, guesses = a.guesses;
  if (leak && leak.count > 0) { const g = leak.count > 1000 ? 1e5 : leak.count > 10 ? 1e7 : 1e9; if (g < guesses) { stage = 'leak'; guesses = g; } }
  R = { a, leak, stage, guesses, hash };
  const secs = guesses / H.gpu;
  const cracked = async () => {
    await line('val hi', '', `    <span class="hx">${hash.slice(0, 12).toLowerCase()}…</span>:<b class="pwn">${esc(masked(pw))}</b>`);
    await line('crack', '[+] ' + t('l_cracked') + ' · Status: Cracked');
    await line('ok', '    ' + t('l_found', { s: t('st_' + stage), g: fmtBig(guesses) }));
    await line('ok', '    ' + t('l_time', { h: hashSel.toUpperCase(), t: fmtTime(secs) }));
  };
  const m = H.m;
  if (stage === 'leak') { bar.style.width = '100%'; await cracked(); return finish(me); }
  // 2. dictionnaire
  await line('ok', '[*] ' + t('l_dict'));
  await line('cmd', `$ hashcat -m ${m} -a 0 hash.txt rockyou.txt`);
  await line('dim', `    Speed.#1: ${fmtRate(H.gpu)}H/s`);
  await flicker(() => rnd(WORDS), stage === 'dict' ? 700 : 1100, me); if (stop()) return;
  bar.style.width = '38%';
  if (stage === 'dict') { await cracked(); return finish(me); }
  await line('dim', '    → ' + t('l_miss'));
  // 3. règles
  await line('ok', '[*] ' + t('l_rules'));
  await line('cmd', `$ hashcat -m ${m} -a 0 hash.txt rockyou.txt -r rules/best64.rule -r rules/years.rule`);
  await flicker(() => mutate(rnd(WORDS.filter(w => /^[a-z]{4,}$/.test(w)))), 1300, me); if (stop()) return;
  bar.style.width = '58%';
  if (stage === 'rules') { await cracked(); return finish(me); }
  await line('dim', '    → ' + t('l_miss'));
  // 4. masques
  await line('ok', '[*] ' + t('l_pat'));
  await line('cmd', `$ hashcat -m ${m} -a 3 hash.txt masks/keyboard-dates.hcmask`);
  await flicker(MASKS, 1000, me); if (stop()) return;
  bar.style.width = '75%';
  if (stage === 'pat' && secs < 86400 * 365) { await cracked(); return finish(me); }
  await line('dim', '    → ' + t('l_miss'));
  // 5. force brute
  const bruteSecs = a.brute.guesses * 2 / H.gpu;
  await line('ok', '[*] ' + t('l_brute', { n: fmtBig(a.cs ** a.len) }));
  await line('cmd', `$ hashcat -m ${m} -a 3 hash.txt ${'?a'.repeat(Math.min(a.len, 16))}${a.len > 16 ? '…' : ''} --increment`);
  const pl = await line('val', ' ');
  const t0 = performance.now(), dur = calm || skipping ? 0 : 1600;
  const final = secs < 86400 ? 100 : Math.max(0.0000001, Math.min(99, 100 * 30 / Math.max(bruteSecs, 1)));
  while (performance.now() - t0 < dur && !skipping && me === running) {
    const p = (performance.now() - t0) / dur, pct = final * p;
    pl.textContent = `    Progress: ${pct < 0.01 ? pct.toExponential(1) : pct.toFixed(2)}% · ${RAND(Math.min(a.len, 14))} · ${t('l_eta')}: ${fmtTime(Math.max(0, secs * (1 - pct / 100)))}`;
    bar.style.width = (75 + 25 * p * (final / 100)) + '%';
    await new Promise(r => setTimeout(r, 50));
  }
  if (stop()) return;
  pl.textContent = `    Progress: ${final < 0.01 ? final.toExponential(1) : final.toFixed(2)}% · ${t('l_eta')}: ${fmtTime(secs)}`;
  bar.style.width = '100%';
  if (secs < 86400) { await cracked(); return finish(me); }
  await line('val lo', '[-] ' + t('l_gaveup', { t: fmtTime(secs), h: hashSel.toUpperCase() }));
  return finish(me);
}
function finish(me) {
  if (me !== running) return;
  $('#status').textContent = t('done'); document.body.classList.remove('scanning'); $('#skip').hidden = true; skipping = false;
  render(true);
}

/* ---------- rendu des résultats ---------- */
function render(fresh) {
  if (!R) return;
  const { a, leak, stage, guesses } = R, H = HASHES[hashSel];
  const score = scoreOf({ guesses }, leak), v = verdict(score), col = VCOL[v];
  R.score = score;
  const sec = $('#results'); sec.classList.remove('wait');
  sec.style.setProperty('--v', col);
  $('#score').textContent = score;
  $('#verdict').textContent = t('v' + v);
  $('#vdesc').textContent = t('vd' + v);
  $('#ttc').textContent = fmtTime(guesses / H.gpu);
  $('#ttcSub').textContent = t('ttc_sub', { h: hashSel.toUpperCase() });
  $('#fGuess').innerHTML = sup(fmtBig(guesses));
  $('#fBits').textContent = nf(Math.log2(Math.max(1, guesses)) + 1, 0) + ' bits';
  $('#fLeak').textContent = leak ? (leak.count ? t('times', { n: nf(leak.count) }) : t('never')) : t('not_checked');
  $('#fStage').textContent = t('st_' + stage);
  const ring = $('#ring'), L = 2 * Math.PI * 88;
  ring.style.strokeDasharray = L; ring.style.strokeDashoffset = fresh && !calm ? L : L * (1 - score / 100);
  if (fresh && !calm) requestAnimationFrame(() => requestAnimationFrame(() => { ring.style.strokeDashoffset = L * (1 - score / 100); }));
  renderHW();
  const tags = [...(leak && leak.count ? [['p_pwned']] : []), ...a.tags];
  $('#pats').innerHTML = tags.length ? tags.map(([k, x]) => `<span class="chip ${k === 'p_phrase' ? 'lo' : ['p_short', 'p_onlylow', 'p_onlydigits'].includes(k) ? 'mid' : 'hi'}">${esc(t(k, { t: x || '' }))}</span>`).join('') : `<p class="ok">${t('pat_none')}</p>`;
  renderGlobal();
}
function renderHW() {
  const { guesses } = R;
  $('#hashes').innerHTML = Object.keys(HASHES).map(h => `<button type="button" class="hc${h === hashSel ? ' on' : ''}" data-h="${h}" aria-pressed="${h === hashSel}">${t('h_' + h)}</button>`).join('');
  document.querySelectorAll('.hc').forEach(b => b.onclick = () => { hashSel = b.dataset.h; render(false); });
  const H = HASHES[hashSel];
  const rows = HW.map(([k, f]) => { const rate = f(H), s = guesses / rate; return { k, rate, s }; });
  $('#hwRows').innerHTML = rows.map(r => {
    const lg = Math.log10(Math.max(r.s, 1e-3)), w = Math.max(3, Math.min(100, (lg + 3) / 21 * 100));
    const c = r.s < 3600 ? VCOL[0] : r.s < 31557600 ? VCOL[1] : r.s < 31557600 * 1000 ? VCOL[2] : VCOL[3];
    return `<div class="hwr"><div class="hwl"><b>${t('hw_' + r.k)}</b><small>${t('per_s', { n: fmtRate(r.rate) })}</small></div><div class="hwb"><i style="width:${w}%;background:${c};box-shadow:0 0 12px ${c}66"></i></div><span class="hwt" style="color:${c}">${fmtTime(r.s)}</span></div>`;
  }).join('');
  $('#ttc').textContent = fmtTime(guesses / H.gpu);
  $('#ttcSub').textContent = t('ttc_sub', { h: hashSel.toUpperCase() });
  drawCard();
}

/* ---------- email : XposedOrNot ---------- */
const RISK = { plaintext: 'hi', easytocrack: 'hi', hardtocrack: 'lo', unknown: '' };
function mailScore(list) {
  if (!list) return null;
  if (!list.length) return 100;
  const bad = list.filter(b => b.password_risk === 'plaintext' || b.password_risk === 'easytocrack').length;
  return Math.max(5, 100 - Math.min(60, list.length * 10) - Math.min(30, bad * 15));
}
let showAll = false;
function renderMail() {
  const box = $('#breaches');
  if (!MAIL) { box.innerHTML = ''; return; }
  if (MAIL.err) {
    const a = '<a href="https://haveibeenpwned.com/" target="_blank" rel="noopener">haveibeenpwned.com</a>', b = '<a href="https://xposedornot.com/" target="_blank" rel="noopener">xposedornot.com</a>';
    box.innerHTML = `<div class="mres warn"><p>${t(MAIL.err === 429 ? 'mail_rl' : 'mail_err')}</p><p>${t('mail_planb', { a, b })}</p></div>`; return;
  }
  const L = MAIL.list;
  if (!L.length) { box.innerHTML = `<div class="mres clean"><b>✓</b><p>${t('mail_clean')}</p></div>`; return; }
  const items = showAll ? L : L.slice(0, 6), mt = I[lang].mt || {};
  box.innerHTML = `<div class="mres leak"><p class="mhead"><b>${t('mail_found', { n: L.length })}</b><span>${t('mail_found_sub')}</span></p>
    <ul class="blist">${items.map(b => {
      const data = String(b.xposed_data || '').split(';').filter(Boolean);
      const rk = b.password_risk || 'unknown';
      return `<li><span class="bico ${RISK[rk] || ''}">${esc((b.breach || '?')[0])}</span><div><p class="bt"><b>${esc(b.breach)}</b> <small>${esc(b.domain || '')} · ${esc(b.xposed_date || '')}${b.xposed_records ? ' · ' + t('records', { n: nf(b.xposed_records) }) : ''}</small></p>
      <p class="bd">${rk !== 'unknown' && t('r_' + rk) ? `<span class="chip ${RISK[rk]}">${t('r_' + rk)}</span>` : ''}${data.slice(0, 7).map(d => `<span class="tag">${esc(mt[d] || d.toLowerCase())}</span>`).join('')}</p></div></li>`;
    }).join('')}</ul>${!showAll && L.length > 6 ? `<button id="more" class="ghost sm" type="button">${t('mail_more', { n: L.length - 6 })}</button>` : ''}</div>`;
  const mb = $('#more'); if (mb) mb.onclick = () => { showAll = true; renderMail(); };
}
$('#mailForm').onsubmit = async e => {
  e.preventDefault();
  const em = $('#email').value.trim(), msg = $('#mailMsg');
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(em) || em.length > 254) { msg.textContent = t('mail_bad'); msg.className = 'mailmsg bad'; return; }
  if (!$('#consent').checked) { msg.textContent = t('mail_need'); msg.className = 'mailmsg bad'; $('#consent').focus(); return; }
  msg.textContent = t('mail_wait'); msg.className = 'mailmsg'; $('#mailGo').disabled = true;
  try {
    const r = await withTimeout(fetch('https://api.xposedornot.com/v1/breach-analytics?email=' + encodeURIComponent(em), { referrerPolicy: 'no-referrer', cache: 'no-store', credentials: 'omit' }), 12000);
    if (r.status === 429) throw Object.assign(new Error('rl'), { code: 429 });
    if (r.status === 404) MAIL = { list: [] };
    else if (!r.ok) throw new Error('http ' + r.status);
    else {
      const j = await r.json();
      const list = (j && j.ExposedBreaches && j.ExposedBreaches.breaches_details) || [];
      list.sort((x, y) => (parseInt(y.xposed_date) || 0) - (parseInt(x.xposed_date) || 0) || (y.xposed_records || 0) - (x.xposed_records || 0));
      MAIL = { list };
    }
    msg.textContent = '';
  } catch (err) { MAIL = { err: err.code || 1 }; msg.textContent = ''; }
  $('#mailGo').disabled = false; showAll = false;
  renderMail(); renderGlobal();
};

/* ---------- score global + conseils ---------- */
function renderGlobal() {
  if (!R) return;
  const pw = R.score, ms = MAIL && MAIL.list ? mailScore(MAIL.list) : null;
  const g = ms == null ? pw : Math.round(pw * 0.6 + ms * 0.4);
  R.global = g; R.mail = ms;
  const sec = $('#global'); sec.classList.remove('wait'); sec.style.setProperty('--v', lvlCol(g));
  $('#gScore').textContent = g;
  $('#gDesc').textContent = t(ms == null ? 'g_p_pw' : 'g_p_all');
  $('#gPw').textContent = pw; $('#gPwBar').style.width = pw + '%'; $('#gPwBar').style.background = lvlCol(pw);
  $('#gMail').textContent = ms == null ? '–' : ms; $('#gMailBar').style.width = (ms || 0) + '%'; $('#gMailBar').style.background = ms == null ? 'transparent' : lvlCol(ms);
  const A = [], st = R.stage, keys = R.a.tags.map(x => x[0]);
  if (R.leak && R.leak.count) A.push(['a_pwned']);
  if (MAIL && MAIL.list && MAIL.list.length) A.push(['a_breach', { n: MAIL.list.length }]);
  if (st === 'dict' || st === 'rules') A.push(['a_dict']);
  if (keys.some(k => ['p_kb', 'p_seq', 'p_date', 'p_year', 'p_rep'].includes(k)) && st !== 'dict') A.push(['a_pat']);
  if (R.a.len < 14 && pw < 75) A.push(['a_short']);
  if (pw >= 75 && !(R.leak && R.leak.count)) A.push(['a_good']);
  A.push(['a_mgr'], ['a_2fa']);
  if (MAIL && MAIL.list && MAIL.list.length) A.push(['a_alias']);
  $('#adv').innerHTML = A.slice(0, 5).map(([k, v]) => { const [h, d] = t(k); const f = s => v ? s.split('{n}').join(v.n) : s; return `<li><b>${esc(f(h))}</b><span>${esc(f(d))}</span></li>`; }).join('');
  drawCard();
}

/* ---------- carte partageable (ne contient jamais le mot de passe ni l'email) ---------- */
let cardURL = '';
function drawCard() {
  if (!R || R.score == null) return;
  const W = 1080, H = 1350, cv = $('#card'), x = cv.getContext('2d');
  cv.width = W; cv.height = H;
  const score = R.score, col = lvlCol(score), secs = R.guesses / HASHES[hashSel].gpu;
  const MONO = "ui-monospace, 'JetBrains Mono', 'Cascadia Code', 'SF Mono', Menlo, Consolas, monospace";
  x.fillStyle = '#080b0a'; x.fillRect(0, 0, W, H);
  const g = x.createRadialGradient(540, 560, 40, 540, 560, 700); g.addColorStop(0, col + '33'); g.addColorStop(1, '#080b0a00');
  x.fillStyle = g; x.fillRect(0, 0, W, H);
  x.strokeStyle = 'rgba(92,242,160,0.06)'; x.lineWidth = 1;
  for (let i = 0; i <= W; i += 54) { x.beginPath(); x.moveTo(i, 0); x.lineTo(i, H); x.stroke(); }
  for (let j = 0; j <= H; j += 54) { x.beginPath(); x.moveTo(0, j); x.lineTo(W, j); x.stroke(); }
  x.fillStyle = 'rgba(0,0,0,0.18)'; for (let j = 0; j < H; j += 4) x.fillRect(0, j, W, 1);
  x.textBaseline = 'alphabetic'; x.textAlign = 'left';
  x.fillStyle = '#5cf2a0'; x.font = `600 28px ${MONO}`;
  x.fillText('> ' + ((C.shop && C.shop.brand) || '0xSheets') + ' · crack visualizer', 72, 104);
  x.fillStyle = '#eef5f0'; x.font = `700 60px ${MONO}`;
  t('card_title').forEach((s, i) => x.fillText(s, 72, 190 + i * 72));
  const cx = 540, cy = 560, r = 160;
  x.lineCap = 'round'; x.lineWidth = 28; x.strokeStyle = '#1a2420';
  x.beginPath(); x.arc(cx, cy, r, 0, Math.PI * 2); x.stroke();
  x.strokeStyle = col; x.shadowColor = col; x.shadowBlur = 30;
  x.beginPath(); x.arc(cx, cy, r, -Math.PI / 2, -Math.PI / 2 + Math.PI * 2 * score / 100); x.stroke(); x.shadowBlur = 0;
  x.textAlign = 'center'; x.fillStyle = '#ffffff'; x.font = `800 150px ${MONO}`; x.fillText(score, cx, cy + 45);
  x.fillStyle = '#8fa39a'; x.font = `500 30px ${MONO}`; x.fillText('/100', cx, cy + 96);
  x.fillStyle = col; x.font = `700 50px ${MONO}`; x.fillText(t('v' + verdict(score)), cx, cy + 262);
  x.fillStyle = '#b9c8c0'; x.font = `500 30px ${MONO}`; x.fillText(t('card_falls') + ' · RTX 4090 · ' + hashSel.toUpperCase(), cx, cy + 322);
  x.fillStyle = '#ffffff'; let fs = 64; const tt = fmtTime(secs);
  do { x.font = `800 ${fs}px ${MONO}`; fs -= 4; } while (x.measureText(tt).width > W - 144 && fs > 30);
  x.fillText(tt, cx, cy + 398);
  x.textAlign = 'left';
  const rows = [
    [t('card_leak'), R.leak ? (R.leak.count ? t('times', { n: nf(R.leak.count) }) : t('never')) : t('not_checked'), R.leak ? (R.leak.count ? VCOL[0] : VCOL[3]) : '#8fa39a'],
    [t('card_mail'), MAIL && MAIL.list ? String(MAIL.list.length) : t('not_checked'), MAIL && MAIL.list ? (MAIL.list.length ? VCOL[0] : VCOL[3]) : '#8fa39a'],
    [t('card_global'), R.global != null ? R.global + '/100' : '–', lvlCol(R.global || 0)]
  ];
  let y = 1062; x.font = `500 28px ${MONO}`;
  rows.forEach(([k, v, c]) => {
    x.fillStyle = '#b9c8c0'; x.textAlign = 'left'; x.fillText(k, 72, y);
    x.fillStyle = c; x.textAlign = 'right'; x.font = `700 28px ${MONO}`; x.fillText(v, W - 72, y); x.font = `500 28px ${MONO}`;
    x.fillStyle = '#1e2a24'; x.fillRect(72, y + 16, W - 144, 2);
    y += 58;
  });
  x.textAlign = 'left'; x.fillStyle = '#5cf2a0'; x.font = `700 28px ${MONO}`;
  const url = (C.siteUrl || '').replace(/^https?:\/\//, '').replace(/\/$/, '');
  let cta = t('card_cta') + url; while (x.measureText(cta).width > W - 144 && x.font) { x.font = `700 ${parseInt(x.font.match(/\d+(?=px)/)) - 2}px ${MONO}`; }
  x.fillText(cta, 72, 1290);
  try { cv.toBlob(b => { if (!b) return; if (cardURL) URL.revokeObjectURL(cardURL); cardURL = URL.createObjectURL(b); $('#cardImg').src = cardURL; $('#dl').href = cardURL; }, 'image/png'); } catch {}
}
const shareText = () => t('share_text_pw', { t: fmtTime(R.guesses / HASHES[hashSel].gpu), s: R.score }) + ' ' + (C.siteUrl || location.href);

/* ---------- saisie ---------- */
function live() {
  const pw = $('#pw').value, n = [...pw].length, cs = charsetOf(pw), bits = n * Math.log2(Math.max(cs, 1));
  $('#lvLen').textContent = t('chars', { n });
  $('#lvSet').textContent = pw ? t('symbols_n', { n: cs }) : '–';
  $('#lvBits').textContent = nf(bits) + ' bits';
  const b = $('#lvBar'); b.style.width = Math.min(100, bits / 90 * 100) + '%'; b.style.background = bits < 40 ? VCOL[0] : bits < 60 ? VCOL[1] : bits < 80 ? VCOL[2] : VCOL[3];
}
function setVisible(v) { visible = v; $('#pw').type = v ? 'text' : 'password'; $('#eye').setAttribute('aria-pressed', v); $('#eye span').textContent = t(v ? 'hide' : 'show'); }
$('#pw').addEventListener('input', () => { live(); });
$('#pw').addEventListener('focus', () => { if (demo) { demo = false; running++; $('#pw').value = ''; setVisible(false); live(); idle(); } });
$('#eye').onclick = () => setVisible(!visible);
$('#pwForm').onsubmit = e => { e.preventDefault(); demo = false; const pw = $('#pw').value; if (!pw) { $('#pw').focus(); return; } go(pw); };
document.querySelectorAll('.exb').forEach(b => b.onclick = () => { demo = false; $('#pw').value = b.textContent; setVisible(true); live(); go(b.textContent); });
$('#skip').onclick = () => { skipping = true; };
function go(pw) {
  if (innerWidth < 900 && !calm) try { $('.term').scrollIntoView({ behavior: 'smooth', block: 'start' }); } catch {}
  attack(pw);
}
function idle() { log.innerHTML = ''; const d = document.createElement('div'); d.className = 'ln dim'; d.textContent = '$ ' + t('t_hint'); log.appendChild(d); $('#status').textContent = t('idle'); bar.style.width = '0'; document.body.classList.remove('scanning'); $('#skip').hidden = true; }

/* ---------- liens, langue, boutons ---------- */
function setLinks() {
  const S = C.shop || {};
  if (S.packUrl) $('#shopA').href = S.packUrl;
  if (S.freeUrl) $('#freeA').href = S.freeUrl;
  $('#price').textContent = S.price || '';
  document.querySelectorAll('[data-brand]').forEach(e => e.textContent = S.brand || '0xSheets');
  if (C.sourceUrl) $('#srcA').href = C.sourceUrl; if (C.authorUrl) $('#authA').href = C.authorUrl;
}
function setLang(l) {
  lang = l; document.documentElement.lang = l;
  document.querySelectorAll('[data-i]').forEach(e => e.textContent = t(e.dataset.i));
  document.querySelectorAll('[data-ph]').forEach(e => e.placeholder = t(e.dataset.ph));
  document.title = t('title');
  $('#langBtn').textContent = l === 'fr' ? 'EN' : 'FR';
  $('#langBtn').setAttribute('aria-label', l === 'fr' ? 'Switch to English' : 'Passer en français');
  setVisible(visible); live(); setLinks();
  if (!running && !R) idle();
  if (R) render(false);
  renderMail();
}
$('#langBtn').onclick = () => { const n = lang === 'fr' ? 'en' : 'fr'; try { history.replaceState(null, '', '#' + n); } catch { location.hash = n; } setLang(n); };
$('#copy').onclick = async e => { if (!R) return; const b = e.currentTarget; try { await navigator.clipboard.writeText(shareText()); b.textContent = t('copied'); setTimeout(() => b.textContent = t('copy'), 1800); } catch { $('#shareTxt').hidden = false; $('#shareTxt').value = shareText(); $('#shareTxt').select(); } };
$('#share').onclick = async () => {
  if (!R) return;
  try {
    const blob = await new Promise(r => $('#card').toBlob(r, 'image/png'));
    const file = new File([blob], 'mon-mot-de-passe-vs-gpu.png', { type: 'image/png' });
    const data = { text: shareText(), files: [file] };
    if (navigator.canShare && navigator.canShare(data)) await navigator.share(data);
    else if (navigator.share) await navigator.share({ text: shareText(), url: C.siteUrl || location.href });
    else $('#copy').click();
  } catch {}
};
if (!navigator.share) $('#share').hidden = true;

setLang(lang);
/* Démo automatique au chargement : un exemple typique se fait cracker. */
(async () => {
  const ex = 'Soleil2024!'; setVisible(true);
  if (!calm) { for (let i = 1; i <= ex.length && demo; i++) { $('#pw').value = ex.slice(0, i); live(); await new Promise(r => setTimeout(r, 70)); } }
  if (!demo) return;
  $('#pw').value = ex; live(); attack(ex);
})();
}
