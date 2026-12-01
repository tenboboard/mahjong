// 入り口: キーを確かめ、暗号化された本体を戻して動かす。記録と対局には触らない（止められたときの書き出しだけ）。
(() => {
  'use strict';
  const GATE = 'https://mahjong-gate.tenboboard.workers.dev', KEYDB = 'mahjong-web-key', RECDB = 'mahjong-web', FORMAT = 'mj-web-1', ABC = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
  const enc = new TextEncoder(), $ = s => document.querySelector(s);
  const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0)), to64 = b => btoa(String.fromCharCode(...new Uint8Array(b)));
  class Stop extends Error { constructor(kind, m) { super(m); this.kind = kind; } }

  // ───────────── 画面
  function el(tag, props, ...kids) {
    const e = Object.assign(document.createElement(tag), props || {});
    e.append(...kids.flat().filter(k => k != null && k !== ''));
    return e;
  }
  const button = (t, f, sub) => el('button', { type: 'button', textContent: t, className: sub ? 'sub' : '', onclick: f });
  const p = (t, c) => el('p', { textContent: t, className: c || '' });
  function screen(...kids) {
    document.body.replaceChildren(el('main', { id: 'gate' }, el('img', { src: 'icon.png', alt: '', width: 84, height: 84 }), el('h1', { textContent: '麻雀点数管理' }), ...kids));
  }

  // ───────────── この端末に置くもの（取り出せない形の鍵と、暗号化されたままの本体）
  let dbp = null;
  function db() {
    return dbp || (dbp = new Promise((ok, ng) => {
      const r = indexedDB.open(KEYDB, 1);
      r.onupgradeneeded = () => r.result.createObjectStore('kv');
      r.onsuccess = () => { r.result.onclose = () => { dbp = null; }; r.result.onversionchange = () => { r.result.close(); dbp = null; }; ok(r.result); };
      r.onerror = () => { dbp = null; ng(r.error); };
    }));
  }
  async function tx(mode, f) {
    const run = async () => {
      const d = await db();
      return new Promise((ok, ng) => {
        const t = d.transaction('kv', mode), out = {};
        f(t.objectStore('kv'), out);
        t.oncomplete = () => ok(out);
        t.onabort = () => ng(t.error || new Error('abort'));
      });
    };
    try { return await run(); } catch (e) {
      if (!e || e.name !== 'InvalidStateError') throw e;
      dbp = null;
      return run();
    }
  }
  const get = async k => (await tx('readonly', (s, o) => { s.get(k).onsuccess = e => { o.v = e.target.result; }; })).v;
  const set = m => tx('readwrite', s => { for (const k in m) m[k] === undefined ? s.delete(k) : s.put(m[k], k); });

  // ───────────── キーと暗号
  function normalize(text) {
    const s = text.normalize('NFKC').toUpperCase().replace(/[\s\-‐‑‒–—―−ーｰ_・.]/g, '').replace(/[IL]/g, '1').replace(/O/g, '0');
    return s.length === 25 && [...s].every(c => ABC.includes(c)) ? s : null;
  }
  const pretty = k => k.match(/.{5}/g).join('-');
  const importKey = k => crypto.subtle.importKey('raw', enc.encode(k), 'HKDF', false, ['deriveBits', 'deriveKey']);
  const hkdf = (m, what) => ({ name: 'HKDF', hash: 'SHA-256', salt: b64(m.salt), info: enc.encode('mj-web/' + what) });
  const aad = (m, what) => enc.encode(`mj-web|${m.ver}|${what}`);

  function checkManifest(m) {
    if (!m || m.format !== FORMAT || !Number.isSafeInteger(m.ver) || m.ver < 1 || !/^app-[0-9a-f]{16}\.bin$/.test(m.app) || !/^[0-9a-f]{64}$/.test(m.sha256)
      || typeof m.salt !== 'string' || b64(m.salt).length !== 32 || !Array.isArray(m.env) || !m.env.length || m.env.length % 32
      || !m.env.every(e => e && b64(e.id).length === 16 && b64(e.iv).length === 12 && b64(e.ct).length === 48)) throw new Stop('bad', '公開されている内容が読めません');
    return m;
  }
  async function fetchManifest() {
    const c = new AbortController(), timer = setTimeout(() => c.abort(), 15000);
    let m;
    try {
      const r = await fetch('keys.json', { cache: 'no-store', signal: c.signal });
      if (!r.ok) throw new Error(r.status);
      m = await r.json();
    } catch (e) { throw new Stop('net', 'つながりませんでした。電波を確かめて、もう一度お試しください。'); } finally { clearTimeout(timer); }
    try { return checkManifest(m); } catch (e) { throw new Stop('bad', '公開されている内容が読めません。しばらくしてから、もう一度お試しください。'); }
  }
  /** 自分の封筒を開けて、本体の鍵を取り出す。封筒がなければ Stop('closed')。 */
  async function openEnvelope(m, key) {
    const id = to64(await crypto.subtle.deriveBits(hkdf(m, 'id'), key, 128)), e = m.env.find(x => x.id === id);
    if (!e) throw new Stop('closed', 'このキーでは開けません');
    try {
      const kek = await crypto.subtle.deriveKey(hkdf(m, 'kek'), key, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
      const raw = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64(e.iv), additionalData: aad(m, 'env') }, kek, b64(e.ct));
      return await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
    } catch (x) { throw new Stop('bad', '受け取った内容が壊れています'); }
  }
  async function decrypt(m, bin, key) {
    const ck = await openEnvelope(m, key);
    try {
      const u = new Uint8Array(bin), z = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: u.subarray(0, 12), additionalData: aad(m, 'app') }, ck, u.subarray(12));
      const b = JSON.parse(await new Response(new Blob([z]).stream().pipeThrough(new DecompressionStream('gzip'))).text());
      if (!b || !Array.isArray(b.js) || b.js.length !== 2 || typeof b.html !== 'string' || typeof b.css !== 'string') throw new Error('形');
      return b;
    } catch (x) { throw new Stop('bad', '受け取った内容が壊れています'); }
  }
  async function fetchApp(m) {
    const c = new AbortController(), timer = setTimeout(() => c.abort(), 90000);
    try {
      const r = await fetch(m.app, { cache: 'no-store', signal: c.signal });
      if (!r.ok) throw new Error(r.status);
      return await r.arrayBuffer();
    } catch (e) { throw new Stop('net', '本体を受け取れませんでした。電波を確かめて、もう一度お試しください。'); } finally { clearTimeout(timer); }
  }
  /** 止められたときの版より古い物（途中の控え）では、戻さない。 */
  async function again(key) {
    const m = await fetchManifest(), min = await get('revoked');
    if (min && m.ver < min) throw new Stop('net', '新しい内容が届いていません。しばらくしてから、もう一度お試しください。');
    try { return [await install(m, key), m]; } catch (e) { e.ver = m.ver; throw e; }
  }
  /** 新しい版を受け取り、開けることを確かめてから、1回で入れ替える。 */
  async function install(m, key, extra) {
    await openEnvelope(m, key); // 受け取る前に、開けるキーか確かめる
    const bin = await fetchApp(m), b = await decrypt(m, bin, key);
    await set(Object.assign({ cur: { m, bin }, revoked: undefined }, extra));
    return b;
  }

  const notesOf = b => Array.isArray(b.notes) ? b.notes : [];

  // ───────────── 動かす
  let running = false;
  function script(code) {
    return new Promise((ok, ng) => {
      const url = URL.createObjectURL(new Blob([code], { type: 'text/javascript' })), s = document.createElement('script');
      s.onload = () => { URL.revokeObjectURL(url); ok(); };
      s.onerror = () => ng(new Error('script'));
      s.src = url;
      document.head.append(s);
    });
  }
  async function run(b, m) {
    running = true;
    window.MJ_VERSION = `${b.version}（${m.ver}）`;
    window.MJ_NEWS = { now: b.version, notes: notesOf(b), next: null };
    // iPhone の Safari で使っているときだけ、ホーム画面への引き継ぎを出せる
    window.MJ_SHELL = { forget, home: safari && await get('text').catch(() => null) ? () => { sessionStorage.setItem('mj.home', '1'); location.reload(); } : null };
    const css = document.getElementById('gate-css');
    document.head.append(el('style', { textContent: b.css }));
    if (css) css.remove();
    document.body.innerHTML = b.html; // 復号して確かめた、作者の画面
    for (const s of b.js) await script(s);
  }
  async function forget() {
    await set({ key: undefined, cur: undefined, revoked: undefined, join: undefined, text: undefined }).catch(() => { });
    location.reload();
  }

  // ───────────── 更新
  let checked = 0;
  async function update(key, cur) {
    checked = Date.now();
    try {
      const m = await fetchManifest();
      if (m.ver <= cur.m.ver) return;
      try {
        const b = await install(m, key);
        cur.m = m; // 同じ版を何度も受け取らない
        // キーの入れ替えだけのときは、知らせない
        if (window.MJ_NEWS && b.version !== window.MJ_NEWS.now) {
          window.MJ_NEWS.next = { v: b.version, notes: notesOf(b) };
          dispatchEvent(new Event('mj-news'));
        }
      } catch (e) {
        // 正しい形の封筒の中に自分のものがないときだけ、止められたとみなす
        if (e.kind === 'closed') { await set({ cur: undefined, revoked: m.ver }); cur.m = m; }
      }
    } catch (e) { /* 電波がない・公開の途中。今の版を使い続ける */ }
  }

  // ───────────── 画面の流れ
  // ───────────── 受付（開いている間だけ、1人に1本のキーを受け取れる）
  async function gate(path, body) {
    const c = new AbortController(), timer = setTimeout(() => c.abort(), 12000);
    try {
      const r = await fetch(GATE + path, body ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), cache: 'no-store', credentials: 'omit', signal: c.signal } : { cache: 'no-store', credentials: 'omit', signal: c.signal });
      const m = await r.json();
      if (!r.ok) throw new Stop('refused', String(m.error || '受け付けられませんでした').slice(0, 100));
      return m;
    } catch (e) { throw e instanceof Stop ? e : new Stop('net', 'つながりませんでした。電波を確かめて、もう一度お試しください。'); } finally { clearTimeout(timer); }
  }
  /** 自分だけが開ける形で届いたキーを開ける。 */
  async function openBox(j, box) {
    const peer = await crypto.subtle.importKey('raw', b64(box.pub), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const secret = await crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, j.priv, 256), ikm = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
    const k = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: enc.encode(j.id), info: enc.encode('mj-web/give') }, ikm, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    return normalize(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64(box.iv), additionalData: enc.encode('mj-web|give|' + j.id) }, k, b64(box.ct))));
  }
  /** 申し込む。鍵を保存してから送り、返事が届かなければ同じ鍵で送り直す（2本受け取らない）。 */
  async function join(name, old) {
    let j = old;
    if (!j) {
      const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
      j = { name, priv: pair.privateKey, pub: to64(await crypto.subtle.exportKey('raw', pair.publicKey)) };
      await set({ join: j });
    }
    if (!j.id) {
      const r = await gate('/join', { name: j.name, pub: j.pub });
      j = Object.assign({}, j, { id: String(r.id), token: String(r.token) });
      await set({ join: j }); // 画面を閉じても、続きから受け取れる
    }
    return j;
  }
  const noJoin = () => set({ join: undefined }).catch(() => { });
  /** 申し込んだ後の画面。届いたら、そのまま使い始める。 */
  async function waitKey(j) {
    const msg = p('申し込みました。渡す人の操作を待っています。この画面を開いたままお待ちください…', 'msg');
    let stop = false;
    const quit = async m => { stop = true; await noJoin(); askKey(m); };
    let leave = false;
    screen(p('キーを受け取っています', 'big'), msg, button('やめる', () => { leave = true; msg.textContent = '取り下げています…'; }, true));
    while (!stop) {
      try {
        if (!j.id) j = await join(j.name, j);
        // やめるときは取り下げる。もう渡されていれば、そのまま受け取る
        const r = await gate(leave ? '/cancel' : '/wait', { id: j.id, token: j.token });
        if (leave && r.state !== 'given') return quit('');
        if (r.state === 'denied') return quit('受け取れませんでした。渡す人に確かめてください。');
        if (r.state === 'closed') return quit('受付が終わりました。渡す人に確かめてください。');
        if (r.state === 'given') {
          let k = null;
          try { k = await openBox(j, r.box); } catch (e) { /* 壊れている */ }
          if (!k) return quit('届いた内容が壊れていました。もう一度申し込んでください。');
          msg.textContent = '届きました。準備しています…';
          // 先に保存する（本体を受け取れなくても、次に開いたときに続けられる）
          const key = await importKey(k);
          await set({ key, join: undefined, text: safari ? k : undefined });
          stop = true;
          return safari ? homeScreen(k, key) : begin(key);
        }
        msg.textContent = '申し込みました。渡す人の操作を待っています。この画面を開いたままお待ちください…';
      } catch (e) {
        if (leave) return quit('');
        if (e.kind === 'refused') return quit(e.message);
        msg.textContent = e.kind ? e.message : 'この端末に保存できませんでした。';
      }
      for (let i = 0; i < 30 && !leave; i++) await new Promise(f => setTimeout(f, 100));
    }
  }
  /** 受付が開いていれば、受け取る欄を出す。 */
  function deskBox(mayJoin) {
    const box = el('div', { className: 'desk' });
    if (!GATE) return box;
    const name = el('input', { type: 'text', autocomplete: 'off', placeholder: '名前', maxLength: 20, className: 'name' }), msg = p('', 'msg'), head = p('', 'big'), note = p('', 'small');
    name.setAttribute('aria-label', '名前');
    let busy = false, shown = false;
    const go = async () => {
      const n = name.value.trim();
      if (!n) { msg.textContent = '名前を入れてください（渡す人の一覧に出ます）。'; return; }
      if (busy) return;
      busy = true;
      msg.textContent = '申し込んでいます…';
      try { await waitKey(await join(n, await get('join'))); } catch (e) { if (e.kind === 'refused') await noJoin(); msg.textContent = e.kind ? e.message : 'この端末に保存できませんでした。プライベートモードでは使えないことがあります。'; } finally { busy = false; }
    };
    name.addEventListener('keydown', e => { if (e.key === 'Enter') go(); });
    const form = () => [name, button('キーを受け取る', go), msg, note];
    async function look() {
      if (!box.isConnected || busy) return;
      if (!document.hidden) try {
        const s = await gate('/status');
        if (!box.isConnected || busy) return;
        if (!s.open) { box.replaceChildren(); shown = false; } else {
          head.textContent = s.left > 0 ? `受付中です（あと${Math.max(1, Math.ceil(s.seconds / 60))}分・残り${s.left}人）` : '受付中ですが、定員になりました';
          note.textContent = (s.approve ? '渡す人が承認すると届きます。' : '') + '名前は、渡す人にだけ伝わります。';
          if (!shown) {
            shown = true;
            if (mayJoin) box.replaceChildren(head, ...form());
            else box.replaceChildren(head, p('先にホーム画面に追加して、そこから開いて受け取るのが確実です。ここで受け取り、後で引き継ぐこともできます。'), button('ここで受け取る', () => box.replaceChildren(head, ...form()), true));
          }
        }
      } catch (e) { /* つながらない。キーの入力はできる */ }
      setTimeout(look, 10000);
    }
    setTimeout(look, 0);
    return box;
  }

  const ios = /iPhone|iPad|iPod/.test(navigator.userAgent) || /Macintosh/.test(navigator.userAgent) && navigator.maxTouchPoints > 1;
  const standalone = navigator.standalone === true || matchMedia('(display-mode: standalone), (display-mode: fullscreen)').matches;

  // iPhone の Safari（ホーム画面のアプリとは、保存場所が別）
  const safari = ios && !standalone;
  const readKey = t => normalize((/#k=([0-9A-Za-z-]{1,60})/.exec(t) || [0, t])[1]);
  const copyKey = (k, msg) => button('キーをコピー', async () => { try { await navigator.clipboard.writeText(pretty(k)); msg.textContent = 'コピーしました。ホーム画面のアプリで「コピーしたキーを貼り付けて開く」を押してください。'; } catch (e) { msg.textContent = 'コピーできませんでした。キー: ' + pretty(k); } }, true);
  /** ホーム画面に引き継ぐ。アドレスにキーを付けておくと、追加したアイコンがキー入りで開く。 */
  function homeScreen(k, key) {
    history.replaceState(history.state, '', location.pathname + '#k=' + pretty(k));
    const msg = p('', 'msg');
    let busy = false;
    screen(p('キーを受け取りました', 'big'), el('div', { className: 'box' }, p('ホーム画面から使う（おすすめ）'), p('① 共有ボタン（□に↑）→「ホーム画面に追加」\n② ホーム画面のアイコンから開く'), p('この画面のまま追加すると、キーの入力を省けます。')),
      p('もしキーを聞かれたら、ここでコピーして、ホーム画面のアプリで貼り付けてください。', 'small'), copyKey(k, msg),
      button('このままここで使う', async () => {
        if (busy) return;
        busy = true;
        msg.textContent = '準備しています…';
        try {
          const own = key || await importKey(k);
          if (!key) { const m = await fetchManifest(), b = await install(m, own, { key: own, text: k }); clear(); return await run(b, m); }
          clear();
          const cur = await get('cur').catch(() => null);
          if (cur) try { return await run(await decrypt(cur.m, cur.bin, own), cur.m); } catch (e) { /* 控えが壊れている */ }
          await begin(own);
        } catch (e) {
          msg.textContent = e.kind === 'closed' ? 'このキーでは開けません。渡した人に聞いてください。' : e.kind ? e.message : 'この端末に保存できませんでした。プライベートモードでは使えないことがあります。';
        } finally { busy = false; }
      }, true), msg, p('ホーム画面のアプリとここでは、記録が別になります。', 'small'));
    const clear = () => history.replaceState(history.state, '', location.pathname);
  }

  function askKey(message, given) {
    const input = el('input', { type: 'text', autocomplete: 'off', spellcheck: false, placeholder: 'XXXXX-XXXXX-XXXXX-XXXXX-XXXXX', value: given ? pretty(given) : '', maxLength: 60 });
    input.setAttribute('autocapitalize', 'characters');
    input.setAttribute('aria-label', 'キー');
    const msg = p(message || '', 'msg');
    let busy = false;
    async function go() {
      const k = normalize(input.value);
      if (!k) { msg.textContent = 'キーは25文字です。もう一度確かめてください。'; return; }
      if (busy) return;
      busy = true;
      msg.textContent = '確かめています…';
      try {
        const key = await importKey(k), m = await fetchManifest(), b = await install(m, key, { key, text: safari ? k : undefined });
        input.value = '';
        if (safari) homeScreen(k, key);
        else await run(b, m);
      } catch (e) {
        msg.textContent = e.kind === 'closed' ? 'このキーでは開けません。文字を確かめるか、渡した人に聞いてください。' : e.kind ? e.message : 'この端末に保存できませんでした。プライベートモードでは使えないことがあります。';
      } finally { busy = false; }
    }
    input.addEventListener('keydown', e => { if (e.key === 'Enter') go(); });
    // ほかの画面でコピーしたキー（リンクごとでもよい）を、1回で入れる
    const paste = navigator.clipboard && navigator.clipboard.readText ? button('コピーしたキーを貼り付けて開く', async () => {
      let t = '';
      try { t = await navigator.clipboard.readText(); } catch (e) { msg.textContent = '貼り付けられませんでした。欄を長押しして貼り付けてください。'; return; }
      const k = readKey(t);
      if (!k) { msg.textContent = 'コピーした文字がキーではありません。'; return; }
      input.value = pretty(k);
      go();
    }, true) : null;
    screen(p('使うには、キーが要ります。'), given ? null : deskBox(!safari), input, button('開く', go), paste, msg,
      safari ? el('div', { className: 'box' }, p('iPhone・iPad では、先にホーム画面に追加してください。'), p('① 共有ボタン →「ホーム画面に追加」\n② ホーム画面のアイコンから開く\n③ そこでキーを入れる'), p('Safari とホーム画面のアプリでは、キーと記録が別になることがあります。')) : null,
      p('キーは、この端末の中だけに保存します。どこにも送りません。', 'small'));
    if (given && !safari) go();
  }

  /** 止められたとき。本体はないが、記録は残っているので、書き出せるようにする。 */
  function stopped(key) {
    const msg = p('', 'msg');
    screen(p('このキーは、今は使えません。', 'big'), p('受け取ったばかりなら、数分たってからもう一度確かめてください。止められたときは、渡した人に聞いてください。この端末の記録は消えていません。'),
      button('もう一度確かめる', async () => {
        msg.textContent = '確かめています…';
        try { await run(...await again(key)); } catch (e) { msg.textContent = e.kind === 'closed' ? 'まだ使えません。' : e.message; }
      }), button('別のキーを入れる', () => askKey(), true),
      button('記録を書き出す', async () => {
        try { msg.textContent = await rescue() ? '書き出しました。' : '書き出せる記録がありません。'; } catch (e) { msg.textContent = '書き出せませんでした。'; }
      }, true), msg);
  }
  async function rescue() {
    const d = await new Promise((ok, ng) => {
      const r = indexedDB.open(RECDB, 1);
      r.onupgradeneeded = () => { r.result.createObjectStore('kv'); r.result.createObjectStore('records'); };
      r.onsuccess = () => ok(r.result);
      r.onerror = () => ng(r.error);
    });
    const out = await new Promise((ok, ng) => {
      const t = d.transaction(['kv', 'records']), o = {};
      t.objectStore('kv').get('data').onsuccess = e => { o.data = e.target.result; };
      t.objectStore('kv').get('bad').onsuccess = e => { o.bad = e.target.result || []; };
      o.records = [];
      t.objectStore('records').openCursor().onsuccess = e => { const c = e.target.result; if (c) { o.records.push([String(c.key), c.value]); c.continue(); } };
      t.oncomplete = () => ok(o);
      t.onabort = () => ng(t.error);
    });
    d.close();
    let b = null;
    try { b = JSON.parse(out.data); } catch (e) { /* 設定がない・読めない。成績だけを書き出す */ }
    if (!b && !out.records.length) return false;
    if (!b || b.app !== 'MahjongScore') b = { app: 'MahjongScore', version: 1, session: Date.now(), last4: { players: 4 }, last3: { players: 3 }, lastPlayers: 4, presets: [], names: ['Aさん', 'Bさん', 'Cさん', 'Dさん'], game: null };
    const list = [];
    // 読めない記録は飛ばす（端末には残る）
    for (const [k, x] of out.records) if (!out.bad.includes(k)) try { list.push(JSON.parse(x)); } catch (e) { /* 同上 */ }
    delete b.gid;
    delete b.ver;
    b.exported = Date.now();
    b.records = list.sort((x, y) => x.time - y.time);
    const file = new File([JSON.stringify(b)], 'MahjongScore-backup.json', { type: 'application/json' });
    if (ios && navigator.canShare && navigator.canShare({ files: [file] })) try { await navigator.share({ files: [file] }); return true; } catch (e) { if (e && e.name === 'AbortError') throw e; }
    const url = URL.createObjectURL(file), a = el('a', { href: url, download: 'MahjongScore-backup.json' });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
    return true;
  }

  async function start() {
    // QR のキーは、アドレス欄と履歴に残さない
    const h = /^#k=([0-9A-Za-z-]{1,60})$/.exec(location.hash), given = h ? normalize(h[1]) : null;
    if (location.hash) history.replaceState(history.state, '', location.pathname);
    if (!window.isSecureContext || !window.indexedDB || !window.crypto || !crypto.subtle || typeof DecompressionStream === 'undefined' || !navigator.locks)
      return screen(p('このブラウザでは使えません。', 'big'), p('iPhone・iPad は iOS 16.4 以上の Safari、Android と PC は新しい Chrome などで開いてください。'));
    if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => { });
    // iPhone では、ホーム画面のアイコンが今のアドレス（キー入り）を覚えるように、マニフェストを付けない
    if (!ios) document.head.append(el('link', { rel: 'manifest', href: 'manifest.webmanifest' }));
    let key, cur, revoked, joining, text, home = '';
    try { home = sessionStorage.getItem('mj.home') || ''; sessionStorage.removeItem('mj.home'); } catch (e) { /* 使えない */ }
    try { [key, cur, revoked, joining, text] = [await get('key'), await get('cur'), await get('revoked'), await get('join'), await get('text')]; } catch (e) {
      return screen(p('この端末に保存したものを読めませんでした。', 'big'), p('プライベートモードでは使えないことがあります。'), button('もう一度', () => location.reload()));
    }
    if (safari && given && (!key || text === given)) return homeScreen(given, key);
    if (safari && home && key && text) return homeScreen(text, key);
    if (!key && joining && GATE && !given) return waitKey(joining);
    if (!key) return askKey(given ? '' : h ? '渡されたキーの形が違います。' : '', given);
    if (revoked && !cur) {
      // 封筒が戻っていれば、また使える
      try { return await run(...await again(key)); } catch (e) { /* 戻っていない */ }
      // ホーム画面のアイコンは、いつもキー入りで開く（新しいキーを渡されたのではない）
      return given && !(ios && standalone) ? askKey('', given) : stopped(key);
    }
    if (cur) {
      let b = null;
      try { b = await decrypt(cur.m, cur.bin, key); } catch (e) { /* 控えが壊れている */ }
      if (b) {
        await run(b, cur.m);
        update(key, cur);
        document.addEventListener('visibilitychange', () => { if (!document.hidden && Date.now() - checked > 3600e3) update(key, cur); });
        return;
      }
    }
    return begin(key);
  }
  /** キーはあるが、本体の控えがないとき。 */
  async function begin(key) {
    screen(p('本体を受け取っています…'));
    try { await run(...await again(key)); } catch (e) {
      if (e.kind === 'closed') { await set({ revoked: e.ver, cur: undefined }).catch(() => { }); return stopped(key); }
      screen(p(e.message || '始められませんでした', 'big'), button('もう一度', () => begin(key)));
    }
  }
  addEventListener('hashchange', () => { if (!running && location.hash.startsWith('#k=')) location.reload(); });
  start();
})();
