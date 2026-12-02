import { initializeApp } from 'https://www.gstatic.com/firebasejs/10.12.2/firebase-app.js';
import {
  getAuth, createUserWithEmailAndPassword, signInWithEmailAndPassword, signOut,
  onAuthStateChanged, deleteUser,
} from 'https://www.gstatic.com/firebasejs/10.12.2/firebase-auth.js';
import {
  initializeFirestore, persistentLocalCache, persistentMultipleTabManager,
  doc, getDoc, getDocs, setDoc, updateDoc, deleteDoc, collection, query, where, orderBy, limit,
  onSnapshot, writeBatch, serverTimestamp, Timestamp, increment,
} from 'https://www.gstatic.com/firebasejs/10.12.2/firebase-firestore.js';
import { firebaseConfig } from './config.js';
import * as C from './crypto.js';

const MAX_MEMBERS = 100;
const PAGE = 40;
const MAX_LEN = 2000;
const TTL_OPTIONS = [[0, 'Keep forever'], [1, '1 day'], [7, '7 days'], [30, '30 days']];
const $app = document.getElementById('app');

/* ---------- tiny helpers ---------- */
const h = (tag, props = {}, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) e.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat()) if (c != null && c !== false) e.append(c.nodeType ? c : document.createTextNode(c));
  return e;
};
const $ = (sel, root = document) => root.querySelector(sel);

let toastTimer;
function toast(msg) {
  const t = $('#toast');
  t.textContent = msg;
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), 3200);
}

const store = {
  get: (k) => { try { return localStorage.getItem(k); } catch { return null; } },
  set: (k, v) => { try { localStorage.setItem(k, v); } catch { /* private mode */ } },
};

// IndexedDB: holds the non-extractable private CryptoKey on this device.
const idb = (() => {
  let p;
  const open = () => (p ||= new Promise((res, rej) => {
    const r = indexedDB.open('chatabot', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('kv');
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  }));
  const run = async (mode, fn) => {
    const db = await open();
    return new Promise((res, rej) => {
      const req = fn(db.transaction('kv', mode).objectStore('kv'));
      req.onsuccess = () => res(req.result);
      req.onerror = () => rej(req.error);
    });
  };
  return {
    get: (k) => run('readonly', (s) => s.get(k)).catch(() => null),
    set: (k, v) => run('readwrite', (s) => s.put(v, k)),
    del: (k) => run('readwrite', (s) => s.delete(k)).catch(() => {}),
  };
})();

const hue = (s) => { let x = 0; for (const c of s) x = (x * 31 + c.charCodeAt(0)) % 360; return x; };
const avatar = (name) => h('div', { class: 'avatar', style: `background:hsl(${hue(name)} 45% 38%)` }, name[0] || '?');
const fmtTime = (ms) => {
  if (!ms) return '';
  const d = new Date(ms), now = new Date();
  if (d.toDateString() === now.toDateString()) return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  const diff = (now - d) / 864e5;
  return diff < 6 ? d.toLocaleDateString([], { weekday: 'short' }) : d.toLocaleDateString([], { day: 'numeric', month: 'short' });
};
const normCode = (s) => String(s || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
const userEmail = (u) => `${u}@chatabot.app`;

function friendlyError(e) {
  const c = e?.code || '';
  if (c === 'auth/email-already-in-use') return 'That username is already taken.';
  if (['auth/invalid-credential', 'auth/user-not-found', 'auth/wrong-password', 'auth/invalid-login-credentials'].includes(c)) return 'Wrong username or password.';
  if (c === 'auth/too-many-requests') return 'Too many tries. Please wait a few minutes.';
  if (c === 'auth/network-request-failed' || c === 'unavailable') return 'No internet connection.';
  if (c === 'auth/operation-not-allowed') return 'Email/Password login is not enabled in Firebase yet.';
  if (c === 'permission-denied') return 'Not allowed. The invite may be invalid/used, or the group is full.';
  if (e?.name === 'OperationError') return 'Wrong password for this account.';
  return e?.message || 'Something went wrong.';
}

/* ---------- boot ---------- */
const S = {
  busy: false, uid: null, me: null, priv: null, screen: null,
  users: new Map(), convs: new Map(), keys: new Map(), plain: new Map(),
  unsubs: [], chat: null, sheetEl: null, members: 0,
};
let app, auth, db;

if (!firebaseConfig.apiKey || firebaseConfig.apiKey.startsWith('PASTE')) {
  $app.append(h('div', { class: 'screen auth setup' },
    h('div', { class: 'brand' }, h('img', { class: 'logo', src: 'icon-192.png', alt: '' }), h('h1', {}, 'chatAbot')),
    h('p', {}, 'Almost there! Open ', h('code', {}, 'config.js'), ' and paste your Firebase web app settings, then reload.'),
    h('p', { class: 'note' }, 'See README.md, step 5.')));
} else {
  app = initializeApp(firebaseConfig);
  auth = getAuth(app);
  db = initializeFirestore(app, { localCache: persistentLocalCache({ tabManager: persistentMultipleTabManager() }) });
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
  onAuthStateChanged(auth, (user) => {
    if (S.busy) return; // login/signup flow is in charge
    if (!user) { teardown(); showAuth(); } else boot(user).catch((e) => { toast(friendlyError(e)); showAuth(); });
  });
}

async function boot(user) {
  S.uid = user.uid;
  const snap = await getDoc(doc(db, 'users', user.uid));
  if (!snap.exists()) {
    await signOut(auth);
    toast('This account is not a chatAbot member.');
    return;
  }
  S.me = { uid: user.uid, ...snap.data() };
  const priv = await idb.get('priv:' + user.uid);
  if (!priv) return showUnlock();
  S.priv = priv;
  startSession();
}

function teardown() {
  S.unsubs.forEach((u) => u());
  Object.assign(S, { unsubs: [], uid: null, me: null, priv: null, chat: null, members: 0 });
  S.users.clear(); S.convs.clear(); S.keys.clear(); S.plain.clear();
  closeSheet();
}

/* ---------- auth screens ---------- */
function show(name, node) {
  S.screen = name;
  $app.replaceChildren(node);
}

function showAuth(mode = 'login') {
  const err = h('p', { class: 'err' });
  const user = h('input', { type: 'text', id: 'u', autocomplete: 'username', autocapitalize: 'none', autocorrect: 'off', spellcheck: 'false', placeholder: 'e.g. ravi_k' });
  const pass = h('input', { type: 'password', id: 'p', autocomplete: mode === 'login' ? 'current-password' : 'new-password', placeholder: mode === 'login' ? 'Your password' : 'At least 8 characters' });
  const code = h('input', { type: 'text', id: 'c', autocapitalize: 'characters', autocorrect: 'off', spellcheck: 'false', placeholder: 'XXXX-XXXX-XXXX' });
  const btn = h('button', { class: 'primary', type: 'submit' }, mode === 'login' ? 'Log in' : 'Join chatAbot');
  const form = h('form', { class: 'screen auth', onsubmit: async (e) => {
    e.preventDefault();
    err.textContent = '';
    btn.disabled = true; btn.textContent = 'Please wait…';
    try {
      const u = user.value.trim().toLowerCase();
      if (mode === 'login') await login(u, pass.value);
      else await signup(u, pass.value, code.value);
    } catch (ex) {
      err.textContent = friendlyError(ex);
      btn.disabled = false; btn.textContent = mode === 'login' ? 'Log in' : 'Join chatAbot';
    }
  } },
  h('div', { class: 'brand' }, h('img', { class: 'logo', src: 'icon-192.png', alt: '' }), h('h1', {}, 'chatAbot'), h('p', {}, 'Private chat for friends. End-to-end encrypted.')),
  h('div', { class: 'seg' },
    h('button', { type: 'button', class: mode === 'login' ? 'on' : '', onclick: () => showAuth('login') }, 'Log in'),
    h('button', { type: 'button', class: mode === 'join' ? 'on' : '', onclick: () => showAuth('join') }, 'Join with invite')),
  h('div', { class: 'field' }, h('label', { for: 'u' }, 'Username'), user),
  h('div', { class: 'field' }, h('label', { for: 'p' }, 'Password'), pass),
  mode === 'join' && h('div', { class: 'field' }, h('label', { for: 'c' }, 'Invite code (sent to you privately)'), code),
  err, btn,
  h('p', { class: 'note' }, mode === 'join'
    ? 'Your password also protects your messages. If you forget it, old messages cannot be recovered.'
    : 'Only people with an invite can join.'));
  show('auth', form);
}

// After a failed login/signup we sign out; wait for that auth event to pass so the
// error message on screen is not wiped by a re-render.
const releaseBusy = () => setTimeout(() => { S.busy = false; }, 600);

async function login(username, password) {
  if (!/^[a-z0-9_]{3,20}$/.test(username)) throw new Error('Wrong username or password.');
  S.busy = true;
  try {
    const cred = await signInWithEmailAndPassword(auth, userEmail(username), await C.authSecret(username, password));
    const snap = await getDoc(doc(db, 'users', cred.user.uid));
    if (!snap.exists()) { await signOut(auth); throw new Error('This account is not a chatAbot member.'); }
    const pkcs8 = await C.unwrapPrivate(snap.data().wrapped, username, password);
    await idb.set('priv:' + cred.user.uid, await C.importPrivate(pkcs8));
    S.busy = false;
    await boot(cred.user);
  } catch (e) {
    if (auth.currentUser) await signOut(auth).catch(() => {});
    releaseBusy();
    throw e;
  }
}

async function signup(username, password, codeRaw) {
  if (!/^[a-z0-9_]{3,20}$/.test(username)) throw new Error('Username: 3-20 letters, numbers or _ only.');
  if (password.length < 8) throw new Error('Password must be at least 8 characters.');
  const code = normCode(codeRaw);
  if (code.length < 8) throw new Error('Please enter your invite code.');
  S.busy = true;
  let cred;
  try {
    cred = await createUserWithEmailAndPassword(auth, userEmail(username), await C.authSecret(username, password));
    const invRef = doc(db, 'invites', code);
    const inv = await getDoc(invRef);
    if (!inv.exists() || inv.data().usedBy) throw new Error('That invite code is invalid or already used.');
    const id = await C.newIdentity();
    const wrapped = await C.wrapPrivate(id.pkcs8, username, password);
    const uid = cred.user.uid;
    const batch = writeBatch(db);
    batch.set(doc(db, 'users', uid), { username, pub: id.pub, wrapped, role: inv.data().role || 'member', code, createdAt: serverTimestamp() });
    batch.update(invRef, { usedBy: uid });
    batch.update(doc(db, 'meta', 'stats'), { count: increment(1) });
    await batch.commit();
    await idb.set('priv:' + uid, await C.importPrivate(id.pkcs8));
    S.busy = false;
    await boot(cred.user);
  } catch (e) {
    if (cred) await deleteUser(cred.user).catch(() => signOut(auth).catch(() => {}));
    releaseBusy();
    throw e;
  }
}

function showUnlock() {
  const err = h('p', { class: 'err' });
  const pass = h('input', { type: 'password', autocomplete: 'current-password', placeholder: 'Your password' });
  const btn = h('button', { class: 'primary', type: 'submit' }, 'Unlock');
  show('unlock', h('form', { class: 'screen auth', onsubmit: async (e) => {
    e.preventDefault(); err.textContent = ''; btn.disabled = true;
    try {
      const pkcs8 = await C.unwrapPrivate(S.me.wrapped, S.me.username, pass.value);
      S.priv = await C.importPrivate(pkcs8);
      await idb.set('priv:' + S.uid, S.priv);
      startSession();
    } catch { err.textContent = 'Wrong password.'; btn.disabled = false; }
  } },
  h('div', { class: 'brand' }, h('img', { class: 'logo', src: 'icon-192.png', alt: '' }), h('h1', {}, 'Unlock'), h('p', {}, `Hi ${S.me.username}, enter your password to unlock your messages on this device.`)),
  pass, err, btn,
  h('button', { type: 'button', class: 'link', onclick: logout }, 'Log out')));
}

async function logout() {
  const uid = S.uid;
  teardown();
  if (uid) await idb.del('priv:' + uid);
  await signOut(auth);
  showAuth();
}

/* ---------- live data ---------- */
function startSession() {
  showList();
  S.unsubs.push(onSnapshot(collection(db, 'users'), (snap) => {
    snap.docChanges().forEach((ch) => {
      if (ch.type === 'removed') S.users.delete(ch.doc.id);
      else S.users.set(ch.doc.id, { uid: ch.doc.id, ...ch.doc.data() });
    });
    S.members = S.users.size;
    renderList();
  }, (e) => toast(friendlyError(e))));
  S.unsubs.push(onSnapshot(query(collection(db, 'conversations'), where('members', 'array-contains', S.uid)), (snap) => {
    S.convs.clear();
    snap.forEach((d) => S.convs.set(d.id, { id: d.id, ...d.data() }));
    renderList();
    if (S.chat) {
      const c = S.convs.get(S.chat.cid);
      if (c) { S.chat.ttl = c.ttlDays || 0; updateChatSub(); markRead(S.chat.cid); }
    }
  }, (e) => toast(friendlyError(e))));
}

const otherOf = (c) => S.users.get(c.members.find((m) => m !== S.uid));
const cidFor = (a, b) => [a, b].sort().join('_');

function keyFor(uid) {
  if (!S.keys.has(uid)) {
    const u = S.users.get(uid);
    if (!u) return Promise.reject(new Error('Unknown member'));
    const p = C.chatKey(S.priv, u.pub);
    p.catch(() => S.keys.delete(uid));
    S.keys.set(uid, p);
  }
  return S.keys.get(uid);
}

async function decrypt(cid, otherUid, m, cacheId) {
  if (S.plain.has(cacheId)) return S.plain.get(cacheId);
  let text;
  try { text = await C.open(await keyFor(otherUid), m, cid + '|' + m.from); } catch { text = '🔒 Message could not be decrypted'; }
  S.plain.set(cacheId, text);
  return text;
}

const readMap = () => { try { return JSON.parse(store.get('lastRead:' + S.uid) || '{}'); } catch { return {}; } };
function markRead(cid) {
  const m = readMap(); m[cid] = Date.now();
  store.set('lastRead:' + S.uid, JSON.stringify(m));
}

/* ---------- chat list ---------- */
function showList() {
  const menu = h('button', { class: 'icon', 'aria-label': 'Menu', onclick: openMenu }, '⋮');
  show('list', h('div', { class: 'screen rel' },
    h('div', { class: 'bar' }, h('h1', {}, 'chatAbot'), menu),
    h('div', { class: 'list', id: 'chatlist' }),
    h('button', { class: 'fab', 'aria-label': 'New chat', onclick: openMembers }, '＋')));
  renderList();
}

function renderList() {
  if (S.screen !== 'list') return;
  const box = $('#chatlist');
  if (!box) return;
  const items = [...S.convs.values()].filter((c) => c.last && otherOf(c))
    .map((c) => ({ c, ts: c.last.ts?.toMillis?.() ?? Date.now() }))
    .sort((a, b) => b.ts - a.ts);
  if (!items.length) {
    box.replaceChildren(h('div', { class: 'empty' }, 'No chats yet.', h('br'), 'Tap ＋ to message a friend.'));
    return;
  }
  const reads = readMap();
  box.replaceChildren(...items.map(({ c, ts }) => {
    const o = otherOf(c);
    const prev = h('span', {}, '…');
    const exp = c.last.exp && c.last.exp < Date.now();
    if (exp) prev.textContent = 'Message expired';
    else decrypt(c.id, o.uid, c.last, c.id + '|last|' + ts).then((t) => { prev.textContent = (c.last.from === S.uid ? 'You: ' : '') + t; });
    const unread = c.last.from !== S.uid && ts > (reads[c.id] || 0);
    return h('div', { class: 'row', onclick: () => openChat(o.uid) },
      avatar(o.username),
      h('div', { class: 'mid' }, h('b', {}, o.username), prev),
      h('div', { class: 'end' }, h('span', {}, fmtTime(ts)), unread && h('i', { class: 'dot' })));
  }));
}

/* ---------- sheets ---------- */
function closeSheet() { S.sheetEl?.remove(); S.sheetEl = null; }
function sheet(title, ...content) {
  closeSheet();
  const el = h('div', { class: 'backdrop', onclick: (e) => { if (e.target === el) closeSheet(); } },
    h('div', { class: 'sheet' },
      h('div', { class: 'sheet-h' }, h('b', {}, title), h('button', { class: 'icon', 'aria-label': 'Close', onclick: closeSheet }, '✕')),
      ...content));
  document.body.append(el);
  S.sheetEl = el;
  return el;
}

function openMenu() {
  const items = [h('div', { class: 'note' }, `Signed in as ${S.me.username} · ${S.members}/${MAX_MEMBERS} members`)];
  if (S.me.role === 'admin') items.push(h('button', { class: 'primary', onclick: openInvites }, 'Invite a friend'));
  items.push(h('button', { class: 'mini', onclick: logout }, 'Log out'));
  sheet('Menu', ...items);
}

function openMembers() {
  const list = h('div');
  const draw = (q = '') => {
    const rows = [...S.users.values()].filter((u) => u.uid !== S.uid && u.username.includes(q.toLowerCase()))
      .sort((a, b) => a.username.localeCompare(b.username))
      .map((u) => h('div', { class: 'row', onclick: () => { closeSheet(); openChat(u.uid); } },
        avatar(u.username), h('div', { class: 'mid' }, h('b', {}, u.username, u.role === 'admin' && h('span', { class: 'badge' }, 'admin')))));
    list.replaceChildren(...(rows.length ? rows : [h('div', { class: 'empty' }, 'No one here yet. Ask the admin for invites.')]));
  };
  draw();
  sheet('Message a friend', h('input', { type: 'search', placeholder: 'Search username', oninput: (e) => draw(e.target.value) }), list);
}

function genCode() {
  const A = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const r = crypto.getRandomValues(new Uint8Array(12));
  return [...r].map((x) => A[x % A.length]).join('');
}
const pretty = (c) => c.match(/.{1,4}/g).join('-');

async function openInvites() {
  const list = h('div', { style: 'display:flex;flex-direction:column;gap:8px' });
  const refresh = async () => {
    const snap = await getDocs(query(collection(db, 'invites'), where('usedBy', '==', null)));
    const rows = [];
    snap.forEach((d) => {
      if (d.data().role !== 'member') return;
      rows.push(h('div', { class: 'code' }, h('b', {}, pretty(d.id)),
        h('button', { class: 'mini', onclick: () => shareCode(d.id) }, 'Share'),
        h('button', { class: 'mini', onclick: async () => { await deleteDoc(d.ref); refresh(); } }, 'Revoke')));
    });
    list.replaceChildren(...(rows.length ? rows : [h('p', { class: 'note' }, 'No unused invites.')]));
  };
  const make = h('button', { class: 'primary', onclick: async () => {
    if (S.members >= MAX_MEMBERS) return toast('The group is full (100 members).');
    const code = genCode();
    try { await setDoc(doc(db, 'invites', code), { role: 'member', usedBy: null, createdBy: S.uid }); } catch (e) { return toast(friendlyError(e)); }
    shareCode(code); refresh();
  } }, 'Create new invite');
  sheet('Invite a friend', h('p', { class: 'note' }, `${S.members}/${MAX_MEMBERS} members. Each code works once. Send it privately.`), make, list);
  refresh().catch((e) => toast(friendlyError(e)));
}

async function shareCode(code) {
  const text = `Join me on chatAbot: ${location.origin}${location.pathname}\nInvite code: ${pretty(code)}`;
  try {
    if (navigator.share) await navigator.share({ text });
    else { await navigator.clipboard.writeText(text); toast('Invite copied.'); }
  } catch { try { await navigator.clipboard.writeText(text); toast('Invite copied.'); } catch { toast(pretty(code)); } }
}

/* ---------- chat ---------- */
async function openChat(otherUid) {
  const other = S.users.get(otherUid);
  if (!other) return;
  const cid = cidFor(S.uid, otherUid);
  S.chat = { cid, other, limitN: PAGE, ttl: S.convs.get(cid)?.ttlDays || 0, unsub: null, stick: true };
  history.pushState({ chat: cid }, '');
  const input = h('textarea', { rows: 1, placeholder: 'Message', maxlength: MAX_LEN, 'aria-label': 'Message',
    oninput: () => { input.style.height = 'auto'; input.style.height = Math.min(input.scrollHeight, 130) + 'px'; },
    onkeydown: (e) => { if (e.key === 'Enter' && !e.shiftKey && !/Android|iPhone/i.test(navigator.userAgent)) { e.preventDefault(); send(); } } });
  const send = async () => {
    const text = input.value.trim();
    if (!text) return;
    input.value = ''; input.style.height = 'auto';
    try { await sendMessage(text); } catch (e) { input.value = text; toast(friendlyError(e)); }
  };
  show('chat', h('div', { class: 'screen' },
    h('div', { class: 'bar' },
      h('button', { class: 'icon', 'aria-label': 'Back', onclick: () => history.back() }, '←'),
      avatar(other.username),
      h('div', { class: 'title' }, h('b', {}, other.username), h('small', { id: 'sub' })),
      h('button', { class: 'icon', 'aria-label': 'Chat settings', onclick: openChatSettings }, '⋮')),
    h('div', { class: 'msgs', id: 'msgs', onscroll: (e) => { const m = e.target; S.chat.stick = m.scrollHeight - m.scrollTop - m.clientHeight < 80; } }),
    h('div', { class: 'compose' }, input, h('button', { class: 'send', 'aria-label': 'Send', onclick: send }, '➤'))));
  updateChatSub();
  markRead(cid);
  try {
    await setDoc(doc(db, 'conversations', cid), { members: [S.uid, otherUid].sort() }, { merge: true });
  } catch (e) { toast(friendlyError(e)); }
  if (!S.chat || S.chat.cid !== cid) return;
  watchMessages();
}

function watchMessages() {
  const ch = S.chat;
  ch.unsub?.();
  const q = query(collection(db, 'conversations', ch.cid, 'messages'), orderBy('ts', 'desc'), limit(ch.limitN));
  ch.unsub = onSnapshot(q, { includeMetadataChanges: true }, async (snap) => {
    if (S.chat !== ch) return;
    const docs = snap.docs.slice().reverse();
    ch.full = snap.size >= ch.limitN;
    const now = Date.now();
    const msgs = [];
    for (const d of docs) {
      const m = d.data({ serverTimestamps: 'estimate' });
      const exp = m.expireAt?.toMillis?.();
      if (exp && exp < now) continue;
      const text = await decrypt(ch.cid, ch.other.uid, m, d.id);
      msgs.push({ id: d.id, mine: m.from === S.uid, text, ts: m.ts?.toMillis?.() ?? now, pending: d.metadata.hasPendingWrites });
    }
    if (S.chat !== ch) return;
    renderMessages(msgs);
    markRead(ch.cid);
  }, (e) => toast(friendlyError(e)));
}

function renderMessages(msgs) {
  const box = $('#msgs');
  if (!box) return;
  const ch = S.chat;
  const nodes = [];
  if (ch.full) nodes.push(h('button', { class: 'more', onclick: () => { ch.limitN += PAGE; ch.stick = false; watchMessages(); } }, 'Load older messages'));
  if (!msgs.length) nodes.push(h('div', { class: 'empty' }, '🔒 Messages are end-to-end encrypted.', h('br'), 'Say hi to ' + ch.other.username + '!'));
  for (const m of msgs) {
    nodes.push(h('div', { class: 'bubble ' + (m.mine ? 'me' : 'them') }, m.text, h('small', {}, fmtTime(m.ts) + (m.pending ? ' · ⏳' : ''))));
  }
  const prevBottom = box.scrollHeight - box.scrollTop;
  box.replaceChildren(...nodes);
  if (ch.stick) box.scrollTop = box.scrollHeight;
  else box.scrollTop = box.scrollHeight - prevBottom;
}

async function sendMessage(text) {
  const { cid, other, ttl } = S.chat;
  const key = await keyFor(other.uid);
  const { iv, ct } = await C.seal(key, text.slice(0, MAX_LEN), cid + '|' + S.uid);
  const msg = { from: S.uid, iv, ct, ts: serverTimestamp() };
  let expMs = null;
  if (ttl > 0) { expMs = Date.now() + ttl * 864e5; msg.expireAt = Timestamp.fromMillis(expMs); }
  const batch = writeBatch(db);
  batch.set(doc(collection(db, 'conversations', cid, 'messages')), msg);
  batch.set(doc(db, 'conversations', cid), { last: { from: S.uid, iv, ct, ts: serverTimestamp(), exp: expMs } }, { merge: true });
  S.chat.stick = true;
  await batch.commit();
}

function updateChatSub() {
  const el = $('#sub');
  if (!el || !S.chat) return;
  const t = TTL_OPTIONS.find(([d]) => d === S.chat.ttl)?.[1];
  el.textContent = '🔒 encrypted' + (S.chat.ttl ? ` · auto-delete ${t}` : '');
}

async function openChatSettings() {
  const ch = S.chat;
  const fp = h('div', { class: 'fp' }, '…');
  C.fingerprint(S.me.pub, ch.other.pub).then((t) => { fp.textContent = t; });
  const opts = h('div', { class: 'opts' });
  const drawOpts = () => opts.replaceChildren(...TTL_OPTIONS.map(([d, label]) =>
    h('button', { class: 'opt' + (ch.ttl === d ? ' on' : ''), onclick: async () => {
      try { await updateDoc(doc(db, 'conversations', ch.cid), { ttlDays: d }); ch.ttl = d; drawOpts(); updateChatSub(); toast(d ? `New messages will delete after ${label}.` : 'New messages will be kept.'); }
      catch (e) { toast(friendlyError(e)); }
    } }, label)));
  drawOpts();
  sheet('Chat settings',
    h('b', {}, 'Auto-delete messages'),
    opts,
    h('p', { class: 'note' }, 'Applies to new messages, for both of you. Deleting happens within about a day of expiry; expired messages are hidden right away.'),
    h('b', {}, 'Verify security code'),
    fp,
    h('p', { class: 'note' }, `Compare this code with ${ch.other.username} in person or on a call. If it matches on both phones, no one is eavesdropping.`));
}

function leaveChat() {
  const ch = S.chat;
  if (!ch) return;
  ch.unsub?.();
  S.chat = null;
  closeSheet();
  showList();
}
window.addEventListener('popstate', () => { if (S.chat) leaveChat(); else closeSheet(); });
