// =========================================================================
// طبقة البيانات السحابية لنظام «رصد» — نسخة مُحصّنة (Hardening)
// Firebase Realtime Database (REST) + تخزين محلي محدود جداً
// -------------------------------------------------------------------------
// قرار المصادقة (Auth): تشفير كلمات المرور محلياً بـ PBKDF2-SHA256
// (WebCrypto، 150000 دورة، ملح عشوائي لكل مستخدم) — لا تُخزَّن أي كلمة مرور
// قابلة للقراءة في قاعدة البيانات ولا في المتصفح. سبب الاختيار: الموقع
// ملفات ثابتة بلا سيرفر، وFirebase Auth يحتاج مفتاح مشروع من لوحة Firebase
// (غير متاح من الكود). التفاصيل والحدود في HARDENING-NOTES.md.
// =========================================================================

const FIREBASE_DB_ROOT = 'https://rased-school-default-rtdb.europe-west1.firebasedatabase.app/rasd_v2';
const FIREBASE_DB_URL = FIREBASE_DB_ROOT + '.json';
const LOCAL_CACHE_KEY = 'RASD_META_CACHE_V4';       // بيانات وصفية فقط — بلا أسرار
const SESSION_KEY = 'RASD_SESSION_V4';              // جلسة في sessionStorage
const PENDING_KEY = 'RASD_PENDING_OPS_V4';          // طابور الحفظ المعلّق (لا أسرار)
const PARENT_GUARD_KEY = 'RASD_PARENT_GUARD_V4';    // محاولات دخول أولياء الأمور
const PBKDF2_ITER = 150000;
const APP_TZ = 'Africa/Cairo';
const AUDIT_CAP = 2000;                             // سقف سجل العمليات داخل المستند

const AR_DIGITS = ['٠', '١', '٢', '٣', '٤', '٥', '٦', '٧', '٨', '٩'];
const toAr = x => x === null || x === undefined ? '' : String(x).replace(/\d/g, d => AR_DIGITS[d]);
const fmtDec = x => toAr((Math.round(x * 10) / 10).toFixed(1)).replace('.', '٫');

// --- التاريخ: يُحسب في كل عملية بتوقيت القاهرة (كان محسوباً مرة واحدة عند التحميل) ---
function ymd(d) {
  return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
}
function cairoNow() {
  try {
    const p = new Intl.DateTimeFormat('en-GB', {
      timeZone: APP_TZ, year: 'numeric', month: '2-digit', day: '2-digit',
      hour: '2-digit', minute: '2-digit', hour12: false
    }).formatToParts(new Date()).reduce((o, x) => (o[x.type] = x.value, o), {});
    return { y: +p.year, m: +p.month, d: +p.day, hh: +p.hour, mm: +p.minute };
  } catch (e) {
    const n = new Date();
    return { y: n.getFullYear(), m: n.getMonth() + 1, d: n.getDate(), hh: n.getHours(), mm: n.getMinutes() };
  }
}
const todayStr = () => { const c = cairoNow(); return c.y + '-' + String(c.m).padStart(2, '0') + '-' + String(c.d).padStart(2, '0'); };
const cairoHHMM = () => { const c = cairoNow(); return String(c.hh).padStart(2, '0') + ':' + String(c.mm).padStart(2, '0'); };
const addDays = (s, k) => {
  const d = new Date(s + 'T12:00:00');
  d.setDate(d.getDate() + k);
  return ymd(d);
};
const MONTHS_AR = ['يناير', 'فبراير', 'مارس', 'أبريل', 'مايو', 'يونيو', 'يوليو', 'أغسطس', 'سبتمبر', 'أكتوبر', 'نوفمبر', 'ديسمبر'];
const DAYS_AR = ['الأحد', 'الاثنين', 'الثلاثاء', 'الأربعاء', 'الخميس', 'الجمعة', 'السبت'];
const formatDateAr = s => {
  const d = new Date(s + 'T12:00:00');
  return DAYS_AR[d.getDay()] + ' ' + toAr(d.getDate()) + ' ' + MONTHS_AR[d.getMonth()] + ' ' + toAr(d.getFullYear());
};

// --- هروب كل قيمة تُدرَج في HTML (سد ثغرات XSS) ---
function escapeHtml(v) {
  return String(v === null || v === undefined ? '' : v).replace(/[&<>"']/g, ch => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]
  ));
}

// --- كلمات المرور: PBKDF2-SHA256 ---
const bytesToHex = buf => Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
function randomHex(n) {
  const a = new Uint8Array(n);
  (window.crypto || window.msCrypto).getRandomValues(a);
  return Array.from(a).map(b => b.toString(16).padStart(2, '0')).join('');
}
async function deriveHash(password, saltHex, iter) {
  const enc = new TextEncoder();
  const salt = new Uint8Array(saltHex.match(/.{2}/g).map(h => parseInt(h, 16)));
  const key = await window.crypto.subtle.importKey('raw', enc.encode(String(password)), 'PBKDF2', false, ['deriveBits']);
  const bits = await window.crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: iter || PBKDF2_ITER, hash: 'SHA-256' }, key, 256);
  return bytesToHex(bits);
}
async function makeCredential(password) {
  const pwSalt = randomHex(16);
  const pwHash = await deriveHash(password, pwSalt, PBKDF2_ITER);
  return { pwAlgo: 'pbkdf2-sha256', pwIter: PBKDF2_ITER, pwSalt, pwHash, pwUpdatedAt: Date.now() };
}
async function verifyCredential(user, password) {
  if (!user || !user.pwHash || !user.pwSalt) return false;
  const h = await deriveHash(password, user.pwSalt, user.pwIter || PBKDF2_ITER);
  return h === user.pwHash;
}

// --- الجلسة: في sessionStorage فقط، بلا كلمة مرور وبلا نسخة من البيانات ---
const Session = {
  save(s) { try { sessionStorage.setItem(SESSION_KEY, JSON.stringify(s)); } catch (e) {} },
  load() { try { return JSON.parse(sessionStorage.getItem(SESSION_KEY) || 'null'); } catch (e) { return null; } },
  clear() { try { sessionStorage.removeItem(SESSION_KEY); } catch (e) {} }
};

// =========================================================================
// مولّد البيانات التجريبية — لا يحتوي أي كلمة مرور صريحة (تُعيَّن لاحقاً بواسطة المسؤول)
// =========================================================================
function generateSeedDatabase() {
  const T = todayStr();
  let r = 11;
  const rand = () => (r = r * 16807 % 2147483647) / 2147483647;

  const db = {
    users: [
      { id: 1, login: 'mona.abdulrahman', role: 'teacher', name: 'أ. منى عبد الرحمن', active: true, subjId: 1, classIds: [1, 2, 3, 4], pwHash: null, pwSalt: null },
      { id: 2, login: 'wakeel.ahmed', role: 'agent', name: 'أ. أحمد الوكيل', active: true, pwHash: null, pwSalt: null },
      { id: 3, login: 'sami.abdelhakim', role: 'manager', name: 'أ. سامي عبد الحكيم', active: true, pwHash: null, pwSalt: null },
      { id: 4, login: 'hala.fathy', role: 'admin', name: 'م. هالة فتحي', active: true, pwHash: null, pwSalt: null }
    ],
    subj: [{ id: 1, name: 'رياضيات' }, { id: 2, name: 'اللغة العربية' }, { id: 3, name: 'العلوم' }],
    classes: [], students: [], enr: [], parents: [], ps: [], closed: {}, rec: [], periodRec: [],
    excuseReqs: [],
    notices: [{ id: 1, title: 'موعد اعتماد درجات الشهر الأول', body: 'يرجى من جميع السادة المعلمين استكمال رصد التقييم الأسبوعي والنشاط قبل نهاية يوم الخميس.', by: 'أ. سامي عبد الحكيم', date: T, ackBy: [] }],
    archives: [], ass: [],
    audit: [{ t: Date.now(), u: 'النظام', tb: 'تهيئة', f: 'النظام', o: '—', n: 'تهيئة قاعدة البيانات' }],
    issued: [], seq: 5000,
    types: [
      { id: 1, name: 'التقييم الأسبوعي', max: 10, per: 'أسبوعي' },
      { id: 2, name: 'المواظبة والسلوك', max: 10, per: 'شهري' },
      { id: 3, name: 'النشاط', max: 10, per: 'شهري' },
      { id: 4, name: 'الاختبارات', max: 20, per: 'نصف الترم' },
      { id: 5, name: 'أعمال السنة', max: 40, per: 'نهاية الترم' }
    ],
    wts: [{ t: 1, w: 20 }, { t: 2, w: 10 }, { t: 3, w: 10 }, { t: 4, w: 30 }, { t: 5, w: 30 }],
    grades: [{ min: 90, n: 'ممتاز' }, { min: 80, n: 'جيد جداً' }, { min: 65, n: 'جيد' }, { min: 50, n: 'مقبول' }, { min: 0, n: 'ضعيف' }],
    rules: { abs: 2, late: 1 },
    set: { excExcl: false, limit: 15, termStart: addDays(T, -59), schoolName: 'مدرسة النور الإعدادية', academicYear: '٢٠٢٦ / ٢٠٢٧', timeLockEnabled: false, lockStart: '07:00', lockEnd: '15:00' },
    days: [],
    tpl: [
      { id: 1, type: 'g', name: 'نموذج المدرسة الرسمي', ver: 1, weeks: 3, rows: 0, pr: 30, head: 'مدرسة النور الإعدادية — إدارة غياب الطلاب ودرجاتهم «رصد»', foot: 'توقيع المعلم|اعتماد الوكيل|مدير المدرسة' },
      { id: 2, type: 'a', name: 'سجل غياب ثلاثة أسابيع', ver: 1, weeks: 3, rows: 0, pr: 30, head: 'مدرسة النور الإعدادية — سجل رصد الغياب', foot: 'المعلم|موجه المادة|مدير المدرسة' }
    ],
    rev: 1
  };

  for (let i = 180; i >= 0; i--) {
    const d = addDays(T, -i);
    if (new Date(d + 'T12:00:00').getDay() !== 5) db.days.push({ date: d });
  }

  const fn = ['أحمد', 'مريم', 'يوسف', 'سلمى', 'كريم', 'نور الدين', 'هبة الله', 'عمر', 'ليلى', 'ياسين', 'فاطمة', 'مصطفى', 'آية', 'محمود', 'سارة', 'إبراهيم', 'دينا', 'خالد', 'رنا', 'طارق'];
  const ln = ['سامي محمود', 'عبد الله حسن', 'طارق فؤاد', 'إبراهيم عادل', 'مصطفى رشدي', 'عمرو سعيد', 'شريف كامل', 'أيمن صابر', 'حسام النجار', 'وائل منصور'];
  ['1/2', '2/2', '3/2', '4/2'].forEach((c, i) => db.classes.push({ id: i + 1, name: c, grade: 'الصف الثاني الإعدادي', coord: 'أ. هدى الشريف' }));

  const sz = [10, 10, 30, 10];
  const base = [2000, 3000, 1000, 4000];
  let k = 0;
  sz.forEach((m, ci) => {
    for (let i = 0; i < m; i++, k++) {
      const id = k + 1;
      const nm = fn[k % 20] + ' ' + ln[(k * 7 + Math.floor(k / 20)) % 10];
      db.students.push({ id, name: nm, dob: (2012 + k % 2) + '-' + String(1 + k % 12).padStart(2, '0') + '-' + String(1 + k % 27).padStart(2, '0'), st: 'نشط', chronic: k % 9 === 4 });
      db.enr.push({ sid: id, cid: ci + 1, seat: base[ci] + 23 + i });
      db.parents.push({ id, name: 'ولي أمر ' + nm.split(' ').slice(-1)[0], phone: '010000' + (1000 + k), code: String(472930 + k) });
      db.ps.push({ pid: id, sid: id, main: true });
    }
  });

  db.students.forEach(s => {
    const c = db.enr.find(e => e.sid === s.id).cid;
    db.days.forEach(d => {
      if (d.date === T && c === 3) return;
      const p = s.chronic ? 0.2 : 0.04;
      const x = rand();
      const st = x < p ? (rand() < 0.3 ? 'بعذر' : 'غائب') : x < p + 0.03 ? 'متأخر' : null;
      if (st) db.rec.push({ id: ++db.seq, sid: s.id, uid: 1, date: d.date, st, reason: st === 'بعذر' ? 'عذر طبي' : (rand() < 0.4 ? 'مرض' : ''), note: '' });
    });
    const a = Math.max(0.4, 0.55 + rand() * 0.45 - (s.chronic ? 0.15 : 0));
    const sc = (t, mx) => Math.round(mx * Math.min(1, Math.max(0, a + (rand() - 0.5) * 0.25)));
    [1, 2, 3].forEach(subjId => {
      const shift = subjId === 1 ? 0 : (subjId === 2 ? 1 : -1);
      [1, 2, 3].forEach(w => db.ass.push({ sid: s.id, subjId, t: 1, wk: w, sc: Math.min(10, Math.max(0, sc(1, 10) + shift)), date: addDays(T, -7 * (4 - w)) }));
      db.ass.push(
        { sid: s.id, subjId, t: 3, wk: 1, sc: Math.min(10, Math.max(0, sc(3, 10) + shift)), date: addDays(T, -9) },
        { sid: s.id, subjId, t: 4, wk: 1, sc: Math.min(20, Math.max(0, sc(4, 20) + shift)), date: addDays(T, -14) },
        { sid: s.id, subjId, t: 5, wk: 1, sc: Math.min(40, Math.max(0, sc(5, 40) + shift * 2)), date: addDays(T, -5) }
      );
    });
  });

  db.classes.forEach(c => db.days.forEach(d => {
    if (!(d.date === T && c.id === 3)) db.closed[c.id + '_' + d.date] = true;
  }));
  return db;
}

function generateCleanSchoolDatabase(schoolName, academicYear) {
  const db = generateSeedDatabase();
  db.set.schoolName = schoolName || 'مدرستي';
  db.set.academicYear = academicYear || '٢٠٢٦ / ٢٠٢٧';
  db.students = []; db.enr = []; db.parents = []; db.ps = []; db.rec = []; db.periodRec = [];
  db.excuseReqs = []; db.ass = []; db.closed = {}; db.issued = [];
  db.tpl.forEach(t => { t.head = db.set.schoolName + ' — ' + (t.type === 'g' ? 'إدارة غياب الطلاب ودرجاتهم «رصد»' : 'سجل رصد الغياب'); });
  db.audit = [{ t: Date.now(), u: 'مسؤول النظام', tb: 'تهيئة فعلية', f: 'قاعدة البيانات', o: '—', n: 'بدء تشغيل نظيف لـ ' + db.set.schoolName }];
  return db;
}

// هيكل فارغ يُستخدم عندما تكون السحابة خالية: أول تحميل للقراءة فقط ولا يكتب شيئاً
function emptyDatabase() {
  const db = generateSeedDatabase();
  db.users = []; db.students = []; db.enr = []; db.parents = []; db.ps = []; db.rec = []; db.periodRec = [];
  db.excuseReqs = []; db.ass = []; db.closed = {}; db.issued = []; db.audit = []; db.notices = [];
  db.archives = []; db.classes = []; db.days = [];
  return db;
}

// =========================================================================
// حالة البيانات في الذاكرة + ذاكرة وصفية محدودة (بلا أسرار وبلا نسخة كاملة)
// =========================================================================
let DB = null;
let DB_SHADOW = null;
let DB_LOADED = false;
let DB_READ_ONLY = false;
let SAVE_TIMER = null;
let SYNC_STATE = 'loading';
let SYNC_NOTE = '';
let RETRY_COUNT = 0;
let RETRY_AT = 0;
let LAST_ERROR = '';

const COLLECTIONS = ['users', 'subj', 'classes', 'students', 'enr', 'parents', 'ps', 'rec', 'periodRec',
  'excuseReqs', 'notices', 'archives', 'ass', 'audit', 'auditArchive', 'issued', 'types', 'wts', 'grades', 'days', 'tpl'];
const OBJECT_NODES = ['closed', 'set', 'rules'];
const META_FIELDS = ['set', 'subj', 'classes', 'types', 'wts', 'grades', 'rules', 'days', 'tpl'];

function cacheMetadata() {
  if (!DB) return;
  try {
    const meta = { v: 4, ts: Date.now() };
    META_FIELDS.forEach(k => { if (DB[k] !== undefined) meta[k] = DB[k]; });
    localStorage.setItem(LOCAL_CACHE_KEY, JSON.stringify(meta));
  } catch (e) {}
}
function readMetadataCache() {
  try { return JSON.parse(localStorage.getItem(LOCAL_CACHE_KEY) || 'null'); } catch (e) { return null; }
}
function purgeLegacyCaches() {
  ['RASD_CLOUD_CACHE_V3', 'RASD_CLOUD_CACHE_V2', 'RASD_CLOUD_CACHE'].forEach(k => {
    try { localStorage.removeItem(k); } catch (e) {}
  });
  try {
    Object.keys(localStorage).filter(k => k.startsWith('RASD_') && k !== LOCAL_CACHE_KEY && k !== PENDING_KEY && k !== PARENT_GUARD_KEY)
      .forEach(k => localStorage.removeItem(k));
  } catch (e) {}
}

function setSyncStatus(state, text) {
  SYNC_STATE = state;
  if (text) SYNC_NOTE = text;
  if (typeof renderSyncBanner === 'function') renderSyncBanner();
  const el = document.getElementById('cloud-sync-badge');
  if (el) {
    const cls = { ok: 'sync-ok', loading: 'sync-loading', saving: 'sync-loading', retrying: 'sync-offline', offline: 'sync-offline', conflict: 'sync-offline' }[state] || 'sync-loading';
    const label = {
      ok: '🟢 متزامن مع السحابة', loading: '⏳ جارٍ الاتصال بالسحابة', saving: '⏳ جارٍ الحفظ في السحابة',
      retrying: '⚠️ لم يُحفظ — جارٍ إعادة المحاولة', offline: '⚠️ غير متصل — الحفظ مؤجل', conflict: '⛔ تعارض — حدّث البيانات'
    }[state] || '⏳';
    el.className = 'sync-badge ' + cls;
    el.textContent = label;
  }
}

function normalizeCloud(raw) {
  const db = {};
  const asArr = v => (v === null || v === undefined) ? [] : (Array.isArray(v) ? v : Object.values(v));
  COLLECTIONS.forEach(k => { db[k] = asArr(raw[k]); });
  db.users = db.users.map(u => Object.assign({}, u, { classIds: u.classIds ? asArr(u.classIds).map(Number) : [] }));
  db.notices = db.notices.map(n => Object.assign({}, n, { ackBy: n.ackBy ? asArr(n.ackBy) : [] }));
  db.closed = raw.closed && typeof raw.closed === 'object' ? Object.assign({}, raw.closed) : {};
  db.set = raw.set && typeof raw.set === 'object' ? Object.assign({}, raw.set) : generateSeedDatabase().set;
  db.rules = raw.rules && typeof raw.rules === 'object' ? Object.assign({}, raw.rules) : { abs: 2, late: 1 };
  db.seq = Number(raw.seq) || 5000;
  db.rev = Number(raw.rev) || 0;
  return db;
}

function cloneDB(d) {
  try { return JSON.parse(JSON.stringify(d)); } catch (e) { return null; }
}

async function fetchCloud() {
  const res = await fetch(FIREBASE_DB_URL + '?ts=' + Date.now(), { cache: 'no-store' });
  if (!res.ok) throw new Error('HTTP ' + res.status);
  return await res.json();
}

async function initCloudDB() {
  purgeLegacyCaches();
  const meta = readMetadataCache();
  if (meta && meta.set) {
    const base = emptyDatabase();
    META_FIELDS.forEach(k => { if (meta[k] !== undefined) base[k] = meta[k]; });
    DB = base;
  }
  try {
    setSyncStatus('loading', '⏳ جارٍ جلب البيانات من السحابة...');
    const raw = await fetchCloud();
    if (!raw || !raw.users) {
      DB = DB || emptyDatabase();
      DB_READ_ONLY = true;
      DB_LOADED = true;
      setSyncStatus('offline', '⚠️ قاعدة البيانات فارغة — التهيئة تحتاج إجراءً صريحاً');
      consumeSeatFromHash();
      if (typeof onDatabaseReady === 'function') onDatabaseReady();
      return;
    }
    DB = normalizeCloud(raw);
    DB_SHADOW = cloneDB(DB);
    DB_LOADED = true;
    DB_READ_ONLY = false;
    cacheMetadata();
    setSyncStatus('ok', '🟢 متصل بالسحابة');
    if (pendingCount() > 0) commitPending(); // تغييرات بقيت من جلسة سابقة
    consumeSeatFromHash();
    if (typeof onDatabaseReady === 'function') onDatabaseReady();
  } catch (err) {
    LAST_ERROR = String((err && err.message) || err);
    DB = DB || emptyDatabase();
    DB_READ_ONLY = true;
    DB_LOADED = false;
    setSyncStatus('offline', '⚠️ تعذر الوصول للسحابة — شاشة غير متصلة');
    if (typeof onDatabaseReady === 'function') onDatabaseReady();
  }
}

// رقم الجلوس قد يصل من بطاقة QR بصيغة #seat=1234 — يُقرأ مرة واحدة ثم يُزال من شريط العنوان
function consumeSeatFromHash() {
  try {
    const m = String(location.hash || '').match(/seat=([0-9]{4})/);
    if (!m) return;
    if (typeof switchLoginTab === 'function') switchLoginTab('parent');
    const el = document.getElementById('parent-seat');
    if (el) el.value = m[1];
    history.replaceState(null, '', location.pathname + location.search);
  } catch (e) {}
}

async function pullLatestFromCloud() {
  if (pendingCount() > 0) {
    setSyncStatus('retrying', '⚠️ توجد تغييرات غير محفوظة — أعد المحاولة أولاً');
    return;
  }
  DB_LOADED = false;
  await initCloudDB();
  if (typeof renderApp === 'function') renderApp();
}

// =========================================================================
// حماية بوابة ولي الأمر: 5 محاولات ثم قفل 60 ثانية لكل رقم جلوس
// =========================================================================
const ParentGuard = {
  read() { try { return JSON.parse(localStorage.getItem(PARENT_GUARD_KEY) || '{}'); } catch (e) { return {}; } },
  write(o) { try { localStorage.setItem(PARENT_GUARD_KEY, JSON.stringify(o)); } catch (e) {} },
  blocked(seat) {
    const g = this.read()[seat];
    if (!g || !g.lockedUntil) return 0;
    const left = g.lockedUntil - Date.now();
    return left > 0 ? Math.ceil(left / 1000) : 0;
  },
  fail(seat) {
    const all = this.read();
    const now = Date.now();
    const g = all[seat] && (now - (all[seat].firstAt || 0) < 60000) ? all[seat] : { n: 0, firstAt: now };
    g.n = (g.n || 0) + 1;
    if (g.n >= 5) { g.lockedUntil = now + 60000; g.n = 0; g.firstAt = now; }
    all[seat] = g;
    this.write(all);
    return this.blocked(seat);
  },
  reset(seat) { const all = this.read(); delete all[seat]; this.write(all); }
};

// =========================================================================
// طبقة الصلاحيات: كل كتابة تُفحص قبل إرسالها (وليس في الواجهة فقط)
// =========================================================================
function currentRole() {
  if (typeof P !== 'undefined' && P) return 'parent';
  if (typeof U !== 'undefined' && U) return U.role;
  return null;
}
function teacherOwnsStudent(sid) {
  if (!U || U.role !== 'teacher') return false;
  const en = (DB.enr || []).find(e => e.sid == sid);
  if (!en) return false;
  const list = Array.isArray(U.classIds) && U.classIds.length ? U.classIds.map(Number) : (DB.classes || []).map(c => Number(c.id));
  return list.includes(Number(en.cid));
}
function canWritePath(path, value) {
  const role = currentRole();
  const head = String(path).split('/')[0];
  if (!role) return 'لا توجد جلسة دخول — لا يمكن الحفظ';
  if (role === 'parent') {
    if (head === 'excuseReqs') return null;
    return 'بوابة ولي الأمر للاطلاع فقط — لا يمكن تعديل بيانات المدرسة';
  }
  if (['users', 'classes', 'subj', 'parents', 'ps', 'archives', 'tpl', 'days'].includes(head)) {
    return role === 'admin' ? null : 'هذا التعديل من صلاحية مسؤول النظام فقط';
  }
  if (['set', 'wts', 'grades', 'rules', 'types'].includes(head)) {
    return (role === 'admin' || role === 'agent') ? null : 'هذا التعديل من صلاحية الوكيل أو مسؤول النظام';
  }
  if (head === 'notices') return (role === 'manager' || role === 'admin') ? null : 'التعميمات من صلاحية المدير فقط';
  if (head === 'ass') {
    if (role === 'admin') return null;
    if (role !== 'teacher') return 'رصد الدرجات من صلاحية معلم المادة';
    if (value && value.subjId != null && Number(value.subjId) !== Number(U.subjId || 1)) return 'لا يمكنك رصد درجات مادة أخرى';
    if (value && value.sid != null && !teacherOwnsStudent(value.sid)) return 'لا يمكنك رصد درجات طالب خارج فصولك';
    return null;
  }
  if (['rec', 'periodRec', 'closed'].includes(head)) {
    if (role === 'admin' || role === 'agent' || role === 'manager') return null;
    if (role === 'teacher') {
      if (value && value.sid != null) return teacherOwnsStudent(value.sid) ? null : 'هذا الطالب خارج الفصول المسندة إليك';
      return null;
    }
    return 'الرصد من صلاحية المعلم';
  }
  if (head === 'excuseReqs') return (role === 'agent' || role === 'admin') ? null : 'اعتماد الأعذار من صلاحية الوكيل';
  return null; // audit / seq / rev
}

// =========================================================================
// حساب الفروق: كائن مسطّح path → قيمة (undefined = حذف)
// =========================================================================
function diffCollection(baseArr, nextArr, keyPrefix, out) {
  const base = baseArr || [], next = nextArr || [];
  let changed = 0;
  const max = Math.max(base.length, next.length);
  for (let i = 0; i < max; i++) {
    const a = base[i], b = next[i];
    if (b === undefined) { out[keyPrefix + '/' + i] = null; changed++; continue; }
    if (JSON.stringify(a) !== JSON.stringify(b)) { out[keyPrefix + '/' + i] = b; changed++; }
  }
  return changed;
}
function diffToOps(base, next) {
  const ops = {};
  COLLECTIONS.forEach(k => {
    const n = diffCollection(base[k], next[k], k, ops);
    if (n > 900) { // انزياح كبير (حذف/إعادة ترتيب): كتابة هذا الفرع وحده بدل آلاف المسارات
      Object.keys(ops).filter(p => p.startsWith(k + '/')).forEach(p => delete ops[p]);
      ops[k] = next[k];
    }
  });
  OBJECT_NODES.forEach(k => {
    const a = base[k] || {}, b = next[k] || {};
    Object.keys(b).forEach(kk => { if (JSON.stringify(a[kk]) !== JSON.stringify(b[kk])) ops[k + '/' + kk] = b[kk]; });
    Object.keys(a).forEach(kk => { if (!(kk in b)) ops[k + '/' + kk] = null; });
  });
  ['seq', 'rev'].forEach(k => { if (base[k] !== next[k]) ops[k] = next[k]; });
  return ops;
}

// =========================================================================
// طابور الحفظ: مسارات محددة فقط + كشف تعارض + إعادة محاولة بتراجع تدريجي
// =========================================================================
// مسارات موثوقة استثناءً: كتابة اعتماد المستخدم لنفسه بعد إثبات كلمة المرور الحالية فقط
const TRUSTED_PATHS = new Set();
function loadPending() {
  try { return JSON.parse(localStorage.getItem(PENDING_KEY) || '{}'); } catch (e) { return {}; }
}
function savePending(o) {
  try {
    if (Object.keys(o).length) localStorage.setItem(PENDING_KEY, JSON.stringify(o));
    else localStorage.removeItem(PENDING_KEY);
  } catch (e) {}
}
function pendingCount() { return Object.keys(loadPending()).length; }
function enqueueOps(ops) {
  const pending = loadPending();
  Object.keys(ops).forEach(p => { pending[p] = ops[p]; });
  savePending(pending);
  return Object.keys(pending).length;
}

async function commitPending() {
  const pending = loadPending();
  const paths = Object.keys(pending);
  if (!paths.length) { setSyncStatus('ok', '🟢 متزامن مع السحابة'); return true; }
  if (DB_READ_ONLY) {
    setSyncStatus('offline', '⚠️ الحفظ معطّل: قاعدة البيانات غير متاحة');
    return false;
  }

  // فحص الصلاحيات قبل أي إرسال: تُرفض المسارات غير المصرّح بها وحدها
  const denied = [];
  for (const p of paths) {
    if (TRUSTED_PATHS.has(p)) continue;
    const err = canWritePath(p, pending[p]);
    if (err) { denied.push(p); delete pending[p]; }
  }
  if (denied.length) {
    savePending(pending);
    const msg = 'رفُض حفظ ' + denied.length + ' تغييراً: ' + (canWritePath(denied[0], null) || 'غير مصرّح');
    setSyncStatus('offline', '⛔ ' + msg);
    if (typeof state !== 'undefined' && state) state.err = msg;
    if (!Object.keys(pending).length) return false;
  }

  setSyncStatus('saving', '⏳ جارٍ الحفظ في السحابة...');
  try {
    // ETag على الجذر: أي تغيير من مستخدم آخر يُرفض الحفظ بدل أن يُطمس
    const head = await fetch(FIREBASE_DB_URL + '?shallow=true&ts=' + Date.now(), {
      headers: { 'X-Firebase-ETag': 'true' }, cache: 'no-store'
    });
    if (!head.ok) throw new Error('HTTP ' + head.status);
    const etag = head.headers.get('ETag');

    const payload = Object.assign({}, pending);
    payload.rev = Number((DB && DB.rev) || 0) + 1;

    const res = await fetch(FIREBASE_DB_URL, {
      method: 'PATCH',
      headers: Object.assign({ 'Content-Type': 'application/json' }, etag ? { 'if-match': etag } : {}),
      body: JSON.stringify(payload)
    });
    if (res.status === 412) {
      // تعارض: بيانات السحابة تغيّرت أثناء عملك
      setSyncStatus('conflict', '⛔ تعارض: بيانات السحابة تغيّرت — حدّث من السحابة قبل الحفظ');
      if (typeof state !== 'undefined' && state) state.err = 'تعارض: تم تعديل نفس البيانات من جهاز آخر. اضغط «تحديث من السحابة» ثم أعد المحاولة.';
      if (typeof renderApp === 'function' && typeof U !== 'undefined' && (U || P)) renderApp();
      return false;
    }
    if (!res.ok) throw new Error('HTTP ' + res.status);

    if (DB) { DB.rev = payload.rev; }
    TRUSTED_PATHS.clear();
    savePending({});
    DB_SHADOW = cloneDB(DB);
    RETRY_COUNT = 0;
    setSyncStatus('ok', '🟢 متزامن مع السحابة');
    if (typeof state !== 'undefined' && state && state.err && state.err.indexOf('تعارض') === 0) state.err = '';
    if (typeof renderSyncBanner === 'function') renderSyncBanner();
    return true;
  } catch (err) {
    LAST_ERROR = String((err && err.message) || err);
    RETRY_COUNT++;
    const wait = Math.min(60000, 2000 * Math.pow(2, Math.min(RETRY_COUNT, 5)));
    RETRY_AT = Date.now() + wait;
    setSyncStatus('retrying', '⚠️ لم يُحفظ — جارٍ إعادة المحاولة (' + RETRY_COUNT + ')');
    setTimeout(() => { commitPending(); }, wait);
    return false;
  }
}

function scheduleFlush(immediate) {
  clearTimeout(SAVE_TIMER);
  if (immediate) { commitPending(); return; }
  SAVE_TIMER = setTimeout(() => { commitPending(); }, 400);
}

// الحفظ: يحسب ما تغيّر فقط مقابل آخر حالة متزامنة، ولا يرسل المستند كاملاً أبداً
function saveDB(immediateCloud) {
  if (!DB) return;
  if (!DB_LOADED || DB_READ_ONLY) {
    setSyncStatus('offline', '⚠️ الحفظ معطّل: البيانات لم تُقرأ من السحابة بعد');
    return;
  }
  const base = DB_SHADOW || {};
  const ops = diffToOps(base, DB);
  if (!Object.keys(ops).length) { setSyncStatus('ok', '🟢 لا تغييرات للحفظ'); return; }
  enqueueOps(ops);
  DB_SHADOW = cloneDB(DB);
  cacheMetadata();
  setSyncStatus('saving', '⏳ جارٍ الحفظ في السحابة...');
  if (typeof renderSyncBanner === 'function') renderSyncBanner();
  scheduleFlush(immediateCloud);
}

// =========================================================================
// المصادقة: لا كلمات مرور صريحة، وترحيل تلقائي آمن عند أول دخول ناجح
// =========================================================================
const Auth = {
  findUser(login) {
    const l = String(login || '').trim().toLowerCase();
    return (DB.users || []).find(u => String(u.login || '').toLowerCase() === l);
  },

  // كتابة مقصورة على حقول اعتماد المستخدم نفسه (بعد إثبات كلمة المرور الحالية)
  async writeOwnCredential(user, cred) {
    const idx = (DB.users || []).findIndex(u => u.id == user.id);
    if (idx < 0) return;
    Object.assign(DB.users[idx], cred);
    delete DB.users[idx].pw;
    const ops = {};
    ops['users/' + idx + '/pwAlgo'] = cred.pwAlgo;
    ops['users/' + idx + '/pwIter'] = cred.pwIter;
    ops['users/' + idx + '/pwSalt'] = cred.pwSalt;
    ops['users/' + idx + '/pwHash'] = cred.pwHash;
    ops['users/' + idx + '/pwUpdatedAt'] = cred.pwUpdatedAt;
    ops['users/' + idx + '/pw'] = null;
    Object.keys(ops).forEach(k => TRUSTED_PATHS.add(k));
    enqueueOps(ops);
    DB_SHADOW = cloneDB(DB);
    scheduleFlush(true);
  },

  async login(login, password) {
    const user = this.findUser(login);
    if (!user) return { ok: false, error: 'اسم الدخول أو كلمة المرور غير صحيحة — راجع مسؤول النظام' };
    if (user.active === false) return { ok: false, error: 'هذا الحساب موقوف حالياً — راجع مسؤول النظام' };

    if (user.pwHash && user.pwSalt) {
      const ok = await verifyCredential(user, password);
      if (!ok) return { ok: false, error: 'اسم الدخول أو كلمة المرور غير صحيحة — راجع مسؤول النظام' };
      return { ok: true, user };
    }
    // ترحيل: حساب قديم بكلمة مرور صريحة → تُشفَّر وتُحذف الصريحة فوراً
    if (typeof user.pw === 'string' && user.pw.length) {
      if (user.pw !== password) return { ok: false, error: 'اسم الدخول أو كلمة المرور غير صحيحة — راجع مسؤول النظام' };
      const cred = await makeCredential(password);
      await this.writeOwnCredential(user, cred);
      return { ok: true, user, migrated: true };
    }
    return { ok: false, error: 'لم تُعيَّن كلمة مرور لهذا الحساب بعد — يحددها مسؤول النظام' };
  },

  async setPassword(userId, newPassword) {
    const user = (DB.users || []).find(u => u.id == userId);
    if (!user) return { ok: false, error: 'المستخدم غير موجود' };
    if (!newPassword || String(newPassword).length < 8) return { ok: false, error: 'كلمة المرور يجب أن تكون ٨ أحرف على الأقل' };
    const cred = await makeCredential(newPassword);
    Object.assign(user, cred);
    delete user.pw;
    return { ok: true };
  },

  tempPassword() {
    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    let out = '';
    for (let i = 0; i < 10; i++) out += chars[Math.floor(Math.random() * chars.length)];
    return out;
  },

  // ترحيل شامل (إجراء صريح من مسؤول النظام — لا يُنفَّذ تلقائياً)
  async migrateAllPlaintext() {
    const report = [];
    for (const u of (DB.users || [])) {
      if (typeof u.pw === 'string' && u.pw.length && !u.pwHash) {
        Object.assign(u, await makeCredential(u.pw));
        delete u.pw;
        report.push(u.login);
      } else if (u.pw !== undefined) {
        delete u.pw;
      }
    }
    return report;
  },

  plaintextCount() {
    return (DB.users || []).filter(u => typeof u.pw === 'string' && u.pw.length).length;
  }
};

// التخلي عن التغييرات المعلّقة وإعادة التحميل من السحابة (بعد تعارض)
async function discardPendingAndReload() {
  savePending({});
  RETRY_COUNT = 0;
  await initCloudDB();
  if (typeof state !== 'undefined' && state) { state.err = ''; state.msg = 'تم تحديث البيانات من السحابة وتجاهل التغييرات غير المحفوظة'; }
  if (typeof renderApp === 'function' && typeof U !== 'undefined' && (U || P)) renderApp();
}

// تهيئة سحابة فارغة: إجراء صريح من مسؤول النظام فقط (لا كتابة تلقائية عند التحميل)
async function seedCloudExplicit(kind, keepUserId) {
  const role = currentRole();
  if (role !== 'admin') return { ok: false, error: 'التهيئة من صلاحية مسؤول النظام فقط' };
  const keep = (DB.users || []).find(u => u.id == keepUserId);
  const fresh = kind === 'clean' ? generateCleanSchoolDatabase(DB.set.schoolName, DB.set.academicYear) : generateSeedDatabase();
  if (keep) {
    const idx = fresh.users.findIndex(u => u.login === keep.login);
    const cred = { pwAlgo: keep.pwAlgo, pwIter: keep.pwIter, pwSalt: keep.pwSalt, pwHash: keep.pwHash, pwUpdatedAt: keep.pwUpdatedAt };
    if (idx >= 0) Object.assign(fresh.users[idx], cred); else fresh.users.push(Object.assign({}, keep));
  }
  fresh.rev = Number((DB.rev || 0) + 1);
  const ops = {};
  COLLECTIONS.forEach(k => { ops[k] = fresh[k]; });
  OBJECT_NODES.forEach(k => { ops[k] = fresh[k]; });
  ops.seq = fresh.seq;
  ops.rev = fresh.rev;
  DB = fresh;
  enqueueOps(ops);
  DB_SHADOW = cloneDB(DB);
  const ok = await commitPending();
  return { ok, error: ok ? null : (LAST_ERROR || 'فشل الحفظ') };
}
