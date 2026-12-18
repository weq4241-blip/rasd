// =========================================================================
// طبقة البيانات السحابية الآمنة لنظام «رصد»
// تعتمد على Firebase Auth + كتابة المسارات الجزئية بمفاتيح السجلات + تجديد التوكن + طابور آمن
// =========================================================================

const FIREBASE_BASE_URL = "https://rased-school-default-rtdb.europe-west1.firebasedatabase.app/rasd_v2";
const FIREBASE_DB_URL = `${FIREBASE_BASE_URL}.json`;

// مفتاح Web API الخاص بمشروع Firebase لتفعيل Firebase Auth REST API
const FIREBASE_WEB_API_KEY = "AIzaSyBZTOwgX7Wqk_fzp4HwOYbCShxWJSfKLCc";
const STAFF_EMAIL_DOMAIN = "rasd.school.local";

// تخزين مصغّر جداً في localStorage لا يحتوي على أي بيانات طلاب أو كلمات مرور
const OFFLINE_META_KEY = "RASD_OFFLINE_META_V4";
const PARENT_LOCK_KEY = "RASD_PARENT_ATTEMPTS_V4";
const MAX_AUDIT_ENTRIES = 120;

const AR_DIGITS = ['٠', '١', '٢', '٣', '٤', '٥', '٦', '٧', '٨', '٩'];
const toAr = x => x === null || x === undefined ? '' : String(x).replace(/\d/g, d => AR_DIGITS[d]);
// الفاصلة العشرية: نقطة ASCII عادية (.) وليس الحرف ٫ (U+066B)
// السبب: خط Tajawal لا يحتوي جليف U+066B فيختفي الحرف ويظهر «٨٤٣» بدل «٨٤.٣»
const fmtDec = x => {
  const n = Number(x);
  if (!isFinite(n)) return '—';
  return toAr((Math.round(n * 10) / 10).toFixed(1));
};

// فرض التوقيت الزمني للقاهرة (Africa/Cairo) وحساب التاريخ ديناميكياً عند كل عملية
function getCairoDateString(dateObj = new Date()) {
  const parts = new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Africa/Cairo',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit'
  }).formatToParts(dateObj);
  const map = {};
  parts.forEach(p => { map[p.type] = p.value; });
  return `${map.year}-${map.month}-${map.day}`;
}

function getCairoTimeHHMM(dateObj = new Date()) {
  const parts = new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Africa/Cairo',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false
  }).formatToParts(dateObj);
  const map = {};
  parts.forEach(p => { map[p.type] = p.value; });
  return `${map.hour}:${map.minute}`;
}

// دالة ديناميكية تعيد تاريخ اليوم بتوقيت القاهرة في لحظة استدعائها
const getToday = () => getCairoDateString(new Date());

const ymd = d => getCairoDateString(d);
const addDays = (s, k) => {
  const d = new Date(s + 'T12:00:00+02:00');
  d.setDate(d.getDate() + k);
  return getCairoDateString(d);
};

const MONTHS_AR = ['يناير', 'فبراير', 'مارس', 'أبريل', 'مايو', 'يونيو', 'يوليو', 'أغسطس', 'سبتمبر', 'أكتوبر', 'نوفمبر', 'ديسمبر'];
const DAYS_AR = ['الأحد', 'الاثنين', 'الثلاثاء', 'الأربعاء', 'الخميس', 'الجمعة', 'السبت'];
const formatDateAr = s => {
  if (!s) return '—';
  const d = new Date(s + 'T12:00:00+02:00');
  return DAYS_AR[d.getDay()] + ' ' + toAr(d.getDate()) + ' ' + MONTHS_AR[d.getMonth()] + ' ' + toAr(d.getFullYear());
};

// تجزئة SHA-256 مع Salt عبر WebCrypto
async function hashSecretWithSalt(secret, salt) {
  const enc = new TextEncoder();
  const data = enc.encode(`${salt}:${secret}`);
  const buf = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}

function generateSalt() {
  const arr = new Uint8Array(12);
  crypto.getRandomValues(arr);
  return Array.from(arr).map(b => b.toString(16).padStart(2, '0')).join('');
}

// حالة جلسة المصادقة في الذاكرة فقط (تشمل refreshToken لتجديد الجلسة قبل انتهاء الساعة)
let AUTH_SESSION = {
  idToken: null,
  refreshToken: null,
  uid: null,
  email: null,
  expiresAt: 0,
  isAnonymous: false
};

let lastSaveErrorReason = '';
let isReadOnlyOffline = false;

function getAuthQuery() {
  return AUTH_SESSION.idToken ? `?auth=${encodeURIComponent(AUTH_SESSION.idToken)}` : '';
}

function staffLoginToEmail(login) {
  const clean = login.trim().toLowerCase();
  return clean.includes('@') ? clean : `${clean}@${STAFF_EMAIL_DOMAIN}`;
}

// مفتاح آمن لاسم الدخول (نقطة/رموز محجوزة في مسارات Firebase)
function staffLoginKey(login) {
  return String(login || '').trim().toLowerCase().replace(/@.*$/, '').replace(/[.#$\[\]\/]/g, '_');
}

// بريد الدخول الفعلي: بعد إعادة تعيين كلمة المرور تنتقل الهوية إلى بريد نسخة (login.rN)
// قراءة loginAuth من القاعدة تحتاج مصادقة، فطلبها قبل الدخول كان يرجع 401 في الكونسول.
// الحل: نجرب البريد الأساسي أولاً، ولا نقرأ loginAuth إلا لو رفض Firebase البريد الأساسي،
// ثم نخزّن البريد المحلول محلياً حتى لا يتكرر الطلب على نفس الجهاز.
const LOGIN_ALIAS_KEY = 'RASD_LOGIN_ALIAS_V1';
function getCachedLoginAlias(login) {
  try {
    const map = JSON.parse(localStorage.getItem(LOGIN_ALIAS_KEY) || '{}');
    const v = map[staffLoginKey(login)];
    return (typeof v === 'string' && v.includes('@')) ? v : null;
  } catch (e) { return null; }
}
function setCachedLoginAlias(login, email) {
  try {
    const map = JSON.parse(localStorage.getItem(LOGIN_ALIAS_KEY) || '{}');
    map[staffLoginKey(login)] = email;
    localStorage.setItem(LOGIN_ALIAS_KEY, JSON.stringify(map));
  } catch (e) {}
}

async function resolveStaffEmail(login) {
  const raw = String(login || '').trim();
  if (raw.includes('@')) return staffLoginToEmail(raw);
  const base = staffLoginToEmail(raw);
  try {
    const res = await fetch(`${FIREBASE_BASE_URL}/loginAuth/${encodeURIComponent(staffLoginKey(raw))}.json`);
    if (res.ok) {
      const v = await res.json();
      if (typeof v === 'string' && v.includes('@')) return v;
    }
  } catch (e) {}
  return base;
}

// تجديد رمز الدخول تلقائياً قبل انتهاء صلاحيته بدقيقتين (الملاحظة ٤)
async function ensureValidAuthToken() {
  if (!AUTH_SESSION.idToken) return false;
  if (Date.now() < AUTH_SESSION.expiresAt - 120000) return true;

  if (!AUTH_SESSION.refreshToken) {
    AUTH_SESSION.idToken = null;
    return false;
  }

  try {
    const url = `https://securetoken.googleapis.com/v1/token?key=${FIREBASE_WEB_API_KEY}`;
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: `grant_type=refresh_token&refresh_token=${encodeURIComponent(AUTH_SESSION.refreshToken)}`
    });
    const data = await res.json();
    if (!res.ok || !data.id_token) {
      AUTH_SESSION.idToken = null;
      AUTH_SESSION.refreshToken = null;
      return false;
    }
    AUTH_SESSION.idToken = data.id_token;
    AUTH_SESSION.refreshToken = data.refresh_token || AUTH_SESSION.refreshToken;
    AUTH_SESSION.expiresAt = Date.now() + Number(data.expires_in || 3600) * 1000;
    return true;
  } catch (e) {
    return false;
  }
}

// طلب تسجيل دخول واحد إلى Firebase Auth
async function postStaffSignIn(email, password) {
  const url = `https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${FIREBASE_WEB_API_KEY}`;
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password, returnSecureToken: true })
  });
  const data = await res.json();
  return { ok: res.ok, code: (data && data.error && data.error.message) || '', data };
}

// تسجيل دخول الموظفين عبر Firebase Authentication REST API
async function firebaseSignInStaff(login, password) {
  // نجرب كل الهويات المحتملة لاسم الدخول: البريد المخزّن محلياً، ثم البريد الأساسي،
  // ثم البريد المسجّل في loginAuth، ثم نسخ .rN (تُنشأ عند إعادة تعيين كلمة المرور).
  const rawLogin = String(login || '').trim();
  const isEmail = rawLogin.includes('@');
  const cached = getCachedLoginAlias(rawLogin);
  const baseEmail = staffLoginToEmail(rawLogin);
  const candidates = [];
  const push = e => { if (e && !candidates.includes(e)) candidates.push(e); };
  push(cached);
  push(baseEmail);
  if (!isEmail) {
    try {
      const resolved = await resolveStaffEmail(rawLogin);
      push(resolved);
    } catch (e) {}
    const key = rawLogin.toLowerCase();
    for (let rev = 1; rev <= 4; rev++) push(`${key}.r${rev}@${STAFF_EMAIL_DOMAIN}`);
  }

  let attempt = null;
  let email = baseEmail;
  for (const cand of candidates) {
    const a = await postStaffSignIn(cand, password);
    if (a.ok) { email = cand; attempt = a; break; }
    if (!attempt) attempt = a;
    const code = a.code || '';
    const retryable = code === '' || code === 'EMAIL_NOT_FOUND' || code === 'INVALID_LOGIN_CREDENTIALS' || code === 'INVALID_PASSWORD' || code === 'INVALID_EMAIL';
    if (!retryable) { attempt = a; break; }
  }

  if (!attempt || !attempt.ok) {
    throw new Error((attempt && attempt.code) || 'AUTH_FAILED');
  }
  const data = attempt.data;
  setCachedLoginAlias(login, email);
  AUTH_SESSION = {
    idToken: data.idToken,
    refreshToken: data.refreshToken || null,
    uid: data.localId,
    email: data.email,
    expiresAt: Date.now() + Number(data.expiresIn || 3600) * 1000,
    isAnonymous: false
  };
  return AUTH_SESSION;
}

// تسجيل دخول مجهول لولي الأمر للحصول على رمز مصادقة صالح لقواعد Firebase
async function firebaseSignInAnonymous() {
  const url = `https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=${FIREBASE_WEB_API_KEY}`;
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ returnSecureToken: true })
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error('ANON_AUTH_FAILED');
  }
  AUTH_SESSION = {
    idToken: data.idToken,
    refreshToken: data.refreshToken || null,
    uid: data.localId,
    email: null,
    expiresAt: Date.now() + Number(data.expiresIn || 3600) * 1000,
    isAnonymous: true
  };
  return AUTH_SESSION;
}

// تغيير كلمة المرور الذاتية للمستخدم المسجل عبر accounts:update (الملاحظة ٥)
async function firebaseUpdateOwnPassword(newPassword) {
  const valid = await ensureValidAuthToken();
  if (!valid) throw new Error('انتهت الجلسة — سجّل الدخول من جديد');
  const url = `https://identitytoolkit.googleapis.com/v1/accounts:update?key=${FIREBASE_WEB_API_KEY}`;
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      idToken: AUTH_SESSION.idToken,
      password: newPassword,
      returnSecureToken: true
    })
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error && data.error.message ? data.error.message : 'PASSWORD_UPDATE_FAILED');
  }
  AUTH_SESSION.idToken = data.idToken;
  AUTH_SESSION.refreshToken = data.refreshToken || AUTH_SESSION.refreshToken;
  AUTH_SESSION.expiresAt = Date.now() + Number(data.expiresIn || 3600) * 1000;
  return true;
}

// إنشاء مستخدم جديد في Firebase Authentication (يُستدعى من لوحة مسؤول النظام)
async function firebaseCreateStaffAuthAccount(login, password) {
  const email = staffLoginToEmail(login);
  const url = `https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=${FIREBASE_WEB_API_KEY}`;
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password, returnSecureToken: false })
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error && data.error.message ? data.error.message : 'CREATE_AUTH_FAILED');
  }
  return data.localId;
}

// إرسال رابط إعادة تعيين كلمة المرور عبر Firebase Auth
async function firebaseSendPasswordReset(email) {
  const url = `https://identitytoolkit.googleapis.com/v1/accounts:sendOobCode?key=${FIREBASE_WEB_API_KEY}`;
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ requestType: 'PASSWORD_RESET', email })
  });
  return res.ok;
}

// توليد قاعدة بيانات تجريبية خالية تماماً من أي كلمات مرور نصية (تُخزّن كخرائط مفاتيح ID)
async function generateSeedDatabase() {
  const today = getToday();
  let r = 11;
  const rand = () => (r = r * 16807 % 2147483647) / 2147483647;

  const db = {
    rev: 1,
    users: [
      { id: 1, login: 'mona.abdulrahman', role: 'teacher', name: 'أ. منى عبد الرحمن', active: true, subjId: 1, classIds: [1, 2, 3, 4], mustChangePw: false },
      { id: 2, login: 'wakeel.ahmed', role: 'agent', name: 'أ. أحمد الوكيل', active: true, mustChangePw: false },
      { id: 3, login: 'sami.abdelhakim', role: 'manager', name: 'أ. سامي عبد الحكيم', active: true, mustChangePw: false },
      { id: 4, login: 'hala.fathy', role: 'admin', name: 'م. هالة فتحي', active: true, mustChangePw: false }
    ],
    subj: [
      { id: 1, name: 'رياضيات' },
      { id: 2, name: 'اللغة العربية' },
      { id: 3, name: 'العلوم' }
    ],
    classes: [],
    students: [],
    enr: [],
    parents: [],
    ps: [],
    closed: {},
    rec: [],
    periodRec: [],
    excuseReqs: [],
    notices: [
      { id: 1, title: 'موعد اعتماد درجات الشهر الأول', body: 'يرجى من جميع السادة المعلمين استكمال رصد التقييم الأسبوعي والنشاط قبل نهاية يوم الخميس.', by: 'أ. سامي عبد الحكيم', date: today, ackBy: [] }
    ],
    archives: [],
    auditArchives: [],
    ass: [],
    audit: [
      { id: 1, t: Date.now(), u: 'م. هالة فتحي', tb: 'تهيئة السحابة', f: 'النظام', o: '—', n: 'تشغيل الإصدار المؤمّن لنظام رصد' }
    ],
    issued: [],
    seq: 5000,
    types: [
      { id: 1, name: 'التقييم الأسبوعي', max: 10, per: 'أسبوعي' },
      { id: 2, name: 'المواظبة والسلوك', max: 10, per: 'شهري' },
      { id: 3, name: 'النشاط', max: 10, per: 'شهري' },
      { id: 4, name: 'الاختبارات', max: 20, per: 'نصف الترم' },
      { id: 5, name: 'أعمال السنة', max: 40, per: 'نهاية الترم' }
    ],
    wts: [
      { t: 1, w: 20 },
      { t: 2, w: 10 },
      { t: 3, w: 10 },
      { t: 4, w: 30 },
      { t: 5, w: 30 }
    ],
    grades: [
      { min: 90, n: 'ممتاز' },
      { min: 80, n: 'جيد جداً' },
      { min: 65, n: 'جيد' },
      { min: 50, n: 'مقبول' },
      { min: 0, n: 'ضعيف' }
    ],
    rules: { abs: 2, late: 1 },
    set: {
      excExcl: false,
      limit: 15,
      termStart: addDays(today, -59),
      schoolName: 'مدرسة النور الإعدادية',
      academicYear: '٢٠٢٦ / ٢٠٢٧',
      timeLockEnabled: false,
      lockStart: '07:00',
      lockEnd: '15:00',
      dayFlags: {},
      alerts: {}
    },
    days: [],
    tpl: [
      { id: 1, type: 'g', name: 'نموذج المدرسة الرسمي', ver: 1, weeks: 3, rows: 0, pr: 30, head: 'مدرسة النور الإعدادية — إدارة غياب الطلاب ودرجاتهم «رصد»', foot: 'توقيع المعلم|اعتماد الوكيل|مدير المدرسة' },
      { id: 2, type: 'a', name: 'سجل غياب ثلاثة أسابيع', ver: 1, weeks: 3, rows: 0, pr: 30, head: 'مدرسة النور الإعدادية — سجل رصد الغياب', foot: 'المعلم|موجه المادة|مدير المدرسة' }
    ]
  };

  for (let i = 180; i >= 0; i--) {
    const d = addDays(today, -i);
    if (new Date(d + 'T12:00:00+02:00').getDay() !== 5) db.days.push({ date: d });
  }

  const fn = ['أحمد', 'مريم', 'يوسف', 'سلمى', 'كريم', 'نور الدين', 'هبة الله', 'عمر', 'ليلى', 'ياسين', 'فاطمة', 'مصطفى', 'آية', 'محمود', 'سارة', 'إبراهيم', 'دينا', 'خالد', 'رنا', 'طارق'];
  const ln = ['سامي محمود', 'عبد الله حسن', 'طارق فؤاد', 'إبراهيم عادل', 'مصطفى رشدي', 'عمرو سعيد', 'شريف كامل', 'أيمن صابر', 'حسام النجار', 'وائل منصور'];
  ['1/2', '2/2', '3/2', '4/2'].forEach((c, i) => db.classes.push({ id: i + 1, name: c, grade: 'الصف الثاني الإعدادي', coord: 'أ. هدى الشريف' }));

  const sz = [10, 10, 30, 10];
  const base = [2000, 3000, 1000, 4000];
  let k = 0;

  for (let ci = 0; ci < sz.length; ci++) {
    const m = sz[ci];
    for (let i = 0; i < m; i++, k++) {
      const id = k + 1;
      const nm = fn[k % 20] + ' ' + ln[(k * 7 + Math.floor(k / 20)) % 10];
      const plainCode = String(472910 + k);
      const salt = generateSalt();
      const codeHash = await hashSecretWithSalt(plainCode, salt);

      db.students.push({
        id,
        name: nm,
        dob: (2012 + k % 2) + '-' + String(1 + k % 12).padStart(2, '0') + '-' + String(1 + k % 27).padStart(2, '0'),
        st: 'نشط',
        chronic: k % 9 === 4
      });
      db.enr.push({ id, sid: id, cid: ci + 1, seat: base[ci] + 23 + i, archived: false });
      db.parents.push({
        id,
        name: 'ولي أمر ' + (nm.trim().split(/\s+/)[0] || ''),
        phone: '010000' + (1000 + k),
        salt,
        codeHash,
        active: true
      });
      db.ps.push({ id: `${id}_${id}`, pid: id, sid: id, main: true });
    }
  }

  db.students.forEach(s => {
    const c = db.enr.find(e => e.sid === s.id).cid;
    db.days.forEach(d => {
      if (d.date === today && c === 3) return;
      const p = s.chronic ? 0.2 : 0.04;
      const x = rand();
      let st = x < p ? (rand() < 0.3 ? 'بعذر' : 'غائب') : x < p + 0.03 ? 'متأخر' : null;
      if (st) {
        const recKey = `${s.id}_${d.date}`;
        db.rec.push({
          id: recKey,
          sid: s.id,
          uid: 1,
          date: d.date,
          st,
          reason: st === 'بعذر' ? 'عذر طبي' : (rand() < 0.4 ? 'مرض' : ''),
          note: '',
          updatedAt: Date.now()
        });
      }
    });

    const a = Math.max(0.4, 0.55 + rand() * 0.45 - (s.chronic ? 0.15 : 0));
    const sc = (t, mx) => Math.round(mx * Math.min(1, Math.max(0, a + (rand() - 0.5) * 0.25)));
    [1, 2, 3].forEach(subjId => {
      const shift = subjId === 1 ? 0 : (subjId === 2 ? 1 : -1);
      [1, 2, 3].forEach(w => db.ass.push({
        id: `${s.id}_${subjId}_1_${w}`,
        sid: s.id,
        subjId,
        t: 1,
        wk: w,
        sc: Math.min(10, Math.max(0, sc(1, 10) + shift)),
        date: addDays(today, -7 * (4 - w)),
        updatedAt: Date.now()
      }));
      db.ass.push(
        { id: `${s.id}_${subjId}_3_1`, sid: s.id, subjId, t: 3, wk: 1, sc: Math.min(10, Math.max(0, sc(3, 10) + shift)), date: addDays(today, -9), updatedAt: Date.now() },
        { id: `${s.id}_${subjId}_4_1`, sid: s.id, subjId, t: 4, wk: 1, sc: Math.min(20, Math.max(0, sc(4, 20) + shift)), date: addDays(today, -14), updatedAt: Date.now() },
        { id: `${s.id}_${subjId}_5_1`, sid: s.id, subjId, t: 5, wk: 1, sc: Math.min(40, Math.max(0, sc(5, 40) + shift * 2)), date: addDays(today, -5), updatedAt: Date.now() }
      );
    });
  });

  db.classes.forEach(c => db.days.forEach(d => {
    if (!(d.date === today && c.id === 3)) db.closed[c.id + '_' + d.date] = true;
  }));

  return db;
}

function generateCleanSchoolDatabase(schoolName, academicYear) {
  const today = getToday();
  return {
    rev: 1,
    users: [],
    subj: [
      { id: 1, name: 'رياضيات' },
      { id: 2, name: 'اللغة العربية' },
      { id: 3, name: 'العلوم' }
    ],
    classes: [],
    students: [],
    enr: [],
    parents: [],
    ps: [],
    closed: {},
    rec: [],
    periodRec: [],
    excuseReqs: [],
    notices: [],
    archives: [],
    auditArchives: [],
    ass: [],
    audit: [
      { id: 1, t: Date.now(), u: 'مسؤول النظام', tb: 'تهيئة فعلية', f: 'قاعدة البيانات', o: '—', n: 'بدء تشغيل نظيف لـ ' + (schoolName || 'مدرستي') }
    ],
    issued: [],
    seq: 100,
    types: [
      { id: 1, name: 'التقييم الأسبوعي', max: 10, per: 'أسبوعي' },
      { id: 2, name: 'المواظبة والسلوك', max: 10, per: 'شهري' },
      { id: 3, name: 'النشاط', max: 10, per: 'شهري' },
      { id: 4, name: 'الاختبارات', max: 20, per: 'نصف الترم' },
      { id: 5, name: 'أعمال السنة', max: 40, per: 'نهاية الترم' }
    ],
    wts: [
      { t: 1, w: 20 },
      { t: 2, w: 10 },
      { t: 3, w: 10 },
      { t: 4, w: 30 },
      { t: 5, w: 30 }
    ],
    grades: [
      { min: 90, n: 'ممتاز' },
      { min: 80, n: 'جيد جداً' },
      { min: 65, n: 'جيد' },
      { min: 50, n: 'مقبول' },
      { min: 0, n: 'ضعيف' }
    ],
    rules: { abs: 2, late: 1 },
    set: {
      excExcl: false,
      limit: 15,
      termStart: today,
      schoolName: schoolName || 'مدرستي',
      academicYear: academicYear || '٢٠٢٦ / ٢٠٢٧',
      timeLockEnabled: false,
      lockStart: '07:00',
      lockEnd: '15:00',
      dayFlags: {},
      alerts: {}
    },
    days: [{ date: today }],
    tpl: [
      { id: 1, type: 'g', name: 'نموذج المدرسة الرسمي', ver: 1, weeks: 3, rows: 0, pr: 30, head: (schoolName || 'مدرستي') + ' — إدارة غياب الطلاب ودرجاتهم «رصد»', foot: 'توقيع المعلم|اعتماد الوكيل|مدير المدرسة' },
      { id: 2, type: 'a', name: 'سجل غياب ثلاثة أسابيع', ver: 1, weeks: 3, rows: 0, pr: 30, head: (schoolName || 'مدرستي') + ' — سجل رصد الغياب', foot: 'المعلم|موجه المادة|مدير المدرسة' }
    ]
  };
}

// تحويل كائن DB بالذاكرة إلى كائن مفاتيح مسطحة للكتابة الكاملة عند التهيئة أو الاستعادة
function serializeFullDBForCloud(dbObj) {
  const out = { ...dbObj };
  const toKeyedMap = (arr, keyFn) => {
    const m = {};
    (arr || []).forEach((item, idx) => {
      if (!item) return;
      const k = keyFn(item, idx);
      m[k] = item;
    });
    return m;
  };
  out.users = toKeyedMap(dbObj.users, u => u.id);
  out.subj = toKeyedMap(dbObj.subj, s => s.id);
  out.classes = toKeyedMap(dbObj.classes, c => c.id);
  out.students = toKeyedMap(dbObj.students, s => s.id);
  out.enr = toKeyedMap(dbObj.enr, e => e.sid);
  out.parents = toKeyedMap(dbObj.parents, p => p.id);
  out.ps = toKeyedMap(dbObj.ps, l => l.id || `${l.pid}_${l.sid}`);
  out.rec = toKeyedMap(dbObj.rec, r => r.id || `${r.sid}_${r.date}`);
  out.periodRec = toKeyedMap(dbObj.periodRec, r => r.id || `${r.sid}_${r.date}_p${r.period}`);
  out.excuseReqs = toKeyedMap(dbObj.excuseReqs, r => r.id);
  out.notices = toKeyedMap(dbObj.notices, n => n.id);
  out.ass = toKeyedMap(dbObj.ass, a => a.id || `${a.sid}_${a.subjId || 1}_${a.t}_${a.wk}`);
  out.audit = toKeyedMap(dbObj.audit, (a, i) => a.id || (a.t + '_' + i));
  out.tpl = toKeyedMap(dbObj.tpl, t => t.id);
  return out;
}

let DB = null;
let loadedCloudRev = 0;
let cloudDeniedCollections = [];
let seatIndexDirty = false;
let pendingPatchQueue = []; // طابور دوال/مسارات الكتابة الجزئية غير المحفوظة
let retryAttemptCount = 0;
let retryTimer = null;
let isFlushingQueue = false;

function hasUnsavedChanges() {
  return pendingPatchQueue.length > 0;
}

let saveBannerExpanded = false;
function toggleSaveBanner() {
  saveBannerExpanded = !saveBannerExpanded;
  updateSaveBanner();
}
function updateSaveBanner() {
  const banner = document.getElementById('save-alert-banner');
  const textEl = document.getElementById('save-alert-text');
  if (!banner || !textEl) return;
  const chip = document.getElementById('sync-warn-chip');
  const droppedN = getDroppedOpsCount();
  const hasProblem = pendingPatchQueue.length > 0 || droppedN > 0 || !!lastSaveErrorReason;
  if (chip) {
    if (hasProblem) {
      chip.style.display = 'inline-block';
      chip.textContent = '⚠️ ' + toAr(pendingPatchQueue.length > 0 ? pendingPatchQueue.length : droppedN) + (droppedN > 0 && pendingPatchQueue.length === 0 ? ' لم يُحفظ' : ' معلّق');
    } else {
      chip.style.display = 'none';
      saveBannerExpanded = false;
    }
  }
  if (!saveBannerExpanded) { banner.style.display = 'none'; return; }
  if (pendingPatchQueue.length > 0) {
    banner.style.display = 'flex';
    if (typeof isOfflineMode !== 'undefined' && isOfflineMode) {
      textEl.textContent = `📴 محفوظ على هذا الجهاز (${toAr(pendingPatchQueue.length)} تعديل) — سيُرسل تلقائيًا عند رجوع الإنترنت`;
    } else {
      const reasonSuffix = lastSaveErrorReason ? ` (${lastSaveErrorReason})` : '';
      textEl.textContent = `⚠️ لم يُحفظ (${toAr(pendingPatchQueue.length)} تعديل معلق)${reasonSuffix} — جارٍ إعادة المحاولة...`;
    }
  } else if (getDroppedOpsCount() > 0) {
    banner.style.display = 'flex';
    textEl.textContent = `⚠️ ${toAr(getDroppedOpsCount())} تعديل قديم لم يُحفظ (مرفوض من قواعد الأمان) — أعد إرساله أو تجاهله`;
    const rbtn = document.getElementById('save-retry-btn');
    if (rbtn) { rbtn.textContent = 'إعادة إرسال'; rbtn.setAttribute('onclick', 'recoverDroppedOps()'); }
    const dbtn = document.getElementById('save-dismiss-btn');
    if (dbtn) dbtn.style.display = 'inline-block';
  } else {
    banner.style.display = 'none';
    const rbtn2 = document.getElementById('save-retry-btn');
    if (rbtn2) { rbtn2.textContent = 'إعادة المحاولة الآن'; rbtn2.setAttribute('onclick', 'retryQueuedWrites()'); }
    const dbtn2 = document.getElementById('save-dismiss-btn');
    if (dbtn2) dbtn2.style.display = 'none';
  }
}

function setSyncStatus(state, text) {
  const el = document.getElementById('cloud-sync-badge');
  if (!el) return;
  el.className = 'sync-badge ' + state;
  el.textContent = text;
}

// عمليات رُفضت من القواعد وأُسقطت من الطابور — يجب أن تظل ظاهرة للمستخدم
function getDroppedOps() {
  try {
    const arr = JSON.parse(localStorage.getItem('RASD_DROPPED_OPS') || '[]');
    const cutoff = Date.now() - 7 * 24 * 3600 * 1000;
    return arr.filter(x => x && x.ts > cutoff);
  } catch (e) { return []; }
}
function getDroppedOpsCount() { return getDroppedOps().length; }
function dismissDroppedOps() {
  clearDroppedOpsNotice();
  try { setSyncStatus('sync-ok', '🟢 متصل ومتزامن'); } catch (e) {}
}
function clearDroppedOpsNotice() {
  try { localStorage.removeItem('RASD_DROPPED_OPS'); } catch (e) {}
  lastSaveErrorReason = '';
  updateConnectionAndQueueUI();
  if (typeof renderApp === 'function') renderApp();
}
// إعادة إرسال العمليات المرفوضة بعد إصلاح سبب الرفض (مع إضافة cls لسجلات الدرجات)
async function recoverDroppedOps() {
  let arr = [];
  try { arr = JSON.parse(localStorage.getItem('RASD_DROPPED_OPS') || '[]'); } catch (e) { arr = []; }
  if (!arr.length) { clearDroppedOpsNotice(); return; }
  let requeued = 0;
  let skipped = 0;
  arr.forEach(d => {
    const patch = d && d.entry;
    if (!patch || typeof patch !== 'object') return;
    const fixed = {};
    const subFields = {};
    Object.keys(patch).forEach(k => {
      const v = patch[k];
      const parts = String(k).split('/');
      if (parts.length > 2) { const b = parts.slice(0, 2).join('/'); (subFields[b] = subFields[b] || {})[parts.slice(2).join('/')] = v; return; }
      fixed[k] = v;
    });
    Object.keys(subFields).forEach(base => {
      if (fixed[base] !== undefined) return;
      const key = base.split('/')[1];
      const en = (typeof DB !== 'undefined' && Array.isArray(DB.enr)) ? DB.enr.find(e => String(e.sid) === String(String(key).split('_')[0])) : null;
      const existing = (typeof DB !== 'undefined' && Array.isArray(DB.ass)) ? DB.ass.find(a => a && String(a.id) === String(key)) : null;
      const fields = Object.assign({}, subFields[base]);
      if (base.indexOf('ass/') === 0) {
        const seg = String(key).split('_');
        const rec = {
          id: key,
          sid: Number(seg[0]),
          subjId: Number(seg[1] || 1),
          t: Number(seg[2] || 1),
          wk: Number(seg[3] || 1),
          sc: (existing && existing.sc != null) ? existing.sc : fields.sc,
          cls: String(fields.cls || (en ? en.cid : '')),
          date: (existing && existing.date) || (typeof getToday === 'function' ? getToday() : ''),
          updatedAt: Date.now()
        };
        if (rec.sc == null || rec.sc === '' || !rec.cls || rec.cls === 'undefined') return;
        fixed[base] = rec;
      } else if (base.indexOf('rec/') === 0) {
        const seg = String(key).split('_');
        const rec = { sid: Number(seg[0]), date: seg[1], st: fields.st, cls: String(fields.cls || (en ? en.cid : '')) };
        if (!rec.st || !rec.cls || rec.cls === 'undefined') return;
        fixed[base] = rec;
      }
    });
    if (Object.keys(fixed).length) { queuePatchWrite(fixed, false); requeued++; } else { skipped++; }
  });
  try { localStorage.removeItem('RASD_DROPPED_OPS'); } catch (e) {}
  lastSaveErrorReason = '';
  if (requeued) {
    setSyncStatus('sync-loading', '⏳ إعادة إرسال ' + toAr(requeued) + ' تعديل مرفوض...');
    clearTimeout(retryTimer);
    retryTimer = setTimeout(flushPatchQueue, 400);
  } else {
    updateConnectionAndQueueUI();
  }
  if (skipped) {
    setTimeout(() => {
      try { setSyncStatus('sync-conflict', '⚠️ ' + toAr(skipped) + ' تعديل قديم لا يمكن استعادته (بدون درجة) — تم تجاهله'); } catch (e) {}
      if (typeof state !== 'undefined') state.msg = '!' + toAr(skipped) + ' تعديل قديم لم يكن فيه درجة محفوظة فلم يمكن استعادته — يرجى إدخال هذه الدرجات مرة أخرى';
      if (typeof renderApp === 'function') renderApp();
    }, 2500);
  }
  if (typeof renderApp === 'function') renderApp();
}

// حفظ البيانات الوصفية الخفيفة فقط في localStorage بدون أي سجلات أو كلمات مرور
function saveOfflineMetaOnly() {
  try {
    localStorage.setItem(OFFLINE_META_KEY, JSON.stringify({
      schoolName: DB && DB.set ? DB.set.schoolName : 'مدرسة النور الإعدادية',
      academicYear: DB && DB.set ? DB.set.academicYear : '٢٠٢٦ / ٢٠٢٧',
      lastSync: Date.now()
    }));
  } catch (e) {}
}

// =========================================================================
// وضع الأوفلاين: مخزن محلي دائم (IndexedDB) + طابور عمليات + سجل تعارضات
// - كل البيانات تُخزَّن محليًا (بدون أي كلمات مرور) فيفتح التطبيق ويعمل بلا إنترنت.
// - كل تعديل يُنفَّذ في الذاكرة ويُحفظ في طابور محلي دائم، ويُرسل تلقائيًا عند رجوع الشبكة.
// - أي تعارض بين المحلي والسحابة يُسجَّل ويُعرض للمستخدم بدل أن يُطمس بصمت.
// =========================================================================
const IDB_NAME = 'rasd_offline_v1';
const IDB_VERSION = 1;

let idbHandle = null;
let idbSeqCounter = 0;
let offlineConflicts = [];
let isOfflineMode = (typeof navigator !== 'undefined' && navigator.onLine === false);

function openRasdIDB() {
  if (idbHandle) return Promise.resolve(idbHandle);
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') { reject(new Error('IDB_UNSUPPORTED')); return; }
    const req = indexedDB.open(IDB_NAME, IDB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains('kv')) db.createObjectStore('kv');
      if (!db.objectStoreNames.contains('ops')) db.createObjectStore('ops', { keyPath: 'opId' });
      if (!db.objectStoreNames.contains('conflicts')) db.createObjectStore('conflicts', { keyPath: 'id' });
    };
    req.onsuccess = () => { idbHandle = req.result; resolve(idbHandle); };
    req.onerror = () => reject(req.error || new Error('IDB_OPEN_FAILED'));
  });
}

async function idbPut(store, key, value) {
  const db = await openRasdIDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(store, 'readwrite');
    const req = store === 'kv' ? tx.objectStore(store).put(value, key) : tx.objectStore(store).put(value);
    req.onsuccess = () => resolve(true);
    req.onerror = () => reject(req.error);
  });
}

async function idbGet(store, key) {
  const db = await openRasdIDB();
  return new Promise((resolve, reject) => {
    const req = db.transaction(store, 'readonly').objectStore(store).get(key);
    req.onsuccess = () => resolve(req.result || null);
    req.onerror = () => reject(req.error);
  });
}

async function idbGetAll(store) {
  const db = await openRasdIDB();
  return new Promise((resolve, reject) => {
    const req = db.transaction(store, 'readonly').objectStore(store).getAll();
    req.onsuccess = () => resolve(req.result || []);
    req.onerror = () => reject(req.error);
  });
}

async function idbDelete(store, key) {
  const db = await openRasdIDB();
  return new Promise((resolve, reject) => {
    const req = db.transaction(store, 'readwrite').objectStore(store).delete(key);
    req.onsuccess = () => resolve(true);
    req.onerror = () => reject(req.error);
  });
}

// إزالة كل ما لا يجوز تخزينه على الجهاز: كلمات المرور وأي رموز دخول
function sanitizeDBForLocalCache(dbObj) {
  const clone = JSON.parse(JSON.stringify(dbObj || {}));
  (clone.users || []).forEach(u => {
    delete u.pw; delete u.pwHash; delete u.pwSalt; delete u.pwAlgo; delete u.pwIter;
  });
  (clone.parents || []).forEach(p => { delete p.code; });
  delete clone.idToken; delete clone.refreshToken; delete clone.authSession;
  return clone;
}

function sanitizePatchForLocalQueue(patchObj) {
  const clone = JSON.parse(JSON.stringify(patchObj || {}));
  delete clone.rev;
  Object.keys(clone).forEach(k => {
    if (/(^|\/)pw($|\/)/.test(k) || /(^|\/)password($|\/)/i.test(k)) delete clone[k];
  });
  return clone;
}

function nextOpSequence() {
  idbSeqCounter += 1;
  return idbSeqCounter;
}

function generateIdempotentOpId() {
  return 'op-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8);
}

async function idbSaveSnapshot(dbObj) {
  try {
    await idbPut('kv', 'snapshot', { ts: Date.now(), rev: dbObj ? dbObj.rev : 0, db: sanitizeDBForLocalCache(dbObj) });
  } catch (e) {}
}

async function idbLoadSnapshot() {
  try {
    const rec = await idbGet('kv', 'snapshot');
    return rec && rec.db ? rec.db : null;
  } catch (e) { return null; }
}

async function idbEnqueueOperation(patchObj) {
  try {
    const op = {
      opId: generateIdempotentOpId(),
      seq: nextOpSequence(),
      ts: Date.now(),
      patch: sanitizePatchForLocalQueue(patchObj)
    };
    await idbPut('ops', op.opId, op);
    return op;
  } catch (e) { return null; }
}

async function idbLoadAllOperations() {
  try {
    const all = await idbGetAll('ops');
    return all.sort((a, b) => (a.seq || 0) - (b.seq || 0));
  } catch (e) { return []; }
}

async function idbDeleteOperations(opIds) {
  for (const opId of opIds || []) {
    try { await idbDelete('ops', opId); } catch (e) {}
  }
}

async function idbSaveConflict(conflict) {
  try {
    await idbPut('conflicts', conflict.id, conflict);
    offlineConflicts = await idbGetAll('conflicts');
  } catch (e) {}
  updateConnectionAndQueueUI();
}

async function idbRemoveConflict(conflictId) {
  try {
    await idbDelete('conflicts', conflictId);
    offlineConflicts = await idbGetAll('conflicts');
  } catch (e) {}
  updateConnectionAndQueueUI();
}

async function idbLoadConflicts() {
  try { offlineConflicts = await idbGetAll('conflicts'); } catch (e) { offlineConflicts = []; }
  return offlineConflicts;
}

// جلسة الدخول تُحفظ لتفتح الصفحة بلا إنترنت بعد تسجيل دخول سابق (رمز مؤقت لا كلمة مرور)
async function idbSaveSession() {
  try {
    if (!AUTH_SESSION.idToken) return;
    await idbPut('kv', 'session', {
      idToken: AUTH_SESSION.idToken,
      refreshToken: AUTH_SESSION.refreshToken || null,
      uid: AUTH_SESSION.uid,
      email: AUTH_SESSION.email,
      expiresAt: AUTH_SESSION.expiresAt,
      isAnonymous: !!AUTH_SESSION.isAnonymous,
      savedAt: Date.now()
    });
  } catch (e) {}
}

async function idbLoadSession() {
  try { return await idbGet('kv', 'session'); } catch (e) { return null; }
}

async function idbClearSession() {
  try { await idbDelete('kv', 'session'); } catch (e) {}
}

async function idbSaveParentSession(sid) {
  try {
    if (!AUTH_SESSION.uid) return;
    await idbPut('kv', 'parentSession', { uid: AUTH_SESSION.uid, sid: sid, savedAt: Date.now() });
  } catch (e) {}
}

async function idbLoadParentSession() {
  try { return await idbGet('kv', 'parentSession'); } catch (e) { return null; }
}

async function idbClearParentSession() {
  try { await idbDelete('kv', 'parentSession'); } catch (e) {}
}

// مؤشر الحالة العلوي: متصل / أوفلاين + عدد التعديلات المنتظرة + التعارضات
function updateConnectionAndQueueUI() {
  const pendingCount = pendingPatchQueue.length;
  const conflictsCount = offlineConflicts.length;
  if (isOfflineMode) {
    setSyncStatus('sync-offline', `⚫ أوفلاين — ${toAr(pendingCount)} تعديل محفوظ على الجهاز`);
  } else if (conflictsCount > 0) {
    setSyncStatus('sync-conflict', `⚠️ ${toAr(conflictsCount)} تعارض يحتاج مراجعتك`);
  } else if (pendingCount > 0) {
    setSyncStatus('sync-loading', `⏳ ${toAr(pendingCount)} تعديل في انتظار المزامنة`);
  } else if (getDroppedOpsCount() > 0) {
    setSyncStatus('sync-conflict', `⚠️ ${toAr(getDroppedOpsCount())} تعديل لم يُحفظ (مرفوض من القواعد)`);
  } else if (loadedCloudRev > 0) {
    setSyncStatus('sync-ok', '🟢 متصل ومتزامن');
  }
  updateSaveBanner();
}

function setOfflineMode(offline) {
  isOfflineMode = !!offline;
  updateConnectionAndQueueUI();
}

// حفظ كل التعديلات المعلّقة في الطابور المحلي وإرسالها عند رجوع الشبكة
async function syncQueuedOperationsNow() {
  if (isOfflineMode) {
    updateConnectionAndQueueUI();
    return false;
  }
  await flushPatchQueue();
  return pendingPatchQueue.length === 0;
}

if (typeof window !== 'undefined') {
  window.addEventListener('online', () => {
    setOfflineMode(false);
    setSyncStatus('sync-loading', '⏳ عاد الاتصال — جارٍ مزامنة التعديلات المحفوظة...');
    flushPatchQueue();
  });
  window.addEventListener('offline', () => {
    setOfflineMode(true);
  });
}

function normalizeCloudDB(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const normalized = { ...raw };
  normalized.rev = Number(raw.rev || 1);
  normalized.users = Object.values(raw.users || {}).filter(Boolean).map(u => {
    const cleanUser = { ...u };
    delete cleanUser.pw;
    cleanUser.classIds = u.classIds ? Object.values(u.classIds).map(Number) : [];
    return cleanUser;
  });
  normalized.subj = Object.values(raw.subj || {}).filter(Boolean);
  normalized.classes = Object.values(raw.classes || {}).filter(Boolean);
  normalized.students = Object.values(raw.students || {}).filter(Boolean);
  normalized.enr = Object.values(raw.enr || {}).filter(Boolean).map(e => ({
    ...e,
    id: e.id || e.sid
  }));
  normalized.parents = Object.values(raw.parents || {}).filter(Boolean);
  normalized.ps = Object.values(raw.ps || {}).filter(Boolean).map(l => ({
    ...l,
    id: l.id || `${l.pid}_${l.sid}`
  }));
  normalized.rec = Object.values(raw.rec || {}).filter(Boolean).map(r => ({
    ...r,
    id: r.id || `${r.sid}_${r.date}`
  }));
  normalized.periodRec = Object.values(raw.periodRec || {}).filter(Boolean).map(r => ({
    ...r,
    id: r.id || `${r.sid}_${r.date}_p${r.period}`
  }));
  normalized.excuseReqs = Object.values(raw.excuseReqs || {}).filter(Boolean);
  normalized.notices = Object.values(raw.notices || {}).filter(Boolean).map(n => ({
    ...n,
    ackBy: n.ackBy ? Object.values(n.ackBy) : []
  }));
  normalized.archives = Object.values(raw.archives || {}).filter(Boolean);
  normalized.gradeClose = raw.gradeClose || {};
  normalized.reopenReqs = Object.values(raw.reopenReqs || {}).filter(Boolean);
  // مفتاح Firebase محفوظ على كل سجل تدقيق (_k) لأن معرّف العملية نفسه قد يتكرر في البيانات القديمة،
  // وهو المرجع الوحيد الذي يضمن أن الأرشفة تشير لكل عملية مرة واحدة بالظبط
  normalized.auditArchives = Object.entries(raw.auditArchives || {}).filter(([, v]) => v).map(([k, v]) => ({ ...v, _k: k }));
  normalized.ass = Object.values(raw.ass || {}).filter(Boolean);
  normalized.audit = Object.entries(raw.audit || {}).filter(([, v]) => v).map(([k, v]) => ({ ...v, _k: k }));
  normalized.issued = Object.values(raw.issued || {}).filter(Boolean);
  normalized.types = Object.values(raw.types || {}).filter(Boolean);
  normalized.wts = Object.values(raw.wts || {}).filter(Boolean);
  normalized.grades = Object.values(raw.grades || {}).filter(Boolean);
  normalized.days = Object.values(raw.days || {}).filter(Boolean);
  normalized.tpl = Object.values(raw.tpl || {}).filter(Boolean);
  normalized.closed = raw.closed || {};
  return normalized;
}

// حجز رقم تسلسلي ذري عبر Firebase ETag / Transaction لمنع تصادم المعرفات (الملاحظة ٢٠)
async function allocateCloudSeq(incrementBy = 1) {
  if (!AUTH_SESSION.idToken || isReadOnlyOffline) {
    DB.seq = Number(DB.seq || 5000) + incrementBy;
    return DB.seq;
  }
  const seqUrl = `${FIREBASE_BASE_URL}/seq.json${getAuthQuery()}`;
  for (let attempt = 0; attempt < 5; attempt++) {
    try {
      const getRes = await fetch(seqUrl, {
        headers: { 'X-Firebase-ETag': 'true' }
      });
      if (!getRes.ok) break;
      const etag = getRes.headers.get('ETag');
      const currentVal = Number((await getRes.json()) || DB.seq || 5000);
      const nextVal = currentVal + incrementBy;
      const putRes = await fetch(seqUrl, {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          ...(etag ? { 'if-match': etag } : {})
        },
        body: JSON.stringify(nextVal)
      });
      if (putRes.ok) {
        DB.seq = nextVal;
        return nextVal;
      }
    } catch (e) {
      break;
    }
  }
  DB.seq = Number(DB.seq || 5000) + incrementBy;
  return DB.seq;
}

// إضافة مسار كتابة جزئي إلى الطابور (يقبل كائناً أو دالة بناء تُقيَّم لحظة الإرسال - الملاحظة ١٥)
// ===== حماية أعلى مسؤول النظام على مستوى طبقة البيانات =====
// لقطة لسجل الحساب المحمي وقت التحميل؛ أي كتابة تغيّره أو تحذفه تُرفض
let PROTECTED_ADMIN_SNAPSHOT = null;

function captureProtectedAdminSnapshot() {
  const u = (DB && Array.isArray(DB.users)) ? DB.users.find(isProtectedAdmin) : null;
  PROTECTED_ADMIN_SNAPSHOT = u ? JSON.stringify(u) : null;
}

function stripProtectedAdminChanges(patchObj) {
  if (!patchObj || typeof patchObj !== 'object') return patchObj;
  const keys = Object.keys(patchObj);
  if (!keys.some(k => k === 'users' || k.startsWith('users/'))) return patchObj;
  if (!PROTECTED_ADMIN_SNAPSHOT) return patchObj;

  const snap = JSON.parse(PROTECTED_ADMIN_SNAPSHOT);
  const cleaned = { ...patchObj };
  let violated = false;

  if (Object.prototype.hasOwnProperty.call(cleaned, 'users')) {
    const incoming = Array.isArray(cleaned.users) ? cleaned.users : Object.values(cleaned.users || {});
    const found = incoming.find(isProtectedAdmin);
    if (!found || JSON.stringify(found) !== PROTECTED_ADMIN_SNAPSHOT) violated = true;
  }

  Object.keys(cleaned).filter(k => k.startsWith('users/')).forEach(k => {
    const targetId = String(k.split('/')[1]);
    const target = (DB.users || []).find(u => String(u.id) === targetId);
    if (isProtectedAdmin(target)) violated = true;
  });

  // استثناء ضيق: أعلى مسؤول النظام يستطيع مسح علم «تغيير كلمة المرور» على سجله هو فقط
  if (violated) {
    const onlyKeys = Object.keys(cleaned);
    const isSelfFlagClear = onlyKeys.length === 1 &&
      onlyKeys[0] === `users/${snap.id}/mustChangePw` && cleaned[onlyKeys[0]] === false;
    if (isSelfFlagClear) return cleaned;
  }

  if (!violated) return cleaned;

  delete cleaned.users;
  Object.keys(cleaned).filter(k => k.startsWith('users/')).forEach(k => {
    const targetId = String(k.split('/')[1]);
    const target = (DB.users || []).find(u => String(u.id) === targetId);
    if (isProtectedAdmin(target)) delete cleaned[k];
  });
  if (Array.isArray(DB.users)) {
    const idx = DB.users.findIndex(isProtectedAdmin);
    if (idx > -1) DB.users[idx] = snap; else DB.users.push(snap);
  }
  if (typeof state !== 'undefined') state.msg = '!' + PROTECTED_ADMIN_MSG;
  setTimeout(() => { if (typeof renderApp === 'function') renderApp(); }, 0);
  return Object.keys(cleaned).length ? cleaned : null;
}

// =========================================================================
// مفاتيح السجلات الحقيقية في القاعدة (قد تكون أرقام مواضع لا تساوي الـid)
// كل كتابة بمفتاح طبيعي (students/<id>, rec/<sid>_<date> ...) تُترجم إلى المفتاح
// الفعلي الموجود في القاعدة، فلا تُنشأ نسخة ثانية لنفس السجل.
// =========================================================================
const CLOUD_KEYS = {};
const KEY_FN = {
  students: v => (v && v.id != null) ? String(v.id) : null,
  enr: v => (v && v.sid != null) ? String(v.sid) : null,
  ps: v => (v && v.pid != null && v.sid != null) ? `${v.pid}_${v.sid}` : null,
  parents: v => (v && v.id != null) ? String(v.id) : null,
  classes: v => (v && v.id != null) ? String(v.id) : null,
  subj: v => (v && v.id != null) ? String(v.id) : null,
  tpl: v => (v && v.id != null) ? String(v.id) : null,
  users: v => (v && v.id != null) ? String(v.id) : null,
  notices: v => (v && v.id != null) ? String(v.id) : null,
  issued: v => (v && v.id != null) ? String(v.id) : null,
  excuseReqs: v => (v && v.id != null) ? String(v.id) : null,
  rec: v => (v && v.sid != null && v.date) ? `${v.sid}_${v.date}` : null,
  periodRec: v => (v && v.sid != null && v.date) ? `${v.sid}_${v.date}_p${v.period != null ? v.period : v.p}` : null,
  ass: v => (v && v.sid != null && v.t != null && v.wk != null) ? `${v.sid}_${v.subjId || 1}_${v.t}_${v.wk}` : null
};

function rebuildCloudKeyMap(raw) {
  Object.keys(KEY_FN).forEach(coll => {
    CLOUD_KEYS[coll] = new Map();
    const node = raw ? raw[coll] : null;
    if (!node || typeof node !== 'object') return;
    Object.keys(node).forEach(actualKey => {
      const rec = node[actualKey];
      if (!rec || typeof rec !== 'object') return;
      let natural = null;
      try { natural = KEY_FN[coll](rec); } catch (e) { natural = null; }
      if (natural) CLOUD_KEYS[coll].set(natural, actualKey);
    });
  });
}

function resolveCloudKey(path) {
  if (typeof path !== 'string') return path;
  const segs = path.split('/');
  if (segs.length < 2) return path;
  const coll = segs[0];
  const map = CLOUD_KEYS[coll];
  if (!map) return path;
  const actual = map.get(segs[1]);
  if (actual == null) return path; // سجل جديد: يكتب بمفتاحه الطبيعي
  segs[1] = actual;
  return segs.join('/');
}

function rememberCloudKey(path) {
  const segs = String(path).split('/');
  if (segs.length < 2) return;
  const map = CLOUD_KEYS[segs[0]];
  if (map) map.set(segs[1], segs[1]);
}

function resolvePatchKeys(patchObj) {
  if (!patchObj || typeof patchObj !== 'object') return patchObj;
  const out = {};
  Object.keys(patchObj).forEach(k => {
    const resolved = resolveCloudKey(k);
    out[resolved] = patchObj[k];
    if (patchObj[k] !== null && patchObj[k] !== undefined) rememberCloudKey(resolved);
  });
  return out;
}

function queuePatchWrite(patchOrBuilder, immediate = false) {
  if (!DB) return;
  const resolvedEntry = typeof patchOrBuilder === 'function' ? patchOrBuilder : patchOrBuilder;
  const guarded = stripProtectedAdminChanges(typeof resolvedEntry === 'function' ? resolvedEntry() : resolvedEntry);
  if (!guarded) return;
  patchOrBuilder = decorateRecordPatch(resolvePatchKeys(guarded));
  try {
    const keys = Object.keys(typeof patchOrBuilder === 'function' ? patchOrBuilder() : patchOrBuilder);
    if (keys.some(k => k.startsWith('students/') || k.startsWith('enr/') || k.startsWith('ps/') || k.startsWith('parents/'))) {
      seatIndexDirty = true;
    }
  } catch (e) {}
  const entry = { entry: patchOrBuilder, ts: Date.now(), opId: null };
  pendingPatchQueue.push(entry);

  // حفظ التعديل في الطابور المحلي الدائم فوراً (يبقى بعد إغلاق الصفحة)
  try {
    const resolvedNow = typeof patchOrBuilder === 'function' ? patchOrBuilder() : patchOrBuilder;
    if (resolvedNow && typeof resolvedNow === 'object') {
      idbEnqueueOperation(resolvedNow).then(op => { if (op) entry.opId = op.opId; });
    }
  } catch (e) {}
  idbSaveSnapshot(DB);

  updateConnectionAndQueueUI();
  if (isOfflineMode) return; // سيُرسل تلقائيًا عند رجوع الشبكة
  if (immediate) {
    flushPatchQueue();
  } else {
    clearTimeout(retryTimer);
    retryTimer = setTimeout(flushPatchQueue, 350);
  }
}

async function flushPatchQueue() {
  if (isFlushingQueue || pendingPatchQueue.length === 0) return;

  if (loadedCloudRev === 0 && !isOfflineMode) {
    lastSaveErrorReason = 'لم تُقرأ قاعدة البيانات بعد';
    setSyncStatus('sync-offline', '🔒 تعذر الوصول للسحابة — لن تُحفظ التعديلات على السحابة بعد');
    updateSaveBanner();
    return;
  }

  const tokenOk = await ensureValidAuthToken();
  if (!tokenOk || !AUTH_SESSION.idToken) {
    lastSaveErrorReason = 'انتهت الجلسة — سجّل الدخول من جديد';
    setSyncStatus('sync-offline', '⚠️ انتهت الجلسة — سجّل الدخول من جديد');
    updateSaveBanner();
    return;
  }

  isFlushingQueue = true;
  setSyncStatus('sync-loading', '⏳ جارٍ الحفظ…');

  try {
    // 1. فحص رقم الإصدار البعيد (rev) لاكتشاف أي تعارض ودمجه بدون فقدان الطابور
    const revRes = await fetch(`${FIREBASE_BASE_URL}/rev.json${getAuthQuery()}`);
    if (!revRes.ok) {
      const body = await revRes.text().catch(() => '');
      const err = new Error('REV_CHECK_' + revRes.status);
      err.httpStatus = revRes.status;
      err.permissionDenied = /permission denied/i.test(body);
      throw err;
    }
    const remoteRev = Number((await revRes.json()) || 0);

    if (loadedCloudRev > 0 && remoteRev > loadedCloudRev) {
      await fetchAndMergeCloudConflict();
    }

    // 2. إرسال كل عملية على حدة: العملية المرفوضة تُسجَّل وتُسقَط بدل ما تقفل الطابور
    const batch = pendingPatchQueue.slice();
    let nextRev = Math.max(loadedCloudRev, remoteRev);
    const doneOps = [];
    const droppedOps = [];
    let sessionExpired = false;
    let rulesRejected = 0;
    let networkError = false;

    for (const item of batch) {
      const resolved = typeof item.entry === 'function' ? item.entry() : item.entry;
      if (!resolved || typeof resolved !== 'object') { doneOps.push(item); continue; }
      const opRev = nextRev + 1;
      const groups = groupPatchByRecord({ ...resolved, rev: opRev });
      let opOk = true;
      for (const g of groups) {
        let res;
        try {
          res = await fetch(`${FIREBASE_BASE_URL}/${g.path}.json${getAuthQuery()}`, {
            method: g.method || 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(g.body)
          });
        } catch (e) {
          networkError = true; opOk = false; break;
        }
        if (!res.ok) {
          const body = await res.text().catch(() => '');
          const denied = /permission denied/i.test(body);
          if (denied || res.status === 403) {
            rulesRejected++;
            droppedOps.push({ item, path: g.path, status: res.status, reason: 'rules' });
          } else if (res.status === 401) {
            sessionExpired = true;
          } else {
            networkError = true;
          }
          opOk = false;
          break;
        }
      }
      if (opOk) { doneOps.push(item); nextRev = opRev; }
      if (sessionExpired || networkError) break;
    }

    if (doneOps.length || droppedOps.length) {
      const removeSet = new Set([...doneOps, ...droppedOps.map(d => d.item)]);
      pendingPatchQueue = pendingPatchQueue.filter(x => !removeSet.has(x));
      idbDeleteOperations([...removeSet].map(x => x.opId).filter(Boolean));
      if (droppedOps.length) {
        droppedOps.forEach(d => {
          try { console.warn('RASD_DROPPED_OP', d.path, d.status, JSON.stringify(d.item.entry).slice(0, 200)); } catch (e) {}
        });
        try {
          const prev = JSON.parse(localStorage.getItem('RASD_DROPPED_OPS') || '[]');
          const add = droppedOps.map(d => ({ ts: Date.now(), path: d.path, status: d.status, entry: d.item.entry }));
          localStorage.setItem('RASD_DROPPED_OPS', JSON.stringify(prev.concat(add).slice(-100)));
        } catch (e) {}
      }
    }

    DB.rev = nextRev;
    loadedCloudRev = nextRev;
    retryAttemptCount = 0;
    isOfflineMode = false;
    saveOfflineMetaOnly();
    idbSaveSnapshot(DB);
    idbSaveSession();
    updateConnectionAndQueueUI();

    if (sessionExpired) {
      lastSaveErrorReason = 'انتهت الجلسة — سجّل الدخول من جديد';
      setSyncStatus('sync-offline', '⚠️ انتهت الجلسة — سجّل الدخول من جديد');
    } else if (networkError) {
      lastSaveErrorReason = 'تعذر الاتصال بالشبكة';
      setSyncStatus('sync-offline', '📴 تعذر الاتصال — ستُرسل التعديلات عند رجوع الشبكة');
    } else if (rulesRejected) {
      lastSaveErrorReason = 'مرفوض من قواعد الأمان';
      setSyncStatus('sync-conflict', '⚠️ ' + rulesRejected + ' تعديل مرفوض ولم يُحفظ');
    } else {
      lastSaveErrorReason = '';
      setSyncStatus('sync-ok', '🟢 متصل بالسحابة');
    }
    updateSaveBanner();
    if (seatIndexDirty && !sessionExpired && !networkError) {
      seatIndexDirty = false;
      try { await refreshSeatIndex(false); } catch (e) {}
    }
    if (!sessionExpired && !networkError && pendingPatchQueue.length > 0) {
      clearTimeout(retryTimer);
      retryTimer = setTimeout(flushPatchQueue, 800);
    }
  } catch (err) {
    // تصنيف سبب الفشل بوضوح للمستخدم (الملاحظتان ٤ و٢٤)
    if (err.permissionDenied || err.httpStatus === 403) {
      lastSaveErrorReason = 'مرفوض من قواعد الأمان';
      setSyncStatus('sync-offline', '🔒 مرفوض من قواعد الأمان');
    } else if (err.httpStatus === 401) {
      lastSaveErrorReason = 'انتهت الجلسة — سجّل الدخول من جديد';
      setSyncStatus('sync-offline', '⚠️ انتهت الجلسة — سجّل الدخول من جديد');
      updateSaveBanner();
      isFlushingQueue = false;
      return;
    } else {
      lastSaveErrorReason = 'تعذر الاتصال بالشبكة';
    }

    if (typeof navigator !== 'undefined' && navigator.onLine === false) {
      isOfflineMode = true;
    }
    retryAttemptCount++;
    const delayMs = Math.min(30000, 1500 * Math.pow(2, retryAttemptCount - 1));
    setSyncStatus('sync-offline', `⚠️ لم يُحفظ (${lastSaveErrorReason}) — إعادة المحاولة خلال ${toAr(Math.round(delayMs / 1000))} ث`);
    updateConnectionAndQueueUI();
    clearTimeout(retryTimer);
    retryTimer = setTimeout(flushPatchQueue, delayMs);
  } finally {
    isFlushingQueue = false;
  }
}


// تقسيم الباتش إلى مجموعات حسب (المجموعة + المفتاح) لأن قواعد الأمان بتسمح بالكتابة على مستوى السجل
function groupPatchByRecord(patch) {
  const groups = new Map();
  for (const [path, value] of Object.entries(patch || {})) {
    const parts = String(path).split('/');
    const groupKey = parts.length > 1 ? parts.slice(0, 2).join('/') : parts[0];
    const relKey = parts.length > 2 ? parts.slice(2).join('/') : null;
    if (!groups.has(groupKey)) groups.set(groupKey, { path: groupKey, body: {}, scalar: undefined });
    const g = groups.get(groupKey);
    if (relKey === null) g.scalar = value; else g.body[relKey] = value;
  }
  const out = [];
  for (const g of groups.values()) {
    if (g.scalar !== undefined) {
      // سجل كامل + حقول فرعية لنفس السجل: يُرسل السجل كامل (PUT) مع دمج الحقول الفرعية
      // وإلا فُقد السجل وبقيت حقول فقط، فترفضه القواعد (sid/t/sc أو sid/date/st ناقصة)
      let body = g.scalar;
      if (body && typeof body === 'object' && !Array.isArray(body)) {
        const extraKeys = Object.keys(g.body).filter(k => !k.includes('/'));
        if (extraKeys.length) {
          body = Object.assign({}, body);
          extraKeys.forEach(k => { body[k] = g.body[k]; });
        }
      }
      out.push({ path: g.path, body: body, method: 'PUT' });
    } else {
      out.push({ path: g.path, body: g.body, method: 'PATCH' });
    }
  }
  return out;
}


// ---------- مسار ولي الأمر تحت قواعد الأمان ----------
function cloudUrl(path) {
  const withJson = /\.json(\?|$)/.test(path) ? path : (path.includes('?') ? path.replace('?', '.json?') : path + '.json');
  const sep = withJson.includes('?') ? '&' : '?';
  return `${FIREBASE_BASE_URL}/${withJson}${sep}${(getAuthQuery() || '?').replace(/^\?/, '')}`;
}

async function cloudGet(path) {
  try {
    const r = await fetch(cloudUrl(path));
    if (!r.ok) return null;
    return await r.json();
  } catch (e) { return null; }
}

async function cloudPut(path, value) {
  try {
    const r = await fetch(cloudUrl(path), { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(value) });
    return { ok: r.ok, status: r.status };
  } catch (e) { return { ok: false, status: 0 }; }
}

// دخول ولي الأمر: رقم الجلوس + الكود، والتحقق من الـhash على السيرفر عبر كتابة parentIndex
async function parentCloudLogin(seat, code) {
  // جلسة ولي الأمر جلسة مستقلة تماماً: لا تُكتب parentIndex أبداً على جلسة موظف،
  // وإلا اعتُبر حساب الموظف ولي أمر لاحقاً ومُنع من الدخول.
  if (!AUTH_SESSION.idToken || !AUTH_SESSION.isAnonymous) {
    AUTH_SESSION = { idToken: null, refreshToken: null, uid: null, email: null, expiresAt: 0, isAnonymous: false };
    await idbClearSession();
    try {
      await firebaseSignInAnonymous();
    } catch (e) {
      return { ok: false, reason: 'no_session' };
    }
    if (!AUTH_SESSION.idToken || !AUTH_SESSION.isAnonymous) return { ok: false, reason: 'no_session' };
  }
  const idx = await cloudGet(`seatIndex/${encodeURIComponent(seat)}.json`);
  if (!idx || idx.sid == null || idx.pid == null || !idx.pkey) return { ok: false, reason: 'not_found' };
  let salt = await cloudGet(`parents/${encodeURIComponent(idx.pkey)}/salt.json`);
  let codeHash = null;
  if (salt) {
    codeHash = await hashSecretWithSalt(code, salt);
  } else {
    const legacy = await cloudGet(`parents/${encodeURIComponent(idx.pkey)}/code.json`);
    if (!legacy || String(legacy) !== String(code)) return { ok: false, reason: 'bad_code' };
    salt = generateSalt();
    codeHash = await hashSecretWithSalt(code, salt);
    await cloudPut(`parents/${encodeURIComponent(idx.pkey)}/salt`, salt);
    await cloudPut(`parents/${encodeURIComponent(idx.pkey)}/codeHash`, codeHash);
    await cloudPut(`parents/${encodeURIComponent(idx.pkey)}/code`, null);
  }
  // حد محاولات على السيرفر: العدّاد تصاعدي والقواعد بترفض بعد ٥ محاولات
  const seatKey = encodeURIComponent(seat);
  const guard = await cloudGet(`pguard/${seatKey}.json`);
  const nowMs = Date.now();
  const prevN = (guard && guard.until && nowMs < Number(guard.until)) ? Number(guard.n || 0) : 0;
  const nextN = prevN + 1;
  if (nextN > 5) return { ok: false, reason: 'locked', retryAfterMs: Math.max(0, Number(guard.until || 0) - nowMs) };
  const guardWrite = await cloudPut(`pguard/${seatKey}.json`, { n: nextN, until: nowMs + 15 * 60 * 1000 });
  if (!guardWrite.ok) {
    // لو القواعد لسه ما نُشرتش، منمنعش الدخول — الحد يتفعّل بعد نشر قواعد pguard
    try { console.warn('RASD_PGUARD_UNAVAILABLE', guardWrite.status); } catch (e) {}
  }
  const write = await cloudPut(`parentIndex/${encodeURIComponent(AUTH_SESSION.uid)}.json`, {
    pid: Number(idx.pid), pkey: String(idx.pkey), sid: Number(idx.sid), seat: String(seat), codeHash
  });
  if (!write.ok) return { ok: false, reason: 'bad_code' };
  return { ok: true, sid: Number(idx.sid), pid: Number(idx.pid), pkey: String(idx.pkey) };
}

// تحميل بيانات ولي الأمر: طلابه فقط بالـquery + المجموعات العامة
async function loadParentData(pi) {
  const sid = Number(pi.sid);
  const common = {};
  await Promise.all(['classes', 'subj', 'types', 'days', 'set', 'seq', 'rev', 'wts', 'grades', 'rules', 'tpl'].map(async c => {
    const v = await cloudGet(`${c}.json`);
    if (v != null) common[c] = v;
  }));
  // لو القاعدة بدون فهارس (قواعد مفتوحة) الاستعلام بيرجع null، فنقرأ المجموعة ونفلتر محليًا
  const q = async (col, field) => {
    const byQuery = await cloudGet(`${col}.json?orderBy=${encodeURIComponent('"' + field + '"')}&equalTo=${sid}`);
    if (byQuery) return byQuery;
    const all = await cloudGet(`${col}.json`);
    if (!all || typeof all !== 'object') return null;
    const filtered = {};
    for (const [k, v] of Object.entries(all)) {
      if (v && String(v[field]) === String(sid)) filtered[k] = v;
    }
    return filtered;
  };
  const [students, enr, ps, rec, ass, periodRec, parentRec, exc] = await Promise.all([
    q('students', 'id'), q('enr', 'sid'), q('ps', 'sid'),
    q('rec', 'sid'), q('ass', 'sid'), q('periodRec', 'sid'),
    cloudGet(`parents/${encodeURIComponent(pi.pkey)}.json`), q('excuseReqs', 'sid')
  ]);
  const merged = { ...common };
  if (students) merged.students = students;
  if (enr) merged.enr = enr;
  if (ps) merged.ps = ps;
  if (rec) merged.rec = rec;
  if (ass) merged.ass = ass;
  if (periodRec) merged.periodRec = periodRec;
  if (exc) merged.excuseReqs = exc;
  if (parentRec) merged.parents = { [pi.pkey]: parentRec };
  return merged;
}


// يضيف cls (نص) لكل سجل حضور/درجات، ويحفظ اسم ولي الأمر في parentNames
function decorateRecordPatch(patch) {
  const out = { ...patch };
  for (const [path, val] of Object.entries(patch || {})) {
    if (val === null || val === undefined) continue;
    if ((path.startsWith('rec/') || path.startsWith('ass/') || path.startsWith('periodRec/')) && val && typeof val === 'object' && val.sid != null) {
      const cid = classIdForStudent(val.sid);
      if (cid != null) out[`${path}/cls`] = String(cid);
    }
    if (path.startsWith('parents/') && val && typeof val === 'object' && val.name) {
      out[`parentNames/${val.id != null ? val.id : path.split('/')[1]}`] = val.name;
    }
  }
  return out;
}

function classIdForStudent(sid) {
  const fromEnr = (DB && DB.enr || []).find(e => String(e.sid) === String(sid) && !e.archived);
  if (fromEnr && fromEnr.cid != null) return fromEnr.cid;
  const fromIndex = (DB && DB.enrBySid || {})[String(sid)];
  return fromIndex != null ? fromIndex : null;
}


// ---------- فهرس المقاعد: رقم الجلوس → الطالب وولي أمره (لازم لدخول ولي الأمر) ----------
function computeSeatIndexEntries() {
  const entries = {};
  for (const e of DB && DB.enr || []) {
    if (!e || e.seat == null || e.archived) continue;
    const link = (DB.ps || []).find(l => String(l.sid) === String(e.sid));
    if (!link) continue;
    const par = (DB.parents || []).find(pp => String(pp.id) === String(link.pid));
    if (!par) continue;
    const resolved = resolveCloudKey(`parents/${par.id}`);
    const pkey = resolved.split('/')[1] || String(par.id);
    entries[String(e.seat)] = { sid: Number(e.sid), pid: Number(par.id), pkey: String(pkey) };
  }
  return entries;
}

// يكتب الفروق فقط، فيبقى آمن يتنفذ في كل دخول موظف
async function refreshSeatIndex(force) {
  if (!DB || !AUTH_SESSION.idToken || isOfflineMode) return { written: 0 };
  const expected = computeSeatIndexEntries();
  const current = DB.seatIndex || {};
  const patch = {};
  for (const [seat, val] of Object.entries(expected)) {
    const cur = current[seat];
    if (force || !cur || String(cur.sid) !== String(val.sid) || String(cur.pid) !== String(val.pid) || String(cur.pkey) !== String(val.pkey)) {
      patch[`seatIndex/${seat}`] = val;
    }
  }
  const count = Object.keys(patch).length;
  if (!count) return { written: 0 };
  for (const [path, val] of Object.entries(patch)) {
    const res = await cloudPut(path, val);
    if (!res.ok) return { written: 0, failed: path, status: res.status };
  }
  DB.seatIndex = { ...current, ...expected };
  return { written: count };
}


// ترحيل أكواد أولياء الأمور النصية إلى salt+codeHash (يشغلها الأدمن مرة واحدة)
async function migratePlaintextParentCodes() {
  const parents = DB && DB.parents || [];
  let migrated = 0, failed = 0;
  for (const p of parents) {
    if (p.codeHash || !p.code) continue;
    const resolved = resolveCloudKey(`parents/${p.id}`);
    const pkey = resolved.split('/')[1] || String(p.id);
    const salt = generateSalt();
    const codeHash = await hashSecretWithSalt(String(p.code), salt);
    const r1 = await cloudPut(`parents/${pkey}/salt`, salt);
    const r2 = await cloudPut(`parents/${pkey}/codeHash`, codeHash);
    const r3 = await cloudPut(`parents/${pkey}/code`, null);
    if (r1.ok && r2.ok && r3.ok) { migrated++; p.salt = salt; p.codeHash = codeHash; delete p.code; } else { failed++; }
  }
  return { migrated, failed, total: parents.length };
}

function retryQueuedWrites() {
  clearTimeout(retryTimer);
  flushPatchQueue();
}

// دمج السحابة مع التعديلات المحلية عبر كافة المجموعات حسب المعرف والطابع الزمني (الملاحظة ١٥)
async function fetchAndMergeCloudConflict() {
  try {
    const fetched = await fetchCloudCollections();
    if (!fetched.ok) return false;
    const rawCloud = fetched.data;
    const cloudDB = normalizeCloudDB(rawCloud);
    if (!cloudDB) return false;

    const mergeById = (cloudArr, localArr, keyFn) => {
      const map = new Map();
      (cloudArr || []).forEach(item => map.set(keyFn(item), item));
      (localArr || []).forEach(localItem => {
        const k = keyFn(localItem);
        const cloudItem = map.get(k);
        if (!cloudItem || (localItem.updatedAt || 0) > (cloudItem.updatedAt || 0)) {
          map.set(k, localItem);
        }
      });
      return Array.from(map.values());
    };

    cloudDB.rec = mergeById(cloudDB.rec, DB.rec, r => r.id || `${r.sid}_${r.date}`);
    cloudDB.periodRec = mergeById(cloudDB.periodRec, DB.periodRec, r => r.id || `${r.sid}_${r.date}_p${r.period}`);
    cloudDB.ass = mergeById(cloudDB.ass, DB.ass, a => a.id || `${a.sid}_${a.subjId || 1}_${a.t}_${a.wk}`);
    cloudDB.students = mergeById(cloudDB.students, DB.students, s => String(s.id));
    cloudDB.parents = mergeById(cloudDB.parents, DB.parents, p => String(p.id));
    cloudDB.enr = mergeById(cloudDB.enr, DB.enr, e => String(e.sid));
    cloudDB.ps = mergeById(cloudDB.ps, DB.ps, l => l.id || `${l.pid}_${l.sid}`);
    cloudDB.users = mergeById(cloudDB.users, DB.users, u => String(u.id));
    cloudDB.excuseReqs = mergeById(cloudDB.excuseReqs, DB.excuseReqs, r => String(r.id));
    cloudDB.notices = mergeById(cloudDB.notices, DB.notices, n => String(n.id));
    cloudDB.closed = { ...(cloudDB.closed || {}), ...(DB.closed || {}) };
    cloudDB.seq = Math.max(Number(cloudDB.seq || 0), Number(DB.seq || 0));

    DB = cloudDB;
    rebuildCloudKeyMap(rawCloud);
    loadedCloudRev = cloudDB.rev;
    captureProtectedAdminSnapshot();
    return true;
  } catch (e) {
    return false;
  }
}

// تحميل البيانات للقراءة فقط عند بدء التشغيل مع حماية وضع القراءة فقط عند الفشل (الملاحظة ١٨)
// تحميل نسخة الجهاز عند تعذر الوصول للسحابة: يفتح التطبيق بكل بياناته ويبقى الطابور للإرسال لاحقًا
async function loadOfflineFallback() {
  const snap = await idbLoadSnapshot();
  const queued = await idbLoadAllOperations();
  if (!snap) {
    loadedCloudRev = 0;
    isReadOnlyOffline = true;
    setSyncStatus('sync-offline', '🔒 تعذر الاتصال ولا توجد نسخة محفوظة على هذا الجهاز');
    return false;
  }
  DB = snap;
  loadedCloudRev = Number(snap.rev || 0) || 1;
  isReadOnlyOffline = false;
  isOfflineMode = true;
  pendingPatchQueue = (queued || []).map(op => ({ entry: op.patch, ts: op.ts, opId: op.opId }));
  updateConnectionAndQueueUI();
  setSyncStatus('sync-offline', `⚫ أوفلاين — ${toAr(pendingPatchQueue.length)} تعديل محفوظ على الجهاز`);
  return true;
}


// قراءة القاعدة مجموعةً مجموعة (قواعد الأمان تمنع قراءة الجذر كله)
const CLOUD_COLLECTIONS = ['students', 'enr', 'parents', 'ps', 'rec', 'ass', 'classes', 'subj', 'types', 'wts',
  'grades', 'days', 'set', 'rules', 'tpl', 'issued', 'closed', 'gradeClose', 'reopenReqs', 'audit', 'auditArchives', 'archives',
  'notices', 'excuseReqs', 'users', 'seq', 'rev', 'staffIndex', 'parentIndex', 'enrBySid', 'seatIndex'];

async function fetchCloudCollections() {
  const data = {};
  const denied = [];
  await Promise.all(CLOUD_COLLECTIONS.map(async col => {
    try {
      const res = await fetch(`${FIREBASE_BASE_URL}/${col}.json${getAuthQuery()}`);
      if (res.ok) {
        const val = await res.json();
        if (val !== null && val !== undefined) data[col] = val;
      } else {
        denied.push(col);
      }
    } catch (e) {
      denied.push(col);
    }
  }));
  cloudDeniedCollections = denied;
  const ok = !!(data.users || data.students);
  return { ok, data, denied };
}

async function initCloudDB() {
  try {
    const metaRaw = localStorage.getItem(OFFLINE_META_KEY);
    if (metaRaw) {
      const meta = JSON.parse(metaRaw);
      const schoolEl = document.getElementById('brand-school-name');
      if (schoolEl && meta.schoolName) schoolEl.textContent = meta.schoolName;
    }
  } catch (e) {}

  if (window.location.search) {
    window.history.replaceState({}, document.title, window.location.pathname);
  }

  await idbLoadConflicts();

  if (!AUTH_SESSION.idToken) {
    const savedSession = await idbLoadSession();
    if (savedSession && savedSession.idToken) {
      AUTH_SESSION = {
        idToken: savedSession.idToken,
        refreshToken: savedSession.refreshToken || null,
        uid: savedSession.uid,
        email: savedSession.email,
        expiresAt: savedSession.expiresAt || 0,
        isAnonymous: !!savedSession.isAnonymous
      };
      // جلسة محفوظة لكن منتهية: لا نرسل أي طلب بالقاعدة قبل التجديد،
      // وإلا يرجع 401 في الكونسول قبل تسجيل الدخول
      const sessionValid = await ensureValidAuthToken();
      if (!sessionValid) {
        AUTH_SESSION = { idToken: null, refreshToken: null, uid: null, email: null, expiresAt: 0, isAnonymous: false };
        await idbClearSession();
        setSyncStatus('sync-loading', '🔒 بانتظار تسجيل الدخول للاتصال بالسحابة');
        return;
      }
    } else {
      setSyncStatus('sync-loading', '🔒 بانتظار تسجيل الدخول للاتصال بالسحابة');
      return;
    }
  }

  // جلسة ولي أمر: بياناته فقط بالـquery (قواعد الأمان تمنع قراءة القاعدة كلها)
  // الشرط isAnonymous ضروري: سجل parentIndex قديم على حساب موظف لا يحوّله إلى ولي أمر
  if (AUTH_SESSION.uid && AUTH_SESSION.isAnonymous) {
    const pi = await cloudGet(`parentIndex/${encodeURIComponent(AUTH_SESSION.uid)}.json`);
    if (pi && pi.sid != null) {
      try {
        setSyncStatus('sync-loading', '⏳ جارٍ جلب بيانات الطالب...');
        const rawParent = await loadParentData(pi);
        DB = normalizeCloudDB(rawParent);
        rebuildCloudKeyMap(rawParent);
        loadedCloudRev = DB.rev || 1;
        isReadOnlyOffline = false;
        isOfflineMode = false;
        saveOfflineMetaOnly();
        await idbSaveSnapshot(DB);
        await idbSaveSession();
        setSyncStatus('sync-ok', '🟢 متصل بالسحابة');
      } catch (e) {
        await loadOfflineFallback();
      }
      return;
    }
  }

  try {
    setSyncStatus('sync-loading', '⏳ جارٍ جلب البيانات من السحابة...');
    const fetched = await fetchCloudCollections();
    if (fetched.ok) {
      const cloudData = fetched.data;
      if (cloudData && (cloudData.users || cloudData.students)) {
        DB = normalizeCloudDB(cloudData);
        rebuildCloudKeyMap(cloudData);
        loadedCloudRev = DB.rev || 1;
        captureProtectedAdminSnapshot();
        isReadOnlyOffline = false;
        isOfflineMode = false;
        saveOfflineMetaOnly();
        await idbSaveSnapshot(DB);
        await idbSaveSession();

        // أي تعديلات محفوظة من جلسة سابقة تُرسل الآن بالترتيب
        const queued = await idbLoadAllOperations();
        if (queued.length) {
          pendingPatchQueue = queued.map(op => ({ entry: op.patch, ts: op.ts, opId: op.opId }));
          updateConnectionAndQueueUI();
          flushPatchQueue();
        } else {
          setSyncStatus('sync-ok', '🟢 متصل بالسحابة');
        }
        // صيانة فهرس المقاعد في الخلفية (يكتب الفروق فقط)
        try { refreshSeatIndex(false); } catch (e) {}
      } else {
        DB = generateCleanSchoolDatabase('مدرسة النور الإعدادية', '٢٠٢٦ / ٢٠٢٧');
        loadedCloudRev = 0;
        isReadOnlyOffline = true;
        setSyncStatus('sync-offline', '🔒 وضع القراءة فقط — قاعدة البيانات فارغة أو بانتظار التهيئة');
      }
    } else {
      await loadOfflineFallback();
    }
  } catch (err) {
    await loadOfflineFallback();
  }

  const schoolEl = document.getElementById('brand-school-name');
  if (schoolEl && DB && DB.set && DB.set.schoolName) {
    schoolEl.textContent = DB.set.schoolName;
  }
}

async function pullLatestFromCloud() {
  if (hasUnsavedChanges()) {
    alert('توجد تعديلات لم تُحفظ بعد في السحابة. انتظر اكتمال الحفظ قبل التحديث.');
    return;
  }
  await initCloudDB();
  if (typeof renderApp === 'function') renderApp();
}

window.addEventListener('beforeunload', e => {
  if (hasUnsavedChanges()) {
    e.preventDefault();
    e.returnValue = '';
  }
});


