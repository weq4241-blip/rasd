// =========================================================================
// طبقة البيانات السحابية لنظام «رصد» (Firebase Realtime Database + LocalStorage)
// الرابط السحابي: https://rased-school-default-rtdb.europe-west1.firebasedatabase.app
// =========================================================================

const FIREBASE_DB_URL = "https://rased-school-default-rtdb.europe-west1.firebasedatabase.app/rasd_v2.json";
const LOCAL_CACHE_KEY = "RASD_CLOUD_CACHE_V3";

const AR_DIGITS = ['٠', '١', '٢', '٣', '٤', '٥', '٦', '٧', '٨', '٩'];
const toAr = x => x === null || x === undefined ? '' : String(x).replace(/\d/g, d => AR_DIGITS[d]);
const fmtDec = x => toAr((Math.round(x * 10) / 10).toFixed(1)).replace('.', '٫');

const ymd = d => d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
const TODAY = ymd(new Date());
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

function generateSeedDatabase() {
  let r = 11;
  const rand = () => (r = r * 16807 % 2147483647) / 2147483647;

  const db = {
    users: [
      { id: 1, login: 'mona.abdulrahman', pw: '12345678', role: 'teacher', name: 'أ. منى عبد الرحمن', active: true, subjId: 1, classIds: [1, 2, 3, 4] },
      { id: 2, login: 'wakeel.ahmed', pw: '12345678', role: 'agent', name: 'أ. أحمد الوكيل', active: true },
      { id: 3, login: 'sami.abdelhakim', pw: '12345678', role: 'manager', name: 'أ. سامي عبد الحكيم', active: true },
      { id: 4, login: 'hala.fathy', pw: '12345678', role: 'admin', name: 'م. هالة فتحي', active: true }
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
      { id: 1, title: 'موعد اعتماد درجات الشهر الأول', body: 'يرجى من جميع السادة المعلمين استكمال رصد التقييم الأسبوعي والنشاط قبل نهاية يوم الخميس.', by: 'أ. سامي عبد الحكيم', date: TODAY, ackBy: [] }
    ],
    archives: [],
    ass: [],
    audit: [
      { t: Date.now(), u: 'م. هالة فتحي', tb: 'تهيئة السحابة', f: 'النظام', o: '—', n: 'تشغيل الإصدار المتكامل لنظام رصد' }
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
      termStart: addDays(TODAY, -59),
      schoolName: 'مدرسة النور الإعدادية',
      academicYear: '٢٠٢٦ / ٢٠٢٧',
      timeLockEnabled: false,
      lockStart: '07:00',
      lockEnd: '15:00'
    },
    days: [],
    tpl: [
      { id: 1, type: 'g', name: 'نموذج المدرسة الرسمي', ver: 1, weeks: 3, rows: 0, pr: 30, head: 'مدرسة النور الإعدادية — إدارة غياب الطلاب ودرجاتهم «رصد»', foot: 'توقيع المعلم|اعتماد الوكيل|مدير المدرسة' },
      { id: 2, type: 'a', name: 'سجل غياب ثلاثة أسابيع', ver: 1, weeks: 3, rows: 0, pr: 30, head: 'مدرسة النور الإعدادية — سجل رصد الغياب', foot: 'المعلم|موجه المادة|مدير المدرسة' }
    ]
  };

  for (let i = 180; i >= 0; i--) {
    const d = addDays(TODAY, -i);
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
      db.students.push({
        id,
        name: nm,
        dob: (2012 + k % 2) + '-' + String(1 + k % 12).padStart(2, '0') + '-' + String(1 + k % 27).padStart(2, '0'),
        st: 'نشط',
        chronic: k % 9 === 4
      });
      db.enr.push({ sid: id, cid: ci + 1, seat: base[ci] + 23 + i });
      db.parents.push({ id, name: 'ولي أمر ' + nm.split(' ').slice(-1)[0], phone: '010000' + (1000 + k), code: String(472910 + k) });
      db.ps.push({ pid: id, sid: id, main: true });
    }
  });

  db.students.forEach(s => {
    const c = db.enr.find(e => e.sid === s.id).cid;
    db.days.forEach(d => {
      if (d.date === TODAY && c === 3) return;
      const p = s.chronic ? 0.2 : 0.04;
      const x = rand();
      let st = x < p ? (rand() < 0.3 ? 'بعذر' : 'غائب') : x < p + 0.03 ? 'متأخر' : null;
      if (st) {
        db.rec.push({
          id: ++db.seq,
          sid: s.id,
          uid: 1,
          date: d.date,
          st,
          reason: st === 'بعذر' ? 'عذر طبي' : (rand() < 0.4 ? 'مرض' : ''),
          note: ''
        });
      }
    });

    const a = Math.max(0.4, 0.55 + rand() * 0.45 - (s.chronic ? 0.15 : 0));
    const sc = (t, mx) => Math.round(mx * Math.min(1, Math.max(0, a + (rand() - 0.5) * 0.25)));
    [1, 2, 3].forEach(subjId => {
      const shift = subjId === 1 ? 0 : (subjId === 2 ? 1 : -1);
      [1, 2, 3].forEach(w => db.ass.push({ sid: s.id, subjId, t: 1, wk: w, sc: Math.min(10, Math.max(0, sc(1, 10) + shift)), date: addDays(TODAY, -7 * (4 - w)) }));
      db.ass.push(
        { sid: s.id, subjId, t: 3, wk: 1, sc: Math.min(10, Math.max(0, sc(3, 10) + shift)), date: addDays(TODAY, -9) },
        { sid: s.id, subjId, t: 4, wk: 1, sc: Math.min(20, Math.max(0, sc(4, 20) + shift)), date: addDays(TODAY, -14) },
        { sid: s.id, subjId, t: 5, wk: 1, sc: Math.min(40, Math.max(0, sc(5, 40) + shift * 2)), date: addDays(TODAY, -5) }
      );
    });
  });

  db.classes.forEach(c => db.days.forEach(d => {
    if (!(d.date === TODAY && c.id === 3)) db.closed[c.id + '_' + d.date] = true;
  }));

  return db;
}

function generateCleanSchoolDatabase(schoolName, academicYear) {
  const db = generateSeedDatabase();
  db.set.schoolName = schoolName || 'مدرستي';
  db.set.academicYear = academicYear || '٢٠٢٦ / ٢٠٢٧';
  db.students = [];
  db.enr = [];
  db.parents = [];
  db.ps = [];
  db.rec = [];
  db.periodRec = [];
  db.excuseReqs = [];
  db.ass = [];
  db.closed = {};
  db.issued = [];
  db.tpl.forEach(t => {
    t.head = db.set.schoolName + ' — ' + (t.type === 'g' ? 'إدارة غياب الطلاب ودرجاتهم «رصد»' : 'سجل رصد الغياب');
  });
  db.audit = [
    { t: Date.now(), u: 'مسؤول النظام', tb: 'تهيئة فعلية', f: 'قاعدة البيانات', o: 'بيانات تجريبية', n: 'بدء تشغيل نظيف لـ ' + db.set.schoolName }
  ];
  return db;
}

let DB = null;
let syncTimer = null;

function setSyncStatus(state, text) {
  const el = document.getElementById('cloud-sync-badge');
  if (!el) return;
  el.className = 'sync-badge ' + state;
  el.textContent = text;
}

function saveDB(immediateCloud = false) {
  if (!DB) return;
  try {
    localStorage.setItem(LOCAL_CACHE_KEY, JSON.stringify(DB));
  } catch (e) {}

  setSyncStatus('sync-loading', '⏳ جارٍ الحفظ في السحابة...');
  clearTimeout(syncTimer);
  const pushToCloud = async () => {
    try {
      const res = await fetch(FIREBASE_DB_URL, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(DB)
      });
      if (res.ok) {
        setSyncStatus('sync-ok', '🟢 متزامن مع السحابة');
      } else {
        setSyncStatus('sync-offline', '⚠️ حفظ محلي (تعذر الوصول للسحابة)');
      }
    } catch (err) {
      setSyncStatus('sync-offline', '⚠️ وضع عدم الاتصال (محفوظ محلياً)');
    }
  };

  if (immediateCloud) pushToCloud();
  else syncTimer = setTimeout(pushToCloud, 400);
}

async function initCloudDB() {
  try {
    const localRaw = localStorage.getItem(LOCAL_CACHE_KEY);
    if (localRaw) DB = JSON.parse(localRaw);
  } catch (e) {}

  if (!DB) {
    DB = generateSeedDatabase();
  }

  try {
    setSyncStatus('sync-loading', '⏳ جارٍ جلب البيانات من السحابة...');
    const res = await fetch(FIREBASE_DB_URL);
    if (res.ok) {
      const cloudData = await res.json();
      if (cloudData && cloudData.users) {
        cloudData.users = Object.values(cloudData.users || {}).map(u => ({
          ...u,
          classIds: u.classIds ? Object.values(u.classIds) : []
        }));
        cloudData.subj = Object.values(cloudData.subj || {});
        cloudData.classes = Object.values(cloudData.classes || {});
        cloudData.students = Object.values(cloudData.students || {});
        cloudData.enr = Object.values(cloudData.enr || {});
        cloudData.parents = Object.values(cloudData.parents || {});
        cloudData.ps = Object.values(cloudData.ps || {});
        cloudData.rec = Object.values(cloudData.rec || {});
        cloudData.periodRec = Object.values(cloudData.periodRec || {});
        cloudData.excuseReqs = Object.values(cloudData.excuseReqs || {});
        cloudData.notices = Object.values(cloudData.notices || {}).map(n => ({
          ...n,
          ackBy: n.ackBy ? Object.values(n.ackBy) : []
        }));
        cloudData.archives = Object.values(cloudData.archives || {});
        cloudData.ass = Object.values(cloudData.ass || {});
        cloudData.audit = Object.values(cloudData.audit || {});
        cloudData.issued = Object.values(cloudData.issued || {});
        cloudData.types = Object.values(cloudData.types || {});
        cloudData.wts = Object.values(cloudData.wts || {});
        cloudData.grades = Object.values(cloudData.grades || {});
        cloudData.days = Object.values(cloudData.days || {});
        cloudData.tpl = Object.values(cloudData.tpl || {});
        cloudData.closed = cloudData.closed || {};
        DB = cloudData;
        localStorage.setItem(LOCAL_CACHE_KEY, JSON.stringify(DB));
        setSyncStatus('sync-ok', '🟢 متصل بالسحابة');
      } else {
        await saveDB(true);
      }
    }
  } catch (err) {
    setSyncStatus('sync-offline', '⚠️ يعمل محلياً (تحقق من الإنترنت)');
  }

  const schoolEl = document.getElementById('brand-school-name');
  if (schoolEl && DB.set && DB.set.schoolName) {
    schoolEl.textContent = DB.set.schoolName;
  }

  const params = new URLSearchParams(window.location.search);
  const qSeat = params.get('seat');
  const qCode = params.get('code');
  if (qSeat && qCode && typeof switchLoginTab === 'function') {
    switchLoginTab('parent');
    const seatInp = document.getElementById('parent-seat');
    const codeInp = document.getElementById('parent-code');
    if (seatInp && codeInp) {
      seatInp.value = qSeat;
      codeInp.value = qCode;
    }
  }
}

async function pullLatestFromCloud() {
  await initCloudDB();
  if (typeof renderApp === 'function') renderApp();
}
