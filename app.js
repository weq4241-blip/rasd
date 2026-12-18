// =========================================================================
// نظام «رصد» السحابي المتكامل — الإصدار المؤمّن والمحدّث (app.js)
// =========================================================================

let U = null;
let P = null;
let currentView = 'home';
let deferredPrompt = null;
let inactivityTimer = null;
const SESSION_TIMEOUT_MS = 20 * 60 * 1000; // مهلة الخمول: 20 دقيقة

const COMMON_WEAK_PASSWORDS = [
  '12345678', '123456789', '1234567890', 'password', 'password123',
  'qwerty123', '11111111', '00000000', 'admin123', 'rasd1234', 'school123'
];

let state = {
  cid: 3,
  subjFilter: 1,
  tid: 1,
  wk: 4,
  period: 0, // 0 = رصد اليوم الكامل، 1..7 = رقم الحصة الدراسية
  rp: 'g',
  tp: {},
  tty: 'g',
  tid2: 0,
  searchQuery: '',
  focusedRowIdx: 0,
  certSid: null,
  und: [],
  msg: '',
  err: '',
  w: null,
  g: null,
  imp: null,
  impTxt: '',
  stuPage: 1,
  attPage: 1,
  auditPage: 1,
  pageSize: 30
};

// =========================================================================
// دوال الحماية من ثغرات XSS والتحقق من الصلاحيات في طبقة البيانات
// =========================================================================
function escapeHtml(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function validateNewPasswordStrength(pw) {
  if (!pw || pw.length < 8) {
    return 'كلمة المرور يجب أن تكون ٨ أحرف على الأقل';
  }
  if (COMMON_WEAK_PASSWORDS.includes(pw.toLowerCase())) {
    return 'كلمة المرور شائعة وضعيفة — اختر كلمة مرور أقوى';
  }
  return null;
}

// =========================================================================
// حماية أعلى مسؤول نظام: لا تعديل على بياناته ولا سحب صلاحية ولا حذف — ولا من نفسه
// =========================================================================
const FEATURE_TIME_LOCK = false;
const FEATURE_NOTICES = false; // القفل الزمني للرصد: غير موجود في ملفات المشروع (مخفي ومعطّل)
const PROTECTED_ADMIN_LOGIN = 'omer.malah';
const isProtectedAdmin = u => !!u && String(u.login || '').trim().toLowerCase() === PROTECTED_ADMIN_LOGIN;
// قواعد الأمان تتحقق من الفصل عبر classIds[cls] === true (خريطة)، لا قائمة أرقام
const classIdsMap = ids => {
  const m = {};
  (Array.isArray(ids) ? ids : []).forEach(c => { if (c !== null && c !== undefined && c !== '') m[String(c)] = true; });
  return m;
};
const PROTECTED_ADMIN_MSG = 'حساب أعلى مسؤول النظام (عمر الملاح) محمي — لا يمكن تعديل بياناته أو إيقافه أو حذفه';

// التحقق الصارم من الصلاحيات قبل أي عملية تعديل في البيانات
function assertCanWrite(actionType, targetCid = null, targetSubjId = null) {
  if (typeof isReadOnlyOffline !== 'undefined' && isReadOnlyOffline) {
    throw new Error('التطبيق في وضع القراءة فقط حالياً — تعذر الاتصال بالسحابة');
  }
  if (P) {
    if (actionType !== 'parent_excuse') {
      throw new Error('غير مصرح لولي الأمر بتنفيذ هذا الإجراء');
    }
    return true;
  }
  if (!U || U.active === false) {
    throw new Error('الجلسة غير صالحة أو الحساب موقوف');
  }
  if (U.mustChangePw && actionType !== 'self_password') {
    throw new Error('يجب تغيير كلمة المرور الأولية أولاً قبل استخدام النظام');
  }
  const role = U.role;
  if (actionType === 'self_password') return true;

  // الدرجات: للمعلم والوكيل فقط — مسؤول النظام (بأي مستوى) لا يعدّل الدرجات
  if (actionType === 'grades') {
    if (role === 'agent') return true;
    if (role !== 'teacher') {
      throw new Error('تعديل الدرجات مقصور على المعلم والوكيل — مسؤول النظام لا يملك تعديل الدرجات');
    }
    if (!Array.isArray(U.classIds) || U.classIds.length === 0) {
      throw new Error('لا توجد فصول مسندة لحسابك — راجع مسؤول النظام');
    }
    if (targetCid !== null && !U.classIds.map(Number).includes(Number(targetCid))) {
      throw new Error('غير مصرح لك بالتعديل في هذا الفصل');
    }
    if (targetSubjId !== null && Number(U.subjId || 1) !== Number(targetSubjId)) {
      throw new Error('غير مصرح لك برصد درجات مادة غير مسندة إليك');
    }
    return true;
  }

  // إعادة فتح رصد الدرجات بعد الانتهاء: لأعلى مسؤول النظام فقط
  if (actionType === 'reopen_grades') {
    if (!isProtectedAdmin(U)) throw new Error('إعادة فتح رصد الدرجات مقصورة على أعلى مسؤول النظام');
    return true;
  }

  if (role === 'admin') return true;

  if (actionType === 'attendance') {
    if (role !== 'teacher') {
      throw new Error('رصد الحضور والدرجات مقصور على المعلم');
    }
    // الملاحظة ١٧: قائمة classIds الفارغة أو غير المصفوفة للمعلم تعني «لا صلاحية»
    if (!Array.isArray(U.classIds) || U.classIds.length === 0) {
      throw new Error('لا توجد فصول مسندة لحسابك — راجع مسؤول النظام');
    }
    if (targetCid !== null && !U.classIds.map(Number).includes(Number(targetCid))) {
      throw new Error('غير مصرح لك بالتعديل في هذا الفصل');
    }
    return true;
  }

  if (actionType === 'close_day') {
    if (role !== 'teacher') throw new Error('إغلاق الرصد متاح للمعلم فقط');
    if (!Array.isArray(U.classIds) || U.classIds.length === 0) {
      throw new Error('لا توجد فصول مسندة لحسابك');
    }
    if (targetCid !== null && !U.classIds.map(Number).includes(Number(targetCid))) {
      throw new Error('غير مصرح لك بإغلاق هذا الفصل');
    }
    return true;
  }

  if (actionType === 'reopen_day') {
    if (role !== 'admin') throw new Error('إعادة فتح رصد اليوم مقصورة على مسؤول النظام فقط');
    return true;
  }

  if (actionType === 'excuse_decision' || actionType === 'weights_config') {
    if (role !== 'agent' && role !== 'manager') throw new Error('هذه الصلاحية مقصورة على الوكيل أو المدير');
    return true;
  }

  if (actionType === 'notices' || actionType === 'approve_report') {
    if (role !== 'manager' && role !== 'agent') throw new Error('هذه الصلاحية مقصورة على إدارة المدرسة');
    return true;
  }

  if (actionType === 'admin_manage') {
    throw new Error('هذه العملية مقصورة على مسؤول النظام فقط');
  }

  return false;
}

// =========================================================================
// مؤقت إنهاء الجلسة التلقائي عند الخمول
// =========================================================================
function resetInactivityTimer() {
  clearTimeout(inactivityTimer);
  if (!U && !P) return;
  inactivityTimer = setTimeout(() => {
    if (hasUnsavedChanges()) {
      flushPatchQueue();
      resetInactivityTimer();
      return;
    }
    logout(true);
    alert('تم تسجيل الخروج تلقائياً لحماية البيانات بعد ٢٠ دقيقة من عدم النشاط.');
  }, SESSION_TIMEOUT_MS);
}

['click', 'keydown', 'touchstart', 'mousemove'].forEach(evt => {
  window.addEventListener(evt, resetInactivityTimer, { passive: true });
});

// =========================================================================
// دعم تثبيت التطبيق على الموبايل والكمبيوتر (PWA Install)
// =========================================================================
window.addEventListener('beforeinstallprompt', e => {
  e.preventDefault();
  deferredPrompt = e;
  const btn = document.getElementById('pwa-install-btn');
  if (btn) btn.style.display = 'inline-flex';
});

async function installPWAApp() {
  if (!deferredPrompt) return;
  deferredPrompt.prompt();
  await deferredPrompt.userChoice;
  deferredPrompt = null;
  const btn = document.getElementById('pwa-install-btn');
  if (btn) btn.style.display = 'none';
}

// =========================================================================
// مولد QR Code حقيقي متوافق مع معيار ISO/IEC 18004 (Version 1-4, ECC-L, Byte Mode)
// =========================================================================
const QR_GENERATOR = (() => {
  const GF_EXP = new Uint8Array(512);
  const GF_LOG = new Uint8Array(256);
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];

  const gfMul = (a, b) => (a === 0 || b === 0) ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]];

  function rsGeneratorPoly(ecLen) {
    let poly = [1];
    for (let i = 0; i < ecLen; i++) {
      const next = new Array(poly.length + 1).fill(0);
      for (let j = 0; j < poly.length; j++) {
        next[j] ^= poly[j];
        next[j + 1] ^= gfMul(poly[j], GF_EXP[i]);
      }
      poly = next;
    }
    return poly;
  }

  function rsEncode(data, ecLen) {
    const gen = rsGeneratorPoly(ecLen);
    const res = new Array(ecLen).fill(0);
    for (let i = 0; i < data.length; i++) {
      const factor = data[i] ^ res[0];
      res.shift();
      res.push(0);
      if (factor !== 0) {
        for (let j = 0; j < ecLen; j++) {
          res[j] ^= gfMul(gen[j + 1], factor);
        }
      }
    }
    return res;
  }

  // مواصفات الإصدارات 1 إلى 4 مستوى تصحيح L
  const VERSIONS = [
    { ver: 1, dim: 21, dataBytes: 19, ecBytes: 7, align: [] },
    { ver: 2, dim: 25, dataBytes: 34, ecBytes: 10, align: [18] },
    { ver: 3, dim: 29, dataBytes: 55, ecBytes: 15, align: [22] },
    { ver: 4, dim: 33, dataBytes: 80, ecBytes: 20, align: [26] }
  ];

  // معلومات التنسيق (Format Info) لمستوى L مع قناع 0 (111011111000100)
  const FORMAT_BITS_L_MASK0 = 0x77c4;

  function encode(text) {
    const bytes = new TextEncoder().encode(text);
    const spec = VERSIONS.find(v => bytes.length + 2 <= v.dataBytes) || VERSIONS[VERSIONS.length - 1];
    const maxPayload = spec.dataBytes - 2;
    const payload = bytes.slice(0, maxPayload);

    // بناء تدفق البتات: Mode (0100 = Byte) + Count (8 bits) + Data + Terminator
    const bits = [];
    const pushBits = (val, len) => {
      for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
    };
    pushBits(0b0100, 4);
    pushBits(payload.length, 8);
    payload.forEach(b => pushBits(b, 8));
    pushBits(0, Math.min(4, spec.dataBytes * 8 - bits.length));
    while (bits.length % 8 !== 0) bits.push(0);

    const dataCodewords = [];
    for (let i = 0; i < bits.length; i += 8) {
      let byte = 0;
      for (let j = 0; j < 8; j++) byte = (byte << 1) | bits[i + j];
      dataCodewords.push(byte);
    }
    const padBytes = [0xec, 0x11];
    let padIdx = 0;
    while (dataCodewords.length < spec.dataBytes) {
      dataCodewords.push(padBytes[padIdx % 2]);
      padIdx++;
    }

    const ecCodewords = rsEncode(dataCodewords, spec.ecBytes);
    const allCodewords = dataCodewords.concat(ecCodewords);
    const bitStream = [];
    allCodewords.forEach(b => {
      for (let i = 7; i >= 0; i--) bitStream.push((b >>> i) & 1);
    });

    const dim = spec.dim;
    const grid = Array.from({ length: dim }, () => Array(dim).fill(0));
    const isFunc = Array.from({ length: dim }, () => Array(dim).fill(false));

    const setFunc = (r, c, val) => {
      if (r >= 0 && r < dim && c >= 0 && c < dim) {
        grid[r][c] = val ? 1 : 0;
        isFunc[r][c] = true;
      }
    };

    const placeFinder = (r0, c0) => {
      for (let r = -1; r <= 7; r++) {
        for (let c = -1; c <= 7; c++) {
          const inBox = r >= 0 && r <= 6 && c >= 0 && c <= 6;
          const onEdge = r === 0 || r === 6 || c === 0 || c === 6;
          const inCore = r >= 2 && r <= 4 && c >= 2 && c <= 4;
          setFunc(r0 + r, c0 + c, inBox && (onEdge || inCore) ? 1 : 0);
        }
      }
    };

    placeFinder(0, 0);
    placeFinder(0, dim - 7);
    placeFinder(dim - 7, 0);

    // Alignment pattern للإصدارات >= 2
    spec.align.forEach(pos => {
      for (let r = -2; r <= 2; r++) {
        for (let c = -2; c <= 2; c++) {
          const val = Math.abs(r) === 2 || Math.abs(c) === 2 || (r === 0 && c === 0) ? 1 : 0;
          setFunc(pos + r, pos + c, val);
        }
      }
    });

    // Timing patterns
    for (let i = 8; i < dim - 8; i++) {
      setFunc(6, i, i % 2 === 0 ? 1 : 0);
      setFunc(i, 6, i % 2 === 0 ? 1 : 0);
    }

    // Dark module + حجز خلايا Format Information
    setFunc(dim - 8, 8, 1);
    for (let i = 0; i < 9; i++) {
      if (!isFunc[8][i]) setFunc(8, i, 0);
      if (!isFunc[i][8]) setFunc(i, 8, 0);
    }
    for (let i = 0; i < 8; i++) {
      setFunc(8, dim - 1 - i, 0);
      if (i < 7) setFunc(dim - 1 - i, 8, 0);
    }

    // وضع البتات بمسار متعرج (Zigzag) من اليمين لليسار مع القناع 0 ((r + c) % 2 === 0)
    let bitIdx = 0;
    let upward = true;
    for (let rightCol = dim - 1; rightCol >= 1; rightCol -= 2) {
      if (rightCol === 6) rightCol--;
      for (let step = 0; step < dim; step++) {
        const r = upward ? (dim - 1 - step) : step;
        for (let dx = 0; dx < 2; dx++) {
          const c = rightCol - dx;
          if (!isFunc[r][c]) {
            const rawBit = bitIdx < bitStream.length ? bitStream[bitIdx++] : 0;
            const maskBit = ((r + c) % 2 === 0) ? 1 : 0;
            grid[r][c] = rawBit ^ maskBit;
          }
        }
      }
      upward = !upward;
    }

    // كتابة Format Information (15 بت) حول مربعات التموضع
    const fBits = [];
    for (let i = 14; i >= 0; i--) fBits.push((FORMAT_BITS_L_MASK0 >>> i) & 1);
    const topLeftCoords = [
      [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
      [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8]
    ];
    const otherCoords = [
      [dim - 1, 8], [dim - 2, 8], [dim - 3, 8], [dim - 4, 8], [dim - 5, 8], [dim - 6, 8], [dim - 7, 8],
      [8, dim - 8], [8, dim - 7], [8, dim - 6], [8, dim - 5], [8, dim - 4], [8, dim - 3], [8, dim - 2], [8, dim - 1]
    ];
    for (let i = 0; i < 15; i++) {
      grid[topLeftCoords[i][0]][topLeftCoords[i][1]] = fBits[i];
      grid[otherCoords[i][0]][otherCoords[i][1]] = fBits[i];
    }

    return { dim, grid };
  }

  return { encode };
})();

function generateLocalQRSVG(text, size = 104) {
  const { dim, grid } = QR_GENERATOR.encode(text);
  const quiet = 2; // هامش أبيض قياسي (Quiet Zone) لضمان القراءة
  const totalDim = dim + quiet * 2;
  const cell = size / totalDim;
  let rects = `<rect x="0" y="0" width="${size}" height="${size}" fill="#ffffff"/>`;
  for (let r = 0; r < dim; r++) {
    for (let c = 0; c < dim; c++) {
      if (grid[r][c]) {
        rects += `<rect x="${((c + quiet) * cell).toFixed(2)}" y="${((r + quiet) * cell).toFixed(2)}" width="${cell.toFixed(2)}" height="${cell.toFixed(2)}" fill="#000000"/>`;
      }
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" width="${size}" height="${size}" shape-rendering="crispEdges" style="border:1px solid var(--border); border-radius:6px; background:#fff;">${rects}</svg>`;
}

// =========================================================================
// دوال الحساب والبيانات الأساسية
// =========================================================================
const getCls = id => (DB.classes || []).find(c => c.id == id) || (DB.classes || [])[0];
const getStu = id => (DB.students || []).find(s => s.id == id);
const getEnr = sid => (DB.enr || []).find(e => e.sid == sid && !e.archived);
const getSubj = id => (DB.subj || []).find(s => s.id == id) || { id: 1, name: 'رياضيات' };
const stuName = sid => (getStu(sid) || {}).name || '';

// الملاحظة ١٧: عدم منح المعلم جميع الفصول عند خلو classIds
function allowedClassesForUser() {
  if (!U || U.role !== 'teacher') return DB.classes || [];
  if (!Array.isArray(U.classIds) || U.classIds.length === 0) return [];
  return (DB.classes || []).filter(c => U.classIds.map(Number).includes(Number(c.id)));
}

const roster = cid => (DB.enr || [])
  .filter(e => e.cid == cid && !e.archived)
  .sort((a, b) => a.seat - b.seat)
  .map(e => getStu(e.sid))
  .filter(s => s && s.st === 'نشط');

// عدّ الطلاب الناقصين فعلاً في خانة (فصل + مادة + مكوّن + أسبوع) — يعتمد على نفس قائمة الفصل
// ويطابق السجلات بالحقول (sid/subjId/t/wk) لا بالمفاتيح، ويعدّ الدرجة الفارغة ناقصة.
function missingGradesFor(cid, subjId, tid, wk) {
  const ro = roster(cid);
  const subj = Number(subjId || 1);
  const missing = ro.filter(s => !(DB.ass || []).some(x =>
    x && x.sid == s.id && Number(x.subjId || 1) === subj && Number(x.t) === Number(tid) &&
    Number(x.wk) === Number(wk) && x.sc !== null && x.sc !== undefined && x.sc !== ''
  ));
  return { total: ro.length, missing: missing.length, missingStudents: missing.map(s => s.id) };
}

// جدول أيام الدراسة (ملف التصميم ٢-ب): لكل تاريخ «هل هو يوم دراسة» و«سبب الإيقاف»، يدخله الوكيل.
// التعديلات تُحفظ في set/dayFlags حتى لا تُلمس بيانات الأيام المشتركة، وما لم يُعدَّل يبقى يوم دراسة.
const studyDayFlags = () => (DB.set && DB.set.dayFlags) || {};
const studyDayFlag = d => studyDayFlags()[d] || null;
const isStudyDay = d => {
  const f = studyDayFlag(d);
  if (f) return Number(f.d) !== 0;
  return (DB.days || []).some(x => x.date === d);
};
const studyDayReason = d => {
  const f = studyDayFlag(d);
  return f && f.r ? f.r : '';
};

const termDays = () => {
  const today = getToday();
  const dates = new Set((DB.days || []).map(d => d.date).filter(Boolean));
  Object.keys(studyDayFlags()).forEach(d => dates.add(d));
  return Math.max(1, Array.from(dates).filter(d => d >= DB.set.termStart && d <= today && isStudyDay(d)).length);
};

// الغياب بعذر لا يُحتسب غيابًا في أي نسبة أو إشعار أو خصم مواظبة (قرار المدرسة: بعذر مستثنى دائمًا)
const absCount = (sid, f = DB.set.termStart, t = getToday()) =>
  (DB.rec || []).filter(r => r.sid == sid && r.date >= f && r.date <= t && r.st === 'غائب').length;

const lateCount = (sid, f) =>
  (DB.rec || []).filter(r => r.sid == sid && r.date >= f && r.st === 'متأخر').length;

const absPct = sid => (absCount(sid) / termDays()) * 100;
// أيام الغياب بعذر (لا تُحتسب في النسبة ولا في حد التنبيه ولا في خصم المواظبة)
const excusedDays = (sid, f = DB.set.termStart, t = getToday()) =>
  (DB.rec || []).filter(r => r.sid == sid && r.date >= f && r.date <= t && r.st === 'بعذر').length;
// قواعد المواظبة محسوبة على أساس ١٠ نقاط، ثم تُحوَّل لنفس النسبة على الدرجة العظمى المعلنة لنوع «المواظبة والسلوك»
// حتى تبقى النسبة المئوية للطالب كما هي عند تغيير الدرجة العظمى من الإعدادات
const attScore = sid => {
  const today = getToday();
  const raw = Math.max(0, 10 - absCount(sid, addDays(today, -29), today) * DB.rules.abs - lateCount(sid, addDays(today, -29)) * DB.rules.late);
  const bt = (DB.types || []).find(t => t.id == 2);
  const bmax = bt && Number(bt.max) > 0 ? Number(bt.max) : 10;
  return Math.round(raw * (bmax / 10) * 100) / 100;
};

// الملاحظة ٨: التمييز بين الوزن غير المُعرَّف (null) والصفر (0)
const getWeight = t => {
  const row = (DB.wts || []).find(w => w.t == t);
  return row ? Number(row.w) : null;
};

// الملاحظة ٨: ترتيب نسخة من جدول التقديرات تنازلياً حسب min دون الاعتماد على ترتيب المصفوفة الخام
const getGradeLabel = x => {
  const sortedGrades = [...(DB.grades || [])].sort((a, b) => Number(b.min) - Number(a.min));
  const found = sortedGrades.find(g => x >= Number(g.min));
  return found ? found.n : 'ضعيف';
};

function calcTypePoints(sid, t, subjId = 1) {
  const w = getWeight(t.id);
  if (w === null) return null;
  let p;
  if (t.id == 2) {
    p = attScore(sid) / t.max;
  } else {
    const entries = (DB.ass || []).filter(a => a.sid == sid && a.t == t.id && (a.subjId || 1) == subjId);
    if (!entries.length) return null;
    p = entries.reduce((s, a) => s + a.sc / t.max, 0) / entries.length;
  }
  return { pts: p * w, w };
}

// الملاحظة ٩: حساب النسبة الفعلية على أوزان المكوّنات المرصودة فقط وتمييز الرصد الناقص
function calcStudentTotal(sid, subjId = 1) {
  let rawTot = 0;
  let recordedWeight = 0;
  let miss = 0;

  (DB.types || []).forEach(t => {
    const res = calcTypePoints(sid, t, subjId);
    if (res == null) {
      miss++;
    } else {
      rawTot += res.pts;
      recordedWeight += res.w;
    }
  });

  const tot = recordedWeight > 0 ? Math.round((rawTot / recordedWeight) * 1000) / 10 : 0;
  const incomplete = miss > 0;
  return {
    tot,
    rawTot: Math.round(rawTot * 10) / 10,
    recordedWeight,
    miss,
    incomplete,
    g: incomplete ? 'رصد ناقص' : getGradeLabel(tot)
  };
}

function calcStudentAllSubjects(sid) {
  const subjects = DB.subj || [{ id: 1, name: 'رياضيات' }];
  const perSubj = subjects.map(sub => ({
    subjId: sub.id,
    subjName: sub.name,
    ...calcStudentTotal(sid, sub.id)
  }));
  const incomplete = perSubj.some(x => x.incomplete);
  const grandTotal = Math.round(perSubj.reduce((s, x) => s + x.tot, 0) * 10) / 10;
  const maxPossible = subjects.length * 100;
  const pct = maxPossible ? Math.round((grandTotal / maxPossible) * 1000) / 10 : 0;
  return {
    perSubj,
    grandTotal,
    maxPossible,
    pct,
    incomplete,
    g: incomplete ? 'بانتظار استكمال الرصد' : getGradeLabel(pct)
  };
}

const avgArr = a => a.length ? a.reduce((x, y) => x + y, 0) / a.length : 0;
const classAvg = (cid, subjId = 1) => {
  const ro = roster(cid);
  return ro.length ? avgArr(ro.map(s => calcStudentTotal(s.id, subjId).tot)) : 0;
};

const frequentAbsentees = () => (DB.students || [])
  .filter(s => s.st === 'نشط')
  .map(s => ({ s, p: absPct(s.id), a: absCount(s.id) }))
  .filter(x => x.p > DB.set.limit)
  .sort((a, b) => b.p - a.p);

// =========================================================================
// إشعار تجاوز حد الغياب (المتطلب و١٣): يُصدر تلقائياً لولي الأمر والوكيل
// عند تجاوز الطالب حد الغياب المقرر، مرة واحدة لكل طالب في الشهر الدراسي.
// =========================================================================
const absenceAlerts = () => Object.values((DB.set && DB.set.alerts) || {}).filter(Boolean)
  .sort((a, b) => Number(b.at || 0) - Number(a.at || 0));
const alertCycle = () => (DB.set.academicYear || '') + '|' + getToday().slice(0, 7);
const alertsForStudent = sid => absenceAlerts().filter(a => a.sid == sid);
const newAlertsCount = () => absenceAlerts().filter(a => a.cycle === alertCycle()).length;

function issueAbsenceAlerts() {
  if (!DB || !DB.set) return 0;
  const limit = Number(DB.set.limit || 15);
  const today = getToday();
  const cycle = alertCycle();
  const existing = absenceAlerts();
  const patch = {};
  const created = [];
  if (!DB.set.alerts) DB.set.alerts = {};
  (DB.students || []).filter(st => st.st === 'نشط').forEach(st => {
    const pct = absPct(st.id);
    if (pct <= limit) return;
    if (existing.some(a => a.sid == st.id && a.cycle === cycle)) return;
    const id = 'al' + Date.now().toString(36) + String(st.id);
    const rec = {
      id,
      sid: st.id,
      date: today,
      at: Date.now(),
      pct: Math.round(pct * 10) / 10,
      abs: absCount(st.id),
      limit,
      cycle,
      by: (U && U.name) || 'النظام',
      auto: true
    };
    patch['set/alerts/' + id] = rec;
    DB.set.alerts[id] = rec;
    created.push(rec);
  });
  if (!created.length) return 0;
  const auditPatch = buildAuditPatch('الإشعارات', 'إشعارات تجاوز حد الغياب (ولي الأمر والوكيل)', '—', toAr(created.length) + ' إشعار');
  queuePatchWrite({ ...patch, ...auditPatch });
  return created.length;
}

function handleIssueAbsenceAlertsNow() {
  try {
    const n = issueAbsenceAlerts();
    state.msg = n ? 'صدر ' + toAr(n) + ' إشعار غياب جديد لولي الأمر والوكيل' : 'لا توجد إشعارات مستحقة الآن (كل المتجاوزين صدر لهم إشعار هذا الشهر)';
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

function detectAtRiskStudents() {
  const active = (DB.students || []).filter(s => s.st === 'نشط');
  return active.map(s => {
    const abP = absPct(s.id);
    const subjId = (U && U.subjId) ? U.subjId : 1;
    const scObj = calcStudentTotal(s.id, subjId);
    const sc = scObj.tot;
    const reasons = [];
    if (abP >= Math.max(8, DB.set.limit - 5) && abP <= DB.set.limit) reasons.push(`اقتراب الغياب من الحد (٪${fmtDec(abP)})`);
    if (abP > DB.set.limit) reasons.push(`تجاوز حد الغياب (٪${fmtDec(abP)})`);
    if (sc < 65) reasons.push(`انخفاض التحصيل الدراسي (${fmtDec(sc)} / ١٠٠)`);
    const riskScore = (abP * 2) + Math.max(0, 75 - sc);
    return { s, abP, sc, reasons, riskScore };
  }).filter(x => x.reasons.length >= 2 || (x.abP >= 10 && x.sc < 70))
    .sort((a, b) => b.riskScore - a.riskScore);
}

function detectPeriodDropouts() {
  const today = getToday();
  const pRecs = (DB.periodRec || []).filter(r => r.date === today);
  const byStudent = {};
  pRecs.forEach(r => {
    byStudent[r.sid] = byStudent[r.sid] || [];
    byStudent[r.sid].push(r);
  });
  const alerts = [];
  Object.keys(byStudent).forEach(sid => {
    const list = byStudent[sid].sort((a, b) => a.period - b.period);
    const wasPresent = list.find(x => x.st === 'حاضر' || x.st === 'متأخر');
    const laterAbsent = list.find(x => x.st === 'غائب' && wasPresent && x.period > wasPresent.period);
    if (wasPresent && laterAbsent) {
      alerts.push({
        s: getStu(Number(sid)),
        presentPeriod: wasPresent.period,
        absentPeriod: laterAbsent.period
      });
    }
  });
  return alerts.filter(x => x.s);
}

const lastAbsenceDate = sid => {
  const r = (DB.rec || []).filter(r => r.sid == sid && (r.st === 'غائب' || r.st === 'بعذر')).sort((a, b) => b.date.localeCompare(a.date))[0];
  return r ? r.date : null;
};

const todayRec = sid => {
  const today = getToday();
  if (state.period > 0) {
    return (DB.periodRec || []).find(r => r.sid == sid && r.date === today && r.period == state.period);
  }
  return (DB.rec || []).find(r => r.sid == sid && r.date === today);
};

const isClassClosed = (c, d = getToday()) => !!(DB.closed || {})[c + '_' + d];

function isTimeLockedNow() {
  if (!DB.set || !DB.set.timeLockEnabled) return false;
  if (!FEATURE_TIME_LOCK) return false; // القفل الزمني غير موجود في ملفات المشروع
  const hhmm = getCairoTimeHHMM(new Date());
  return hhmm < (DB.set.lockStart || '07:00') || hhmm > (DB.set.lockEnd || '15:00');
}

// تسجيل سجل العمليات بمفتاح سجل فردي لتجنب إرسال المصفوفة الكاملة (الملاحظتان ٣ و٢١)
function buildAuditPatch(tb, f, o, nw) {
  DB.audit = DB.audit || [];
  DB.auditArchives = DB.auditArchives || [];
  const entryId = Date.now() + '_' + Math.floor(Math.random() * 10000);
  const entry = {
    id: entryId,
    t: Date.now(),
    u: U ? U.name : 'ولي أمر',
    tb, f, o: String(o), n: String(nw)
  };
  DB.audit.push(entry);
  // الأرشفة لم تعد تُنفَّذ مع كل عملية: تُجمَّع في دفعة واحدة عند تشغيل الأرشفة (انظر runAuditArchive)
  return { [`audit/${entryId}`]: entry };
}

// ===== أرشفة سجل العمليات =====
// الأرشفة تنظيم للعرض فقط: لا تُحذف ولا تُعدَّل أي عملية أصلية،
// وكل تشغيل يجمع كل العمليات المؤهلة (الأقدم من نافذة العرض) في دفعة واحدة.
// هوية العملية في السجل: مفتاح Firebase إن وُجد، وإلا معرّفها القديم
const auditEntryKey = e => String((e && (e._k || e.id)) || '');

const auditArchiveIndex = () => {
  const ids = new Set();
  const ranges = [];
  (DB.auditArchives || []).forEach(b => {
    if (!b) return;
    if (Array.isArray(b.ids)) b.ids.forEach(x => ids.add(String(x)));
    else if (b.from != null && b.to != null) ranges.push([Number(b.from), Number(b.to)]);
  });
  return { ids, ranges };
};

// العمليات المؤهلة = كل ما هو أقدم من آخر MAX_AUDIT_ENTRIES عملية، ولم يُؤرشف من قبل
function auditArchivePlan() {
  const all = (DB.audit || []).filter(Boolean).slice().sort((a, b) => Number(a.t) - Number(b.t));
  const keep = Math.min(MAX_AUDIT_ENTRIES, all.length);
  const eligible = all.slice(0, all.length - keep);
  const { ids, ranges } = auditArchiveIndex();
  const fresh = eligible.filter(e =>
    !ids.has(auditEntryKey(e)) && !ranges.some(r => Number(e.t) >= r[0] && Number(e.t) <= r[1]));
  return { eligible, fresh };
}

function runAuditArchive(opts) {
  const silent = !!(opts && opts.silent);
  try {
    const { fresh } = auditArchivePlan();
    if (!fresh.length) {
      if (!silent) { state.msg = 'لا توجد عمليات جديدة مؤهلة للأرشفة'; renderApp(); }
      return null;
    }
    const batch = {
      id: 'arc_' + Date.now(),
      archivedAt: getToday(),
      count: fresh.length,
      from: Number(fresh[0].t),
      to: Number(fresh[fresh.length - 1].t),
      ids: fresh.map(auditEntryKey)
    };
    DB.auditArchives = DB.auditArchives || [];
    DB.auditArchives.push(batch);
    queuePatchWrite({ ['auditArchives/' + batch.id]: batch }, true);
    if (!silent) {
      state.msg = 'تمت أرشفة ' + toAr(batch.count) + ' عملية في دفعة واحدة (' + batch.id + ')';
      renderApp();
    }
    return batch;
  } catch (err) {
    if (!silent) { state.msg = '!' + err.message; renderApp(); }
    return null;
  }
}

// أرشفة تلقائية مرة واحدة لكل تشغيل للتطبيق (متوقفة على وجود عمليات مؤهلة فعلاً)
function maybeRunAuditArchiveOnBoot() {
  try {
    if (window.__auditArchiveBootDone) return;
    if (!U || (U.role !== 'admin' && U.role !== 'agent')) return;
    window.__auditArchiveBootDone = true;
    if (!auditArchivePlan().fresh.length) return;
    setTimeout(() => { try { runAuditArchive({ silent: true }); } catch (e) {} }, 1500);
  } catch (e) {}
}

// =========================================================================
// دوال واتساب وتصدير Excel (CSV) المحمي من حقن الصيغ (الملاحظة ١٤)
// اسم ولي الأمر المعروض: «ولي أمر» + الاسم الأول للطالب (وليس اسم الجد/العائلة)
function parentDisplayName(sid) {
  const s = getStu(sid);
  const par = (DB.parents || []).find(x => x.id == sid);
  const toks = String((s && s.name) || '').trim().split(/\s+/).filter(Boolean);
  if (toks.length) return 'ولي أمر ' + toks[0];
  if (par && par.name) return par.name;
  return 'ولي أمر';
}

// =========================================================================
function buildWhatsAppLinkForStudent(sid) {
  const s = getStu(sid);
  const en = getEnr(sid);
  const par = (DB.parents || []).find(x => x.id == sid);
  const cls = en ? getCls(en.cid) : { name: '—' };
  const schoolName = DB.set.schoolName || 'المدرسة';
  const lastAbs = lastAbsenceDate(sid);
  const appUrl = window.location.origin + window.location.pathname + (en && en.seat ? '#parent-' + en.seat : '');

  const msg = `السلام عليكم ولي أمر الطالب/ ${s.name} (فصل ${cls.name})،\n` +
    `تحية طيبة من إدارة *${schoolName}*.\n` +
    `نحيط سيادتكم علماً بأن إجمالي غياب الطالب بلغ (${absCount(sid)}) يوماً بنسبة (${Math.round(absPct(sid))}٪)${lastAbs ? `، وكان آخر غياب بتاريخ (${lastAbs})` : ''}.\n` +
    `يرجى المتابعة عبر بوابة «رصد» لولي الأمر:\n` +
    `• الرابط: ${appUrl}\n` +
    `• رقم الجلوس: ${en ? en.seat : '—'}`;

  let phoneClean = (par && par.phone ? par.phone : '').replace(/\D/g, '');
  if (phoneClean.startsWith('01') && phoneClean.length === 11) {
    phoneClean = '2' + phoneClean;
  }
  const baseWa = phoneClean ? `https://wa.me/${phoneClean}` : `https://wa.me/`;
  return `${baseWa}?text=${encodeURIComponent(msg)}`;
}

function sanitizeCSVCell(cell) {
  let s = cell === null || cell === undefined ? '' : String(cell);
  if (/^[=+\-@\t\r]/.test(s)) {
    s = "'" + s;
  }
  return `"${s.replace(/"/g, '""')}"`;
}

function downloadCSVFile(filename, rowsArray) {
  const csvContent = '\uFEFF' + rowsArray.map(r => r.map(sanitizeCSVCell).join(',')).join('\n');

  const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function exportGradesExcelCSV(cid, subjId = 1) {
  const today = getToday();
  const cls = getCls(cid);
  const ro = roster(cid);
  const headers = ['م', 'اسم الطالب', 'رقم الجلوس', ...DB.types.map(t => `${t.name} (${getWeight(t.id) ?? 0}%)`), 'المجموع الموزون (100)', 'التقدير'];
  const rows = [headers];
  ro.forEach((s, idx) => {
    const c = calcStudentTotal(s.id, subjId);
    rows.push([
      idx + 1,
      s.name,
      getEnr(s.id).seat,
      ...DB.types.map(t => {
        const res = calcTypePoints(s.id, t, subjId);
        return res == null ? '' : (Math.round(res.pts * 10) / 10);
      }),
      c.tot,
      c.g
    ]);
  });
  downloadCSVFile(`كشف_درجات_${getSubj(subjId).name}_فصل_${cls.name.replace('/', '-')}_${today}.csv`, rows);
  queuePatchWrite(buildAuditPatch('تصدير Excel', 'كشف درجات فصل ' + cls.name, '—', 'CSV'));
}

function exportMasterControlCSV(cid) {
  const today = getToday();
  const cls = getCls(cid);
  const ro = roster(cid);
  const subjects = DB.subj || [];
  const headers = ['الترتيب', 'اسم الطالب', 'رقم الجلوس', ...subjects.map(s => `${s.name} (100)`), `المجموع الكلي (${subjects.length * 100})`, 'النسبة المئوية %', 'التقدير العام'];
  const ranked = ro.map(s => ({ s, all: calcStudentAllSubjects(s.id) }))
    .sort((a, b) => b.all.grandTotal - a.all.grandTotal);

  const rows = [headers];
  ranked.forEach((item, idx) => {
    rows.push([
      idx + 1,
      item.s.name,
      getEnr(item.s.id).seat,
      ...item.all.perSubj.map(p => p.tot),
      item.all.grandTotal,
      item.all.pct + '%',
      item.all.g
    ]);
  });
  downloadCSVFile(`شيت_الكنترول_المجمع_فصل_${cls.name.replace('/', '-')}_${today}.csv`, rows);
  queuePatchWrite(buildAuditPatch('شيت الكنترول', 'تصدير شيت مجمع فصل ' + cls.name, '—', 'CSV'));
}

function exportAttendanceExcelCSV(cid) {
  const today = getToday();
  const cls = getCls(cid);
  const ro = roster(cid);
  const headers = ['م', 'اسم الطالب', 'رقم الجلوس', 'أيام الغياب', 'أيام التأخر', 'نسبة الغياب %', 'درجة المواظبة (10)'];
  const rows = [headers];
  ro.forEach((s, idx) => {
    rows.push([
      idx + 1,
      s.name,
      getEnr(s.id).seat,
      absCount(s.id),
      lateCount(s.id, DB.set.termStart),
      (Math.round(absPct(s.id) * 10) / 10) + '%',
      attScore(s.id)
    ]);
  });
  downloadCSVFile(`سجل_غياب_فصل_${cls.name.replace('/', '-')}_${today}.csv`, rows);
  queuePatchWrite(buildAuditPatch('تصدير Excel', 'سجل غياب فصل ' + cls.name, '—', 'CSV'));
}

// =========================================================================
// 1. إدارة شاشة الدخول وتغيير كلمة المرور الذاتية
// =========================================================================
// تعبئة رقم جلوس ولي الأمر من رابط البطاقة (#parent-1234) أو (#seat-1234) وقفله
function applyParentSeatFromUrl() {
  const m = String(location.hash || '').match(/#(?:parent|seat)-(\d{4})/);
  if (!m) return false;
  try {
    switchLoginTab('parent');
    const seatEl = document.getElementById('parent-seat');
    const codeEl = document.getElementById('parent-code');
    const noteEl = document.getElementById('parent-seat-lock-note');
    if (seatEl) {
      seatEl.value = m[1];
      seatEl.readOnly = true;
      seatEl.setAttribute('readonly', 'readonly');
    }
    if (noteEl) noteEl.style.display = 'block';
    if (codeEl) setTimeout(() => { try { codeEl.focus(); } catch (e) {} }, 150);
  } catch (e) {}
  return true;
}

function unlockParentSeat() {
  const seatEl = document.getElementById('parent-seat');
  const noteEl = document.getElementById('parent-seat-lock-note');
  if (seatEl) { seatEl.readOnly = false; seatEl.removeAttribute('readonly'); try { seatEl.focus(); } catch (e) {} }
  if (noteEl) noteEl.style.display = 'none';
  try { history.replaceState(null, '', location.pathname + location.search); } catch (e) {}
}

window.addEventListener('hashchange', () => { applyParentSeatFromUrl(); });

function switchLoginTab(tab) {
  document.getElementById('tab-staff').classList.toggle('active', tab === 'staff');
  document.getElementById('tab-parent').classList.toggle('active', tab === 'parent');
  document.getElementById('staff-login-form').style.display = tab === 'staff' ? 'block' : 'none';
  document.getElementById('parent-login-form').style.display = tab === 'parent' ? 'block' : 'none';
}

async function handleStaffLogin(e) {
  e.preventDefault();
  const login = document.getElementById('staff-username').value.trim();
  const pw = document.getElementById('staff-password').value;
  const errEl = document.getElementById('staff-login-error');
  const btn = document.getElementById('staff-login-btn');

  if (login.length < 4 || login.length > 30 || login.includes(' ')) {
    errEl.textContent = 'اسم الدخول غير صحيح (من ٤ إلى ٣٠ حرفاً بلا مسافات)';
    return;
  }

  btn.disabled = true;
  errEl.textContent = 'جارٍ التحقق من الهوية...';

  try {
    await firebaseSignInStaff(login, pw);
  } catch (authErr) {
    errEl.textContent = 'اسم الدخول أو كلمة المرور غير صحيحة';
    btn.disabled = false;
    return;
  }

  try {
    await initCloudDB();

    if (!DB || !Array.isArray(DB.users)) {
      errEl.textContent = 'تم التحقق من كلمة المرور، لكن الحساب غير مفعّل بعد للوصول لبيانات المدرسة — اطلب من مسؤول النظام إعادة تعيين كلمة المرور لتفعيله';
      btn.disabled = false;
      return;
    }

    const cleanLogin = login.toLowerCase().replace(`@${STAFF_EMAIL_DOMAIN}`, '');
    const user = DB.users.find(u => u.login.toLowerCase() === cleanLogin);
    if (!user) {
      errEl.textContent = 'اسم الدخول أو كلمة المرور غير صحيحة';
      btn.disabled = false;
      return;
    }
    if (user.active === false) {
      errEl.textContent = 'هذا الحساب موقوف حالياً — راجع مسؤول النظام';
      btn.disabled = false;
      return;
    }

    errEl.textContent = '';
    document.getElementById('staff-password').value = '';
    U = user;
    P = null;
    if (U.role === 'teacher') {
      state.subjFilter = U.subjId || 1;
    }
    const allowed = allowedClassesForUser();
    if (allowed.length && !allowed.some(c => c.id == state.cid)) {
      state.cid = allowed[0].id;
    }

    // الملاحظات ٥ و٢٢: فرض تغيير كلمة المرور الأولية قبل الدخول لبقية الشاشات
    if (U.mustChangePw) {
      currentView = 'change_pw';
    } else {
      currentView = firstView(U.role);
    }
    state.msg = '';
    state.err = '';
    idbSaveSession();
    resetInactivityTimer();
    enterShell();
  } catch (err) {
    errEl.textContent = 'تم التحقق من كلمة المرور، لكن تعذر تحميل بيانات المدرسة — تحقق من الاتصال بالإنترنت أو راجع مسؤول النظام';
  } finally {
    btn.disabled = false;
  }
}

async function handleForgotPassword() {
  const login = document.getElementById('staff-username').value.trim();
  if (!login) {
    alert('اكتب اسم الدخول أو البريد الإلكتروني أولاً في خانة اسم الدخول.');
    return;
  }
  const email = staffLoginToEmail(login);
  if (email.endsWith(`@${STAFF_EMAIL_DOMAIN}`)) {
    alert('حسابات المدرسة الداخلية لا تملك بريداً خارجياً. يرجى التواصل مع مسؤول النظام لإعادة تعيين الحساب.');
    return;
  }
  const sent = await firebaseSendPasswordReset(email);
  if (sent) {
    alert('تم إرسال رابط إعادة تعيين كلمة المرور إلى بريدك الإلكتروني.');
  } else {
    alert('تعذر إرسال الرابط — تأكد من صحة البريد الإلكتروني أو راجع مسؤول النظام.');
  }
}

// الملاحظة ١٢: قفل تصاعدي لتجربة المستخدم (موضح أنه محلي ما دامت القاعدة بلا Cloud Function)
function getParentAttemptsMap() {
  try {
    return JSON.parse(sessionStorage.getItem(PARENT_LOCK_KEY) || '{}');
  } catch (e) {
    return {};
  }
}

function setParentAttemptsMap(map) {
  try {
    sessionStorage.setItem(PARENT_LOCK_KEY, JSON.stringify(map));
  } catch (e) {}
}

async function handleParentLogin(e) {
  e.preventDefault();
  const seat = document.getElementById('parent-seat').value.trim();
  const code = document.getElementById('parent-code').value.trim();
  const errEl = document.getElementById('parent-login-error');
  const btn = document.getElementById('parent-login-btn');
  const genericErrorMsg = 'بيانات الدخول غير صحيحة — تأكد من رقم الجلوس وكود الدخول';

  const attemptsMap = getParentAttemptsMap();
  const record = attemptsMap[seat] || { count: 0, failStrikes: 0, lockedUntil: 0 };
  const now = Date.now();

  if (record.lockedUntil > now) {
    const secsLeft = Math.ceil((record.lockedUntil - now) / 1000);
    errEl.textContent = `تم إيقاف المحاولات مؤقتاً. حاول بعد ${toAr(secsLeft)} ثانية.`;
    return;
  }

  btn.disabled = true;
  errEl.textContent = 'جارٍ التحقق...';

  try {
    if (!AUTH_SESSION.idToken) {
      await firebaseSignInAnonymous();
    }
    // التحقق من الكود على السيرفر: نكتب parentIndex بالـhash والقواعد بتقارنه بالمحفوظ
    const loginRes = await parentCloudLogin(seat, code);
    const valid = !!loginRes.ok;

    if (!valid) {
      record.count = (record.count || 0) + 1;
      if (record.count >= 5) {
        record.failStrikes = (record.failStrikes || 0) + 1;
        const lockSecs = Math.min(300, 30 * Math.pow(2, record.failStrikes - 1));
        record.lockedUntil = Date.now() + lockSecs * 1000;
        record.count = 0;
        attemptsMap[seat] = record;
        setParentAttemptsMap(attemptsMap);
        errEl.textContent = `تجاوزت الحد المسموح للمحاولات (٥ محاولات). تم الإيقاف المؤقت لمدة ${toAr(lockSecs)} ثانية.`;
      } else {
        attemptsMap[seat] = record;
        setParentAttemptsMap(attemptsMap);
        errEl.textContent = genericErrorMsg;
      }
      btn.disabled = false;
      return;
    }

    delete attemptsMap[seat];
    setParentAttemptsMap(attemptsMap);
    document.getElementById('parent-code').value = '';
    errEl.textContent = '';

    P = { sid: loginRes.sid };
    U = null;

    // تحميل بيانات الطالب بعد نجاح التحقق
    await initCloudDB();
    if (!DB || !(DB.students || []).length) {
      errEl.textContent = 'تعذر تحميل بيانات الطالب — حاول مرة أخرى';
      btn.disabled = false;
      return;
    }

    idbSaveSession();
    idbSaveParentSession(P.sid);
    resetInactivityTimer();
    enterShell();
  } catch (err) {
    errEl.textContent = 'تعذر الاتصال بالسحابة حالياً — تحقق من الإنترنت';
  } finally {
    btn.disabled = false;
  }
}

function logout(force = false) {
  if (!force && hasUnsavedChanges()) {
    alert('لا يمكن تسجيل الخروج حالياً لوجود تعديلات لم تُحفظ في السحابة بعد. انتظر لحظات أو اضغط إعادة المحاولة.');
    return;
  }
  clearTimeout(inactivityTimer);
  U = null;
  P = null;
  AUTH_SESSION = { idToken: null, refreshToken: null, uid: null, email: null, expiresAt: 0, isAnonymous: false };
  DB = null;
  loadedCloudRev = 0;
  idbClearSession();
  idbClearParentSession();
  toggleMobileSidebar(false);
  closeHeaderDropdown();
  document.getElementById('app-shell').style.display = 'none';
  document.getElementById('login-screen').style.display = 'flex';
}

// =========================================================================
// 2. التنقل والقائمة الجانبية والقائمة المنسدلة في الترويسة
// =========================================================================
// =========================================================================
// أيقونات SVG مضمّنة بدل الإيموجي (الإيموجي تظهر مربعات فاضية على أجهزة بلا خط إيموجي)
// =========================================================================
const ICONS = {
  home: '<path d="M4 11.5 12 4l8 7.5"/><path d="M6 10.5V20h12v-9.5"/><path d="M10 20v-5h4v5"/>',
  check: '<circle cx="12" cy="12" r="8.5"/><path d="M8.4 12.4l2.6 2.6 4.6-5.2"/>',
  camera: '<path d="M4 8h3l1.6-2.2h6.8L17 8h3v11H4z"/><circle cx="12" cy="13" r="3.2"/>',
  pencil: '<path d="M4 20l1.1-4.1L15 6l3 3-9.9 9.9z"/><path d="M14.4 6.6l3 3"/>',
  trophy: '<path d="M8 4h8v4.2a4 4 0 0 1-8 0z"/><path d="M8 5H5.2v1.4A3.4 3.4 0 0 0 8.4 10"/><path d="M16 5h2.8v1.4A3.4 3.4 0 0 1 15.6 10"/><path d="M12 12.2V16"/><path d="M9.6 20h4.8l-.6-4h-3.6z"/>',
  chart: '<path d="M4 20h16"/><path d="M6.5 17.5v-5h3v5z"/><path d="M11 17.5V8h3v9.5z"/><path d="M15.5 17.5V5h3v12.5z"/>',
  printer: '<path d="M7 8V4h10v4"/><path d="M4.5 8h15v7h-15z"/><path d="M7 15h10v5H7z"/>',
  lock: '<path d="M5.5 10.5h13V20h-13z"/><path d="M8.5 10.5V7.8a3.5 3.5 0 0 1 7 0v2.7"/><path d="M12 14.2v2.2"/>',
  unlock: '<path d="M5.5 10.5h13V20h-13z"/><path d="M8.5 10.5V7.8a3.5 3.5 0 0 1 6.6-1.6"/>',
  folder: '<path d="M4 7h6l2 2h8v10H4z"/>',
  alert: '<path d="M12 4.5l8.2 14.5H3.8z"/><path d="M12 10.2v4"/><path d="M12 17.1v.1"/>',
  scale: '<path d="M12 4.5V19"/><path d="M7.5 19h9"/><path d="M5 8.5h14"/><path d="M5 8.5 2.8 14h4.4z"/><path d="M19 8.5 16.8 14h4.4z"/>',
  trend: '<path d="M4 18l5.5-5.5 3 3L20 8"/><path d="M15.5 8H20v4.5"/>',
  megaphone: '<path d="M4 10.2v3.6l3 .9v-5.4z"/><path d="M7 9.3l9-3.8v13l-9-3.8z"/><path d="M18 9.4a3 3 0 0 1 0 5.2"/>',
  cap: '<path d="M3 9.4l9-4 9 4-9 4z"/><path d="M7 11.2V15c0 1.5 2.2 2.6 5 2.6s5-1.1 5-2.6v-3.8"/>',
  box: '<path d="M4 8h16v11H4z"/><path d="M4 8l2-3.6h12L20 8"/><path d="M9.5 12h5"/>',
  idcard: '<path d="M3.5 6.5h17v11h-17z"/><circle cx="8.6" cy="11" r="1.9"/><path d="M5.6 15.6c.6-1.4 1.6-2.1 3-2.1s2.4.7 3 2.1"/><path d="M14 10.4h4"/><path d="M14 13.4h4"/>',
  users: '<circle cx="9.2" cy="9" r="3"/><path d="M3.6 19c.8-2.6 2.9-4 5.6-4s4.8 1.4 5.6 4"/><circle cx="17.2" cy="9.6" r="2.3"/><path d="M16.2 15.1c1.9.3 3.2 1.4 3.8 3.4"/>',
  school: '<path d="M3 20h18"/><path d="M5.5 20V10L12 6l6.5 4v10"/><path d="M10 20v-5h4v5"/><path d="M12 2.6v1.8"/>',
  shield: '<path d="M12 3.2l7 2.9v5.4c0 4-3 7-7 8.5-4-1.5-7-4.5-7-8.5V6.1z"/><path d="M9 11.8l2.1 2.1 4-4.2"/>',
  cloud: '<path d="M7.6 18h9a3.5 3.5 0 0 0 .3-7A5 5 0 0 0 7 9.6 4.2 4.2 0 0 0 7.6 18z"/>',
  person: '<circle cx="12" cy="7.6" r="3.1"/><path d="M5.6 20c.9-3.6 3.3-5.5 6.4-5.5s5.5 1.9 6.4 5.5"/>',
  refresh: '<path d="M20 12a8 8 0 1 1-2.4-5.7"/><path d="M20 4.2v4h-4"/>',
  logout: '<path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3"/><path d="M10 17l-5-5 5-5"/><path d="M5 12h10"/>'
};

function iconSvg(name, size) {
  const s = size || 20;
  const body = ICONS[name] || '';
  return '<svg viewBox="0 0 24 24" width="' + s + '" height="' + s + '" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">' + body + '</svg>';
}

// القائمة الجانبية: خمسة عناصر ثابتة في كل الشاشات (الرئيسية، الرصد اليومي، الدرجات،
// التقارير، الإعدادات) ولا يظهر منها للمستخدم إلا ما تسمح به صلاحيته — مطابقة لملف التصميم (٤-أ).
const NAV_CONFIG = {
  teacher: [
    { id: 'g_home', label: 'الرئيسية', icon: 'home', children: [
      { id: 'home', label: 'الرئيسية' }
    ] },
    { id: 'g_daily', label: 'الرصد اليومي', icon: 'check', children: [
      { id: 'daily', label: 'الرصد اليومي' },
      { id: 'qrscan', label: 'رصد سريع بالكود / QR' }
    ] },
    { id: 'g_grades', label: 'الدرجات', icon: 'pencil', children: [
      { id: 'grades', label: 'رصد الدرجات' },
      { id: 'honors', label: 'الأوائل وشهادات التقدير' }
    ] },
    { id: 'g_reports', label: 'التقارير', icon: 'chart', children: [
      { id: 'reports', label: 'الكشوف والتقارير الرسمية' },
      { id: 'tpl', label: 'قوالب المخرجات' }
    ] },
    { id: 'g_settings', label: 'الإعدادات', icon: 'lock', children: [
      { id: 'change_pw', label: 'تغيير كلمة المرور' }
    ] }
  ],
  agent: [
    { id: 'g_home', label: 'الرئيسية', icon: 'home', children: [
      { id: 'home', label: 'الرئيسية' }
    ] },
    { id: 'g_daily', label: 'الرصد اليومي', icon: 'check', children: [
      { id: 'days', label: 'الرصد اليومي (أيام الدراسة)' }
    ] },
    { id: 'g_grades', label: 'الدرجات', icon: 'pencil', children: [
      { id: 'grades', label: 'رصد الدرجات (تعديل)' },
      { id: 'control', label: 'شيت الكنترول المجمع' }
    ] },
    { id: 'g_reports', label: 'التقارير', icon: 'chart', children: [
      { id: 'rep', label: 'تقرير الفصل والمرحلة' },
      { id: 'rpt', label: 'المتكررون والتدخل المبكر' },
      { id: 'tpl', label: 'قوالب المخرجات (عرض فقط)' }
    ] },
    { id: 'g_settings', label: 'الإعدادات', icon: 'lock', children: [
      { id: 'cfg', label: 'الأوزان وقواعد الرصد' },
      { id: 'change_pw', label: 'تغيير كلمة المرور' }
    ] }
  ],
  manager: [
    { id: 'g_home', label: 'الرئيسية', icon: 'home', children: [
      { id: 'home', label: 'لوحة المؤشرات' }
    ] },
    { id: 'g_daily', label: 'الرصد اليومي', icon: 'check', children: [
      { id: 'rpt', label: 'المتكررون والتدخل المبكر' }
    ] },
    { id: 'g_grades', label: 'الدرجات', icon: 'pencil', children: [
      { id: 'control', label: 'شيت الكنترول المجمع' },
      { id: 'honors', label: 'الأوائل وشهادات التقدير' }
    ] },
    { id: 'g_reports', label: 'التقارير', icon: 'chart', children: [
      { id: 'rep', label: 'تقارير الفصول' },
      { id: 'tpl', label: 'قوالب المخرجات (عرض فقط)' }
    ] },
    { id: 'g_settings', label: 'الإعدادات', icon: 'lock', children: [
      { id: 'change_pw', label: 'تغيير كلمة المرور' }
    ] }
  ],
  admin: [
    { id: 'g_home', label: 'الرئيسية', icon: 'home', children: [
      { id: 'home', label: 'الرئيسية' },
      { id: 'stu', label: 'الفصول والطلاب' }
    ] },
    { id: 'g_daily', label: 'الرصد اليومي', icon: 'check', children: [
      { id: 'reopen', label: 'إعادة فتح رصد اليوم' }
    ] },
    { id: 'g_grades', label: 'الدرجات', icon: 'pencil', children: [
      { id: 'grades', label: 'الدرجات (عرض) وإعادة الفتح' }
    ] },
    { id: 'g_reports', label: 'التقارير', icon: 'chart', children: [
      { id: 'audit', label: 'سجل العمليات' }
    ] },
    { id: 'g_settings', label: 'الإعدادات', icon: 'lock', children: [
      { id: 'staff', label: 'المعلمون والمستخدمون' },
      { id: 'school', label: 'الفصول والمواد والمدرسة' },
      { id: 'qrcards', label: 'بطاقات أولياء الأمور QR' },
      { id: 'archive_stu', label: 'أرشيف الطلاب' },
      { id: 'bak', label: 'الترحيل والنسخ الاحتياطي' },
      { id: 'change_pw', label: 'تغيير كلمة المرور' }
    ] }
  ],
  parent: [
    { id: 'g_home', label: 'الرئيسية', icon: 'person', children: [
      { id: 'parent', label: 'ملف الطالب والغياب والدرجات' }
    ] }
  ]
};

// جرد المطابقة: ميزات موجودة في الكود وليست في ملفات التحليل/التصميم/التنفيذ.
// تُخفى من الواجهة والقوائم وكل نقطة دخول، ولا يُحذف كودها ولا بياناتها.
const HIDDEN_VIEWS = ['qrscan', 'honors', 'control', 'notices', 'archive_stu', 'qrcards'];
const isHiddenView = id => HIDDEN_VIEWS.indexOf(id) > -1;

const navGroups = role => (NAV_CONFIG[role] || NAV_CONFIG.teacher)
  .map(g => ({ ...g, children: g.children.filter(c => !isHiddenView(c.id)) }))
  .filter(g => g.children.length);
const flatNav = role => navGroups(role).reduce((acc, g) => acc.concat(g.children), []);
const firstView = role => { const f = flatNav(role); return f.length ? f[0].id : 'home'; };

const ROLE_TITLES = {
  teacher: 'معلم',
  agent: 'وكيل المرحلة',
  manager: 'مدير المدرسة',
  admin: 'مسؤول النظام'
};

// شاشات تُفتح من بطاقات الرئيسية ولا تظهر في القائمة الجانبية — تحتاج عنوانًا للترويسة
const VIEW_TITLES = {
  reopen_reqs: 'طلبات إعادة الفتح'
};

// شاشات تُفتح من البطاقات وليست في القائمة الجانبية — لا تُستبدل بالرئيسية عند الرسم
const EXTRA_VIEWS = {
  teacher: [],
  agent: ['reopen_reqs'],
  manager: [],
  admin: [],
  parent: []
};

// الموبايل: كل جدول في الشاشة يتحول بطاقة لكل صف، وكل خانة معاها عنوانها من رأس الجدول
function markScrollableTables() {
  try {
    const view = document.getElementById('main-view');
    if (!view) return;
    if (window.innerWidth > 640) return;
    // كل الجداول بلا استثناء: شاشات + كشوف الطباعة
    view.querySelectorAll('table').forEach(t => {
      // جدول الرصد اليومي وجدول الدرجات لهم تصميم بطاقات خاص بهم
      if (t.classList.contains('cards-sm') || t.classList.contains('att-table')) return;
      const headRow = t.querySelector('thead tr:last-child');
      const ths = headRow ? Array.from(headRow.children).map(th => th.textContent.trim()) : [];
      t.querySelectorAll('tbody tr').forEach(tr => {
        Array.from(tr.children).forEach((td, i) => {
          if (!td || td.tagName !== 'TD') return;
          const span = parseInt(td.getAttribute('colspan') || '1', 10) || 1;
          if (!td.hasAttribute('data-label') && span === 1 && ths[i]) td.setAttribute('data-label', ths[i]);
          if (span > 1 || td.querySelector('.btn, button, select, input, textarea, a[href]')) td.setAttribute('data-wide', '1');
        });
      });
      t.classList.add('m-cards');
    });
    view.querySelectorAll('table').forEach(t => {
      let el = t.parentElement;
      while (el && el !== view) {
        const ox = getComputedStyle(el).overflowX;
        if ((ox === 'auto' || ox === 'scroll') && el.scrollWidth > el.clientWidth + 4) {
          if (!el.nextElementSibling || !el.nextElementSibling.classList.contains('scroll-hint')) {
            const hint = document.createElement('div');
            hint.className = 'scroll-hint no-print';
            hint.textContent = '↔ اسحب يمين وشمال لعرض باقي الأعمدة';
            el.insertAdjacentElement('afterend', hint);
          }
          break;
        }
        el = el.parentElement;
      }
    });
  } catch (e) {}
}

function toggleMobileSidebar(forceState = null) {
  const sb = document.getElementById('app-sidebar');
  const bd = document.getElementById('sidebar-backdrop');
  const btn = document.getElementById('hamburger-btn');
  if (!sb || !bd) return;
  const next = forceState !== null ? forceState : !sb.classList.contains('open');
  sb.classList.toggle('open', next);
  bd.classList.toggle('open', next);
  if (btn) btn.setAttribute('aria-expanded', String(next));
}

function toggleHeaderDropdown(e) {
  if (e) e.stopPropagation();
  const menu = document.getElementById('header-dropdown-menu');
  const btn = document.getElementById('header-dropdown-btn');
  if (!menu) return;
  const isOpen = menu.classList.toggle('open');
  if (btn) btn.setAttribute('aria-expanded', String(isOpen));
  if (isOpen) positionHeaderDropdown();
}

// قائمة المستخدم: تفضل جوه الشاشة على أي مقاس (الموبايل بتلفّ الترويسة فينزل الزر تحت)
function positionHeaderDropdown() {
  const menu = document.getElementById('header-dropdown-menu');
  const btn = document.getElementById('header-dropdown-btn');
  if (!menu || !btn || !menu.classList.contains('open')) return;
  // نرجع القائمة لموضعها الطبيعي أولاً حتى نقيسه من جديد
  menu.style.position = '';
  menu.style.left = '';
  menu.style.right = '';
  menu.style.top = '';
  menu.style.width = '';
  menu.style.minWidth = '';
  menu.style.maxHeight = '';
  menu.style.overflowY = '';

  const pad = 10;
  const vw = document.documentElement.clientWidth || window.innerWidth;
  const vh = window.innerHeight;
  let r = menu.getBoundingClientRect();

  if (r.right > vw - pad || r.left < pad) {
    const w = Math.min(Math.max(r.width, 200), vw - pad * 2);
    const left = Math.min(Math.max(r.left, pad), Math.max(pad, vw - pad - w));
    menu.style.position = 'fixed';
    menu.style.left = left + 'px';
    menu.style.right = 'auto';
    menu.style.top = Math.min(r.top, Math.max(pad, vh - 160)) + 'px';
    menu.style.width = w + 'px';
    menu.style.minWidth = '0';
    r = menu.getBoundingClientRect();
  }

  if (r.bottom > vh - pad) {
    menu.style.maxHeight = Math.max(160, vh - r.top - pad) + 'px';
    menu.style.overflowY = 'auto';
  }
}

window.addEventListener('resize', () => {
  const menu = document.getElementById('header-dropdown-menu');
  if (menu && menu.classList.contains('open')) positionHeaderDropdown();
});

function closeHeaderDropdown() {
  const menu = document.getElementById('header-dropdown-menu');
  const btn = document.getElementById('header-dropdown-btn');
  if (menu) menu.classList.remove('open');
  if (btn) btn.setAttribute('aria-expanded', 'false');
}

document.addEventListener('click', e => {
  const wrap = document.getElementById('header-user-dropdown');
  if (wrap && !wrap.contains(e.target)) {
    closeHeaderDropdown();
  }
});

document.addEventListener('keydown', e => {
  if (e.key === 'Escape') {
    closeHeaderDropdown();
    toggleMobileSidebar(false);
  }
});

function enterShell() {
  document.getElementById('login-screen').style.display = 'none';
  document.getElementById('app-shell').style.display = 'flex';

  const schoolTitleEl = document.getElementById('sidebar-school-title');
  if (schoolTitleEl && DB.set && DB.set.schoolName) {
    schoolTitleEl.textContent = DB.set.schoolName;
  }

  if (P) {
    const par = (DB.parents || []).find(x => x.id == P.sid);
    document.getElementById('current-user-name').textContent = parentDisplayName(P.sid);
    document.getElementById('current-user-role').textContent = 'منفذ اطلاع ولي الأمر';
  } else {
    document.getElementById('current-user-name').textContent = U.name;
    const subjLabel = U.role === 'teacher' ? ' — ' + getSubj(U.subjId).name : '';
    document.getElementById('current-user-role').textContent = ROLE_TITLES[U.role] + subjLabel;
  }

  renderApp();
}

function goView(v, cid = null) {
  if (U && U.mustChangePw && v !== 'change_pw') {
    state.msg = '!يجب تغيير كلمة المرور الأولية أولاً قبل الانتقال لأي شاشة';
    currentView = 'change_pw';
    renderApp();
    return;
  }
  currentView = v;
  toggleMobileSidebar(false); // على الموبايل: إغلاق درج القائمة بعد اختيار الشاشة
  if (cid) state.cid = Number(cid);
  state.msg = '';
  state.err = '';
  state.searchQuery = '';
  state.focusedRowIdx = 0;
  state.stuPage = 1;
  state.attPage = 1;
  state.auditPage = 1;
  toggleMobileSidebar(false);
  closeHeaderDropdown();
  renderApp();
}

function renderApp() {
  if (U && U.mustChangePw) {
    currentView = 'change_pw';
  }
  const role = P ? 'parent' : U.role;
  const groups = navGroups(role);
  const items = flatNav(role);
  const extras = EXTRA_VIEWS[role] || [];
  if (!items.some(i => i.id === currentView) && extras.indexOf(currentView) === -1) currentView = firstView(role);

  document.getElementById('sidebar-menu').innerHTML = groups.map(g => {
    const kids = g.children || [];
    if (kids.length === 1) {
      return `
    <div class="nav-item ${currentView === kids[0].id ? 'active' : ''}" onclick="goView('${kids[0].id}')">
      <span class="nav-icon">${iconSvg(g.icon)}</span>
      <span>${escapeHtml(kids[0].label)}</span>
    </div>`;
    }
    // مجموعة تبدأ بالرئيسية: عنوان المجموعة نفسه هو بند «الرئيسية» (بلا بند مكرر)
    if (kids[0].id === 'home') {
      return `
    <div class="nav-item ${currentView === 'home' ? 'active' : ''}" onclick="goView('home')">
      <span class="nav-icon">${iconSvg(g.icon)}</span>
      <span>${escapeHtml(g.label)}</span>
    </div>
    ${kids.slice(1).map(k => `
      <div class="nav-item nav-sub ${currentView === k.id ? 'active' : ''}" onclick="goView('${k.id}')">
        <span>${escapeHtml(k.label)}</span>
      </div>`).join('')}`;
    }
    return `
    <div class="nav-group">
      <div class="nav-group-title">
        <span class="nav-icon">${iconSvg(g.icon)}</span>
        <span>${escapeHtml(g.label)}</span>
      </div>
      ${kids.map(k => `
        <div class="nav-item nav-sub ${currentView === k.id ? 'active' : ''}" onclick="goView('${k.id}')">
          <span>${escapeHtml(k.label)}</span>
        </div>`).join('')}
    </div>`;
  }).join('') + `
    <div class="nav-item" style="margin-top:14px; border-top:1px solid rgba(255,255,255,0.1); padding-top:12px;" onclick="pullLatestFromCloud()">
      <span class="nav-icon">${iconSvg('refresh')}</span>
      <span>تحديث من السحابة</span>
    </div>
  `;

  const ddMenu = document.getElementById('header-dropdown-menu');
  if (ddMenu) {
    ddMenu.innerHTML = items.map(item => `
      <button type="button" role="menuitem" class="dropdown-item" onclick="goView('${item.id}')">
        <span class="nav-icon">${iconSvg(item.icon, 18)}</span>
        <span>${escapeHtml(item.label)}</span>
      </button>
    `).join('') + `
      <div class="dropdown-divider"></div>
      <button type="button" role="menuitem" class="dropdown-item" onclick="pullLatestFromCloud(); closeHeaderDropdown();">
        <span class="nav-icon">${iconSvg('refresh', 18)}</span>
        <span>تحديث البيانات</span>
      </button>
      <button type="button" role="menuitem" class="dropdown-item" style="color:var(--red);" onclick="logout()">
        <span class="nav-icon">${iconSvg('logout', 18)}</span>
        <span>تسجيل الخروج</span>
      </button>
    `;
  }

  const activeItem = items.find(i => i.id === currentView);
  document.getElementById('breadcrumb').textContent = `رصد › ${activeItem ? activeItem.label : (VIEW_TITLES[currentView] || '')}`;
  updateRoleStatusChip();

  const viewEl = document.getElementById('main-view');
  if (P) {
    viewEl.innerHTML = renderParentView();
    markScrollableTables();
    return;
  }

  if (currentView === 'change_pw') {
    viewEl.innerHTML = renderSelfChangePasswordView();
    return;
  }

  const viewsMap = {
    teacher: { home: renderTeacherHome, daily: renderTeacherDaily, qrscan: renderTeacherQRScanner, grades: renderTeacherGrades, honors: renderHonorsAndCertificates, reports: renderTeacherReports, tpl: renderTeacherTemplates },
    agent: { home: renderAgentHome, days: renderStudyDays, grades: renderTeacherGrades, control: renderMasterControlSheet, rep: renderBranchReport, rpt: renderRepeatedAbsences, cfg: renderWeightsConfig, tpl: renderTeacherTemplates, reopen_reqs: renderReopenRequestsScreen },
    manager: { home: renderManagerDashboard, control: renderMasterControlSheet, honors: renderHonorsAndCertificates, rep: renderBranchReport, rpt: renderRepeatedAbsences, notices: renderManagerNotices, tpl: renderTeacherTemplates },
    admin: { home: renderAdminHome, stu: renderAdminStudents, archive_stu: renderAdminArchivedStudents, qrcards: renderAdminQRCards, staff: renderAdminStaff, grades: renderTeacherGrades, school: renderAdminSchoolSettings, reopen: renderAdminReopenDay, audit: renderAdminAudit, bak: renderAdminBackup }
  };

  viewEl.innerHTML = viewsMap[U.role][currentView]();
  markScrollableTables();
  if (state.focusGradeSid != null) {
    const target = document.querySelector(`.grade-input[data-idx="${state.focusGradeSid}"]:not([disabled])`);
    state.focusGradeSid = null;
    if (target) { target.focus(); if (target.select) target.select(); }
  }
}

// الملاحظتان ٥ و٢٢: شاشة تغيير كلمة المرور الذاتية للمستخدم المسجل
function renderSelfChangePasswordView() {
  return `
    <div style="max-width:520px; margin:auto;">
      <h1>🔐 تغيير كلمة المرور</h1>
      <p class="helper-text">
        ${U.mustChangePw
          ? 'حسابك يستخدم كلمة مرور أولية مؤقتة. يرجى تعيين كلمة مرور شخصية جديدة (٨ أحرف على الأقل) للمتابعة.'
          : 'يمكنك تحديث كلمة المرور الخاصة بحسابك في أي وقت.'}
      </p>

      <div class="kpi-card" style="margin-top:14px;">
        <form onsubmit="handleSelfChangePassword(event)">
          <div class="form-group">
            <label>كلمة المرور الجديدة (٨ أحرف فأكثر) <span class="required-star">*</span></label>
            <input id="self_new_pw" type="password" class="form-control" minlength="8" required placeholder="أدخل كلمة مرور قوية">
          </div>
          <div class="form-group">
            <label>تأكيد كلمة المرور الجديدة <span class="required-star">*</span></label>
            <input id="self_confirm_pw" type="password" class="form-control" minlength="8" required placeholder="أعد كتابة كلمة المرور">
          </div>
          <div class="${state.msg && state.msg[0] === '!' ? 'error-msg' : 'ok-msg'}">${escapeHtml((state.msg || '').replace(/^!/, ''))}</div>
          <button type="submit" class="btn btn-primary" style="width:100%;">حفظ كلمة المرور الجديدة</button>
        </form>
      </div>
    </div>
  `;
}

async function handleSelfChangePassword(e) {
  e.preventDefault();
  try {
    assertCanWrite('self_password');
    const pw1 = document.getElementById('self_new_pw').value;
    const pw2 = document.getElementById('self_confirm_pw').value;
    if (pw1 !== pw2) {
      state.msg = '!كلمتا المرور غير متطابقتين';
      renderApp();
      return;
    }
    const weakErr = validateNewPasswordStrength(pw1);
    if (weakErr) {
      state.msg = '!' + weakErr;
      renderApp();
      return;
    }
    await firebaseUpdateOwnPassword(pw1);
    U.mustChangePw = false;
    const auditPatch = buildAuditPatch('الأمان', 'تغيير كلمة المرور الذاتية', U.login, 'تم التحديث');
    queuePatchWrite({
      [`users/${U.id}/mustChangePw`]: false,
      ...auditPatch
    }, true);
    state.msg = '✓ تم تغيير كلمة المرور بنجاح';
    currentView = firstView(U.role);
    renderApp();
  } catch (err) {
    state.msg = '!' + (err.message || 'تعذر تغيير كلمة المرور');
    renderApp();
  }
}

const classSelectorHTML = (restrictToTeacher = false) => {
  const list = restrictToTeacher ? allowedClassesForUser() : (DB.classes || []);
  if (!list.length) return '<span class="error-msg">لا توجد فصول مسندة</span>';
  if (!list.some(c => c.id == state.cid)) state.cid = list[0].id;
  return `
    <select class="form-control" style="width:auto; min-height:44px;" onchange="state.cid=Number(this.value); state.msg=''; state.focusedRowIdx=0; state.stuPage=1; state.attPage=1; renderApp()">
      ${list.map(c => `<option value="${c.id}" ${c.id == state.cid ? 'selected' : ''}>فصل ${escapeHtml(toAr(c.name))}</option>`).join('')}
    </select>
  `;
};

function renderPaginationControls(totalItems, currentPage, pageSize, pageStateKey) {
  const totalPages = Math.max(1, Math.ceil(totalItems / pageSize));
  if (totalPages <= 1) return '';
  return `
    <div class="pagination-bar no-print">
      <span class="helper-text">صفحة <strong>${toAr(currentPage)}</strong> من <strong>${toAr(totalPages)}</strong> (إجمالي ${toAr(totalItems)} سجل)</span>
      <div style="display:flex; gap:8px;">
        <button type="button" class="btn btn-secondary btn-sm" ${currentPage <= 1 ? 'disabled' : ''} onclick="state.${pageStateKey}=${currentPage - 1}; renderApp()">السابق</button>
        <button type="button" class="btn btn-secondary btn-sm" ${currentPage >= totalPages ? 'disabled' : ''} onclick="state.${pageStateKey}=${currentPage + 1}; renderApp()">التالي</button>
      </div>
    </div>
  `;
}

function renderActiveNoticesBanner() {
  if (!FEATURE_NOTICES) return ''; // التعميمات الإدارية غير موجودة في ملفات المشروع
  const notices = (DB.notices || []).filter(n => !U || !(n.ackBy || []).includes(U.id));
  if (!notices.length) return '';
  const n = notices[notices.length - 1];
  return `
    <div class="notice-banner no-print">
      <div>
        <div style="font-size:13px; font-weight:800; color:var(--teal-dark);">📢 تعميم إداري من ${escapeHtml(n.by)} (${formatDateAr(n.date)})</div>
        <div style="font-size:17px; font-weight:800; color:var(--navy);">${escapeHtml(n.title)}</div>
        <div style="font-size:15px; color:var(--text-main);">${escapeHtml(n.body)}</div>
      </div>
      <button class="btn btn-primary btn-sm" onclick="handleAcknowledgeNotice(${n.id})">✓ تم الاطلاع</button>
    </div>
  `;
}

// الملاحظتان ٣ و٢١: إقرار التعميم بمفتاح السجل + أثر تدقيقي
function handleAcknowledgeNotice(nid) {
  const n = (DB.notices || []).find(x => x.id == nid);
  if (n && U) {
    n.ackBy = n.ackBy || [];
    if (!n.ackBy.includes(U.id)) n.ackBy.push(U.id);
    const auditPatch = buildAuditPatch('التعميمات', 'تأكيد الاطلاع على تعميم', n.title, U.name);
    queuePatchWrite({
      [`notices/${n.id}/ackBy`]: n.ackBy,
      ...auditPatch
    });
    renderApp();
  }
}

const statusBadge = (txt, cls) => `<span class="badge badge-${cls}">${escapeHtml(txt)}</span>`;
const STATUS_LIST = ['حاضر', 'غائب', 'متأخر', 'بعذر'];
const STATUS_CLASS = { 'حاضر': 'present', 'غائب': 'absent', 'متأخر': 'late', 'بعذر': 'excused' };
const STATUS_BADGE = { 'حاضر': 'green', 'غائب': 'red', 'متأخر': 'amber', 'بعذر': 'blue' };
const REASONS_LIST = ['مرض', 'عذر طبي', 'ظروف أسرية', 'أخرى'];

// =========================================================================
// 2-ب. الرئيسية الموحّدة: شريط التنبيه + شارة الترويسة + ملخص خانات الدرجات
// =========================================================================

// شارة الترويسة حسب الدور: طلبات إعادة الفتح للوكيل، وآخر نسخة احتياطية لمسؤول النظام
function updateRoleStatusChip() {
  const el = document.getElementById('role-status-chip');
  if (!el) return;
  let txt = '';
  let cls = 'sync-badge sync-ok';
  if (!P && U && U.role === 'agent') {
    const n = (DB.reopenReqs || []).filter(r => r && r.status === 'pending').length;
    if (n) txt = '📨 طلبات إعادة فتح: ' + toAr(n);
  } else if (!P && U && U.role === 'admin') {
    const bd = backupDueInfo();
    txt = bd.last ? '🗄️ آخر نسخة احتياطية: منذ ' + toAr(bd.days) + ' يوماً' : '🗄️ لا نسخة احتياطية بعد';
    cls = 'sync-badge ' + (bd.due ? 'sync-conflict' : 'sync-ok');
  }
  if (txt) {
    el.textContent = txt;
    el.className = cls;
    el.style.display = 'inline-flex';
    el.style.alignItems = 'center';
  } else {
    el.style.display = 'none';
  }
}

// بنود شريط التنبيه الموحّد أعلى الرئيسية: طلبات إعادة فتح معلقة، نسخة احتياطية متأخرة، فصول لم تُرصد
function homeAlertItems() {
  if (!U || U.role === 'parent') return [];
  const today = getToday();
  const items = [];
  const pend = (DB.reopenReqs || []).filter(r => r && r.status === 'pending');
  if (canDecideReopen() && pend.length) {
    items.push({
      icon: '📨',
      text: 'طلبات إعادة فتح معلقة: ' + toAr(pend.length),
      btn: 'راجع الطلبات',
      action: U.role === 'admin' ? "goView('reopen')" : "goView('reopen_reqs')"
    });
  }
  if (U.role === 'admin') {
    const bd = backupDueInfo();
    if (bd.due) {
      items.push({
        icon: '🗄️',
        text: bd.last ? 'نسخة احتياطية متأخرة — آخر نسخة منذ ' + toAr(bd.days) + ' يوماً' : 'لم تُؤخذ نسخة احتياطية بعد',
        btn: 'أخذ نسخة الآن',
        action: 'downloadJSONBackup()'
      });
    }
  }
  if (U.role !== 'admin') {
    const cls = U.role === 'teacher' ? allowedClassesForUser() : (DB.classes || []);
    const open = cls.filter(c => !isClassClosed(c.id, today));
    if (open.length) {
      items.push({
        icon: '🕒',
        text: 'فصول لم تُرصد اليوم: ' + toAr(open.length) + ' — ' + open.map(c => 'فصل ' + toAr(c.name)).join('، '),
        btn: U.role === 'teacher' ? 'ابدأ الرصد' : 'متابعة الرصد',
        action: U.role === 'teacher' ? ("goView('daily', " + open[0].id + ")") : "goView('rep')"
      });
    }
  }
  return items;
}

function renderHomeAlertBar() {
  const items = homeAlertItems();
  if (!items.length) return '';
  return `
    <div class="notice-banner home-alert no-print">
      <div style="display:flex; flex-direction:column; gap:6px;">
        ${items.map(i => `<div style="font-size:15.5px; font-weight:700; color:var(--navy);">${i.icon} ${escapeHtml(i.text)}</div>`).join('')}
      </div>
      <div style="display:flex; gap:8px; flex-wrap:wrap;">
        ${items.map(i => `<button class="btn btn-primary btn-sm" onclick="${i.action}">${escapeHtml(i.btn)}</button>`).join('')}
      </div>
    </div>`;
}

// الخانات المفتوحة الناقصة عند المعلم: كل فصوله × كل المكوّنات المُدخلة يدويًا × الأسابيع المفتوحة
// (المواظبة والسلوك مشتقة من الغياب فلا تُدخل يدويًا، والخانة المنتهية تُستثنى)
function teacherOpenGradeCells() {
  const myClasses = allowedClassesForUser();
  const mySubjId = U.subjId || 1;
  const out = [];
  myClasses.forEach(c => {
    (DB.types || []).forEach(t => {
      if (Number(t.id) === 2) return;
      const wks = Number(t.id) === 1 ? [1, 2, 3, 4] : [1];
      wks.forEach(wk => {
        if ((DB.gradeClose || {})[gradeCellKey(c.id, mySubjId, t.id, wk)]) return;
        const m = missingGradesFor(c.id, mySubjId, t.id, wk);
        if (m.missing > 0) {
          out.push({ cid: Number(c.id), cName: c.name, tid: Number(t.id), tName: t.name, wk, missing: m.missing, total: m.total });
        }
      });
    });
  });
  out.sort((a, b) => b.missing - a.missing);
  return out;
}

function openFirstMissingGradeCell() {
  const cells = teacherOpenGradeCells();
  if (!cells.length) { goView('grades'); return; }
  const c = cells[0];
  state.cid = c.cid;
  state.tid = c.tid;
  state.wk = c.wk;
  goView('grades');
}

// =========================================================================
// 3. شاشات المعلم
// =========================================================================
function renderTeacherHome() {
  const today = getToday();
  const myClasses = allowedClassesForUser();
  const pend = myClasses.find(c => !isClassClosed(c.id, today));
  const mySubjId = U.subjId || 1;
  const gradeCells = teacherOpenGradeCells();
  const missTotal = gradeCells.reduce((s, c) => s + c.missing, 0);
  const firstCell = gradeCells[0] || null;
  const atRisk = detectAtRiskStudents().slice(0, 4);

  return `
    ${renderHomeAlertBar()}
    <div>
      <h1>فصول اليوم — مادة ${escapeHtml(getSubj(mySubjId).name)}</h1>
      <p class="helper-text">${formatDateAr(today)} — ما الذي عليّ الآن؟</p>
    </div>

    ${!myClasses.length ? `
      <div class="kpi-card" style="border-inline-start-color:var(--red);">
        <div class="error-msg">لا توجد فصول دراسية مسندة لحسابك حالياً. يرجى مراجعة مسؤول النظام لإسناد فصولك.</div>
      </div>
    ` : ''}

    <div class="kpi-grid">
      <div class="kpi-card" style="border-inline-start-color: var(--turquoise);">
        <div class="field-label">الآن — الفصل المنتظر للرصد</div>
        ${pend ? `
          <div class="kpi-value">فصل ${escapeHtml(toAr(pend.name))}</div>
          <div class="error-msg" style="margin-bottom:10px;">لم يُرصد حضور هذا الفصل بعد</div>
          <button class="btn btn-primary" style="width:100%;" onclick="goView('daily', ${pend.id})">ابدأ الرصد — ${toAr(roster(pend.id).length)} طالباً</button>
        ` : `<div class="kpi-value" style="font-size:24px;">✓ ${myClasses.length ? 'اكتمل رصد الفصول' : 'لا توجد فصول'}</div>`}
      </div>

      <div class="kpi-card" style="border-inline-start-color:${missTotal ? 'var(--amber)' : 'var(--green)'};">
        <div class="field-label">إدخال الدرجات (${escapeHtml(getSubj(mySubjId).name)}) — كل فصولك والخانات المفتوحة</div>
        ${missTotal
          ? `<div class="kpi-value" style="font-size:26px;">الخانات الناقصة: ${toAr(missTotal)}</div>
             <div class="helper-text">موزّعة على ${toAr(gradeCells.length)} خانة مفتوحة — الأقرب: ${escapeHtml(firstCell.tName)}${firstCell.tid === 1 ? ' — الأسبوع ' + toAr(firstCell.wk) : ''} — فصل ${escapeHtml(toAr(firstCell.cName))}</div>
             <button class="btn btn-primary" style="width:100%; margin-top:8px;" ${!myClasses.length ? 'disabled' : ''} onclick="openFirstMissingGradeCell()">متابعة إدخال الدرجات</button>`
          : `<div class="kpi-value" style="font-size:24px; color:var(--green);">✓ لا خانات ناقصة</div>
             <div class="helper-text">كل الخانات المفتوحة في فصولك مكتملة</div>
             <button class="btn btn-secondary" style="width:100%; margin-top:8px;" ${!myClasses.length ? 'disabled' : ''} onclick="goView('grades')">عرض الدرجات</button>`}
      </div>

      <div class="kpi-card" style="border-inline-start-color: var(--amber);">
        <div class="field-label">🧠 مؤشر التدخل التربوي المبكر</div>
        <div style="margin-top:8px;">
          ${atRisk.map(x => `<div style="font-size:14.5px; margin-bottom:4px;"><strong>${escapeHtml(x.s.name)}</strong> — <span style="color:var(--red);">${escapeHtml(x.reasons.join(' + '))}</span></div>`).join('') || '<div class="helper-text">جميع الطلاب في المستوى الآمن</div>'}
        </div>
      </div>
    </div>

    <div class="quick-actions no-print">
      <button class="btn btn-primary" onclick="goView('grades')">رصد الدرجات</button>
      <button class="btn btn-secondary" onclick="goView('reports')">الكشوف والتقارير الرسمية</button>
      <button class="btn btn-secondary" onclick="goView('tpl')">قوالب المخرجات</button>
    </div>

    <div class="table-card">
      <table class="rasd-table">
        <thead>
          <tr>
            <th>الفصل</th>
            <th>عدد الطلاب</th>
            <th>حالة رصد اليوم</th>
            <th>إجراء سريع</th>
          </tr>
        </thead>
        <tbody>
          ${myClasses.map(c => {
            const closed = isClassClosed(c.id, today);
            return `
              <tr>
                <td><strong>فصل ${escapeHtml(toAr(c.name))}</strong></td>
                <td>${toAr(roster(c.id).length)} طالباً</td>
                <td>${closed ? statusBadge('مُغلق ومُعتمد', 'green') : statusBadge('بانتظار الرصد', 'amber')}</td>
                <td><button class="btn btn-secondary btn-sm" onclick="goView('daily', ${c.id})">${closed ? 'عرض السجل' : 'رصد الحضور'}</button></td>
              </tr>
            `;
          }).join('') || '<tr><td colspan="4">لا توجد فصول مسندة لحسابك.</td></tr>'}
        </tbody>
      </table>
    </div>
  `;
}

function renderTeacherDaily() {
  state.period = 0; // التصميم: رصد الحضور مرة واحدة في اليوم لا لكل حصة (وضع الحصة مخفي)
  const today = getToday();
  const myClasses = allowedClassesForUser();
  if (myClasses.length && !myClasses.some(c => c.id == state.cid)) state.cid = myClasses[0].id;
  const cid = state.cid;
  const fullRoster = myClasses.length ? roster(cid) : [];
  const timeLocked = isTimeLockedNow();
  const closed = (state.period === 0 && isClassClosed(cid, today)) || timeLocked || !myClasses.length;
  const q = state.searchQuery.trim();

  const filteredRoster = q
    ? fullRoster.filter(s => s.name.includes(q) || String(getEnr(s.id).seat).includes(q))
    : fullRoster;

  const startIdx = (state.attPage - 1) * state.pageSize;
  const pagedRoster = filteredRoster.slice(startIdx, startIdx + state.pageSize);

  const cnt = { 'حاضر': 0, 'غائب': 0, 'متأخر': 0, 'بعذر': 0 };
  let done = 0;
  fullRoster.forEach(s => {
    const r = todayRec(s.id);
    if (r || (state.period === 0 && isClassClosed(cid, today))) {
      done++;
      cnt[r ? r.st : 'حاضر']++;
    }
  });

  return `
    ${renderActiveNoticesBanner()}
    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
      <div>
        <h1>الرصد اليومي</h1>
        <p class="helper-text">تاريخ اليوم بتوقيت القاهرة: <strong>${formatDateAr(today)}</strong></p>
      </div>
      <div style="display:flex; gap:10px; align-items:center; flex-wrap:wrap;">
        ${classSelectorHTML(true)}
        <select class="hidden-feature form-control" style="width:auto; min-height:44px; border-color:var(--turquoise);" onchange="state.period=Number(this.value); state.msg=''; renderApp()">
          <option value="0" ${state.period === 0 ? 'selected' : ''}>📅 رصد اليوم الكامل (الرسمي)</option>
          ${[1, 2, 3, 4, 5, 6, 7].map(p => `<option value="${p}" ${state.period === p ? 'selected' : ''}>🕒 الحصة الدراسية (${toAr(p)})</option>`).join('')}
        </select>
        <input type="text" class="form-control" style="width:200px; min-height:44px; font-size:16px;"
          placeholder="🔍 بحث بالاسم أو الجلوس..."
          value="${escapeHtml(state.searchQuery)}"
          oninput="state.searchQuery=this.value; state.focusedRowIdx=0; state.attPage=1; renderApp()">
      </div>
    </div>

    ${timeLocked ? `
      <div style="background:#fbeae8; border:1px solid var(--red); padding:12px; border-radius:8px; margin-top:10px; color:var(--red); font-weight:700;">
        ⏰ القفل الزمني مُفعّل من الإدارة: يُسمح بالرصد فقط بين الساعة (${escapeHtml(DB.set.lockStart)}) والساعة (${escapeHtml(DB.set.lockEnd)}).
      </div>
    ` : ''}

    <div class="kpi-card" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
      <div style="display:flex; gap:12px; flex-wrap:wrap; align-items:center;">
        ${statusBadge('حاضر: ' + toAr(cnt['حاضر']), 'green')}
        ${statusBadge('غائب: ' + toAr(cnt['غائب']), 'red')}
        ${statusBadge('متأخر: ' + toAr(cnt['متأخر']), 'amber')}
        ${statusBadge('بعذر: ' + toAr(cnt['بعذر']), 'blue')}
        <strong>مرصود: ${toAr(done)} / ${toAr(fullRoster.length)}</strong>
      </div>
      <div style="font-size:14px; font-weight:700; color:var(--teal-dark); display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
        ${state.period > 0 ? `🕒 وضع رصد الحصة (${toAr(state.period)})` : (isClassClosed(cid, today) ? '🔒 أُغلق رصد اليوم — لا يمكن التعديل' : '💾 حفظ جزئي فوري بمفتاح السجل')}
        ${(state.period === 0 && isClassClosed(cid, today)) ? `<button class="btn btn-secondary btn-sm" onclick="handleRequestReopen('att','${cid}_${today}','حضور فصل ${escapeHtml(toAr((getCls(cid) || {}).name || ''))} — ${formatDateAr(today)}')">📨 طلب إعادة فتح</button>` : ''}${reopenReqStatusBadge(reopenReqFor('att', cid + '_' + today), !isClassClosed(cid, today))}
      </div>
    </div>

    <div class="${state.msg && state.msg[0] === '!' ? 'error-msg' : 'ok-msg'}">${escapeHtml((state.msg || '').replace(/^!/, ''))}</div>

    <div class="table-card">
      <table class="rasd-table att-table">
        <thead>
          <tr>
            <th style="width:32%;">اسم الطالب</th>
            <th style="width:12%;">رقم الجلوس</th>
            <th style="width:36%;">حالة الحضور — لمسة واحدة</th>
            <th style="width:20%;">سبب الغياب</th>
          </tr>
        </thead>
        <tbody>
          ${pagedRoster.length ? pagedRoster.map((s, idx) => {
            const r = todayRec(s.id);
            const v = r ? r.st : (state.period === 0 && isClassClosed(cid, today) ? 'حاضر' : null);
            const isFocused = !closed && idx === state.focusedRowIdx;
            return `
              <tr class="${v ? '' : 'row-pending'} ${isFocused ? 'row-focused' : ''}" onclick="state.focusedRowIdx=${idx}">
                <td data-col="name"><strong>${escapeHtml(s.name)}</strong></td>
                <td data-col="seat">${toAr(getEnr(s.id).seat)}</td>
                <td data-col="status">
                  <div class="att-group">
                    ${STATUS_LIST.map(stLabel => `
                      <button type="button" class="att-btn ${v === stLabel ? 'active-' + STATUS_CLASS[stLabel] : ''}"
                        ${closed ? 'disabled' : ''}
                        onclick="handleSetStatus(${s.id}, '${stLabel}', ${idx})">
                        ${stLabel}
                      </button>
                    `).join('')}
                  </div>
                </td>
                <td data-col="reason" class="${r && r.st === 'بعذر' ? '' : 'is-empty'}">
                  ${r && r.st === 'بعذر' ? `
                    <select class="form-control" style="min-height:34px; font-size:14px;" ${closed ? 'disabled' : ''}
                      onchange="handleSetReason(${s.id}, this.value)">
                      <option value="">— اختر السبب ${r.st === 'بعذر' ? '(إلزامي)*' : ''} —</option>
                      ${REASONS_LIST.map(rs => `<option value="${rs}" ${r.reason === rs ? 'selected' : ''}>${rs}</option>`).join('')}
                    </select>
                  ` : '<span class="helper-text">—</span>'}
                </td>
              </tr>
            `;
          }).join('') : '<tr><td colspan="4">لا يوجد طلاب مسجلون في هذا الفصل بعد.</td></tr>'}
        </tbody>
      </table>
      ${renderPaginationControls(filteredRoster.length, state.attPage, state.pageSize, 'attPage')}
    </div>

    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-top:16px;">
      <div style="display:flex; gap:10px;">
        <button class="btn btn-secondary" ${closed || !fullRoster.length ? 'disabled' : ''} onclick="handleMarkAllPresent()">تعليم الباقي حاضراً</button>
        <button class="btn btn-secondary" ${closed || !state.und.length || state.period > 0 ? 'disabled' : ''} onclick="handleUndoAttendance()">تراجع (Ctrl+Z)</button>
      </div>
      ${state.period === 0 ? `
        <button class="btn btn-primary" ${closed || !fullRoster.length ? 'disabled' : ''} onclick="handleCloseAttendance()">إغلاق رصد اليوم وتثبيته</button>
      ` : ''}
    </div>
  `;
}

// الملاحظتان ٣ و١٥: الكتابة بمفتاح السجل الفردي (rec/<sid>_<date>)
function setStudentStatusLogic(sid, v) {
  const today = getToday();
  const en = getEnr(sid);
  assertCanWrite('attendance', en ? en.cid : state.cid);

  if (state.period > 0) {
    DB.periodRec = DB.periodRec || [];
    const pKey = `${sid}_${today}_p${state.period}`;
    let existing = DB.periodRec.find(r => r.sid == sid && r.date === today && r.period == state.period);
    if (existing) {
      existing.id = pKey;
      existing.st = v;
      existing.updatedAt = Date.now();
    } else {
      existing = { id: pKey, sid: Number(sid), uid: U.id, date: today, period: state.period, st: v, reason: '', updatedAt: Date.now() };
      DB.periodRec.push(existing);
    }
    const auditPatch = buildAuditPatch('الحضور بالحصة', `${stuName(sid)} (حصة ${state.period})`, '—', v);
    queuePatchWrite({ [`periodRec/${pKey}`]: existing, ...auditPatch });
    return;
  }

  const r = todayRec(sid);
  const recKey = `${sid}_${today}`;
  state.und.push({ sid, prev: r ? { ...r } : null });
  let auditPatch;
  let targetObj;
  if (v === '') {
    // مسح الحالة: يُحذف السجل نهائيًا بدل كتابة سجل فاضي
    const delAudit = buildAuditPatch('الحضور', stuName(sid), r ? r.st : '—', 'مسح الحالة');
    if (r) {
      const idx = DB.rec.findIndex(x => x.sid == sid && x.date === today);
      if (idx >= 0) DB.rec.splice(idx, 1);
    }
    queuePatchWrite({ [`rec/${recKey}`]: null, ...delAudit });
    return;
  }
  if (r) {
    auditPatch = buildAuditPatch('الحضور', stuName(sid), r.st, v);
    r.id = recKey;
    r.st = v;
    r.updatedAt = Date.now();
    if (v === 'حاضر' || v === 'متأخر') r.reason = '';
    targetObj = r;
  } else {
    auditPatch = buildAuditPatch('الحضور', stuName(sid), '—', v);
    targetObj = { id: recKey, sid: Number(sid), uid: U.id, date: today, st: v, reason: '', note: '', updatedAt: Date.now() };
    DB.rec.push(targetObj);
  }
  queuePatchWrite({ [`rec/${recKey}`]: targetObj, ...auditPatch });
}

function handleSetStatus(sid, v, rowIdx) {
  try {
    const today = getToday();
    if (isTimeLockedNow()) return;
    if (state.period === 0 && isClassClosed(state.cid, today)) return;
    state.msg = '';
    state.focusedRowIdx = rowIdx;
    setStudentStatusLogic(sid, v);
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

function handleSetReason(sid, val) {
  try {
    const today = getToday();
    const en = getEnr(sid);
    assertCanWrite('attendance', en ? en.cid : state.cid);
    const r = todayRec(sid);
    if (r) {
      const recKey = `${sid}_${today}`;
      const auditPatch = buildAuditPatch('الحضور', 'سبب غياب ' + stuName(sid), r.reason || '—', val);
      r.id = recKey;
      r.reason = val;
      r.updatedAt = Date.now();
      queuePatchWrite({ [`rec/${recKey}`]: r, ...auditPatch });
      renderApp();
    }
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

function handleMarkAllPresent() {
  try {
    assertCanWrite('attendance', state.cid);
    roster(state.cid).forEach(s => {
      if (!todayRec(s.id)) setStudentStatusLogic(s.id, 'حاضر');
    });
    state.msg = 'تم تعليم الباقي حاضراً وحفظه جزئياً في السحابة';
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

function handleUndoAttendance() {
  try {
    assertCanWrite('attendance', state.cid);
    const today = getToday();
    const u = state.und.pop();
    if (!u) return;
    const recKey = `${u.sid}_${today}`;
    const idx = DB.rec.findIndex(r => r.sid == u.sid && r.date === today);
    if (idx > -1) DB.rec.splice(idx, 1);
    if (u.prev) {
      u.prev.id = recKey;
      DB.rec.push(u.prev);
    }
    const auditPatch = buildAuditPatch('الحضور', stuName(u.sid), '—', 'تراجع عن خطوة');
    queuePatchWrite({ [`rec/${recKey}`]: u.prev || null, ...auditPatch });
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

function handleCloseAttendance() {
  try {
    assertCanWrite('close_day', state.cid);
    const today = getToday();
    const ro = roster(state.cid);
    if (ro.some(s => !todayRec(s.id))) {
      state.msg = '!لم تمر على كل الصفوف بعد — راجع الصفوف ذات الحد المتقطع';
      renderApp();
      return;
    }
    const missingExcuse = ro.find(s => todayRec(s.id).st === 'بعذر' && !todayRec(s.id).reason);
    if (missingExcuse) {
      state.msg = '!حدّد سبب العذر قبل الإغلاق للطالب: ' + missingExcuse.name;
      renderApp();
      return;
    }
    const closeKey = state.cid + '_' + today;
    DB.closed[closeKey] = true;
    const auditPatch = buildAuditPatch('إغلاق الرصد', 'فصل ' + getCls(state.cid).name + ' (' + today + ')', 'مفتوح', 'مغلق');
    const issuedAlerts = issueAbsenceAlerts();
    state.msg = 'تم إغلاق رصد اليوم وتثبيته في السحابة' +
      (issuedAlerts ? ' — وأُصدر تلقائياً ' + toAr(issuedAlerts) + ' إشعار تجاوز غياب لولي الأمر والوكيل' : '');
    queuePatchWrite({ [`closed/${closeKey}`]: true, ...auditPatch }, true);
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

// شاشة الرصد السريع بالباركود / رقم الجلوس
function renderTeacherQRScanner() {
  const today = getToday();
  const recentToday = (DB.rec || []).filter(r => r.date === today).slice(-10).reverse();
  return `
    <div>
      <h1>📷 الرصد السريع بالباركود أو رقم الجلوس</h1>
      <p class="helper-text">وجّه قارئ الباركود إلى بطاقة الطالب أو اكتب رقم الجلوس (٤ أرقام) واضغط Enter لتسجيل الحضور فوراً.</p>
    </div>

    <div class="kpi-card" style="max-width:620px; border-inline-start-color:var(--turquoise);">
      <form onsubmit="handleQuickScanSubmit(event)">
        <div class="form-group">
          <label>امسح كود البطاقة أو أدخل رقم الجلوس:</label>
          <input id="qr-scan-input" type="text" class="form-control" style="font-size:22px; font-weight:800; text-align:center;"
            placeholder="مثال: 1023" autofocus autocomplete="off">
        </div>
        <div style="display:flex; gap:10px; align-items:center; flex-wrap:wrap;">
          <select id="qr-scan-status" class="form-control" style="width:auto;">
            <option value="حاضر">✅ تسجيل: حاضر</option>
            <option value="متأخر">⏰ تسجيل: متأخر (طابور)</option>
          </select>
          <button type="submit" class="btn btn-primary" style="flex:1;">تسجيل فوري</button>
        </div>
      </form>
      <div class="${state.msg && state.msg[0] === '!' ? 'error-msg' : 'ok-msg'}" style="margin-top:12px; font-size:17px;">
        ${escapeHtml((state.msg || '').replace(/^!/, ''))}
      </div>
    </div>

    <h2 style="margin-top:20px;">آخر الحركات المسجلة اليوم</h2>
    <div class="table-card">
      <table class="rasd-table">
        <thead><tr><th>الطالب</th><th>الفصل</th><th>رقم الجلوس</th><th>الحالة</th></tr></thead>
        <tbody>
          ${recentToday.map(r => {
            const en = getEnr(r.sid);
            return `
              <tr>
                <td><strong>${escapeHtml(stuName(r.sid))}</strong></td>
                <td>فصل ${en ? escapeHtml(toAr(getCls(en.cid).name)) : '—'}</td>
                <td>${en ? toAr(en.seat) : '—'}</td>
                <td>${statusBadge(r.st, STATUS_BADGE[r.st])}</td>
              </tr>
            `;
          }).join('') || '<tr><td colspan="4">لم يتم تسجيل حركات بعد اليوم.</td></tr>'}
        </tbody>
      </table>
    </div>
  `;
}

// الملاحظة ١٠: التحقق أن نص الـQR ينتمي لنطاق التطبيق عند مسح رابط كامل
function handleQuickScanSubmit(e) {
  e.preventDefault();
  try {
    const today = getToday();
    if (isTimeLockedNow()) {
      state.msg = '!القفل الزمني مُفعّل حالياً';
      renderApp();
      return;
    }
    const raw = document.getElementById('qr-scan-input').value.trim();
    const stVal = document.getElementById('qr-scan-status').value;
    let seat = null;

    if (/^\d{4}$/.test(raw)) {
      seat = raw;
    } else if (/^#(?:seat|parent)-(\d{4})$/.test(raw)) {
      seat = raw.match(/^#(?:seat|parent)-(\d{4})$/)[1];
    } else {
      const expectedPrefix = window.location.origin + window.location.pathname;
      if (raw.startsWith(expectedPrefix)) {
        const m = raw.match(/#(?:seat|parent)-(\d{4})/);
        if (m) seat = m[1];
      }
    }

    if (!seat) {
      state.msg = '!رمز البطاقة غير صالح أو لا ينتمي لبوابة المدرسة';
      renderApp();
      return;
    }

    const en = (DB.enr || []).find(x => String(x.seat) === seat && !x.archived);
    if (!en) {
      state.msg = '!رقم الجلوس غير مسجل في المدرسة: ' + seat;
      renderApp();
      return;
    }

    assertCanWrite('attendance', en.cid);
    if (isClassClosed(en.cid, today)) {
      state.msg = '!رصد هذا الفصل مغلق اليوم';
      renderApp();
      return;
    }

    const s = getStu(en.sid);
    if (!s || s.st !== 'نشط') {
      state.msg = '!ملف الطالب غير نشط';
      renderApp();
      return;
    }

    const recKey = `${s.id}_${today}`;
    let existing = (DB.rec || []).find(r => r.sid == s.id && r.date === today);
    if (existing) {
      existing.id = recKey;
      existing.st = stVal;
      existing.updatedAt = Date.now();
    } else {
      existing = { id: recKey, sid: s.id, uid: U.id, date: today, st: stVal, reason: '', note: 'رصد سريع', updatedAt: Date.now() };
      DB.rec.push(existing);
    }
    const auditPatch = buildAuditPatch('رصد سريع QR', s.name, '—', stVal);
    state.msg = `✓ تم تسجيل (${s.name} — فصل ${toAr(getCls(en.cid).name)}) كـ [${stVal}]`;
    queuePatchWrite({ [`rec/${recKey}`]: existing, ...auditPatch });
    renderApp();
    setTimeout(() => {
      const inp = document.getElementById('qr-scan-input');
      if (inp) inp.focus();
    }, 50);
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

document.addEventListener('keydown', e => {
  if (!U || U.role !== 'teacher' || currentView !== 'daily') return;
  if (['INPUT', 'SELECT', 'TEXTAREA'].includes(document.activeElement.tagName)) return;
  const today = getToday();
  if (isTimeLockedNow() || (state.period === 0 && isClassClosed(state.cid, today))) return;

  const q = state.searchQuery.trim();
  const list = q ? roster(state.cid).filter(s => s.name.includes(q) || String(getEnr(s.id).seat).includes(q)) : roster(state.cid);
  const startIdx = (state.attPage - 1) * state.pageSize;
  const pagedList = list.slice(startIdx, startIdx + state.pageSize);
  if (!pagedList.length) return;

  if (e.key === 'ArrowDown') {
    e.preventDefault();
    state.focusedRowIdx = (state.focusedRowIdx + 1) % pagedList.length;
    renderApp();
  } else if (e.key === 'ArrowUp') {
    e.preventDefault();
    state.focusedRowIdx = (state.focusedRowIdx - 1 + pagedList.length) % pagedList.length;
    renderApp();
  } else if (['1', '2', '3', '4'].includes(e.key)) {
    e.preventDefault();
    const stObj = pagedList[state.focusedRowIdx];
    if (stObj) {
      handleSetStatus(stObj.id, STATUS_LIST[Number(e.key) - 1], Math.min(state.focusedRowIdx + 1, pagedList.length - 1));
    }
  } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'z') {
    e.preventDefault();
    handleUndoAttendance();
  }
});

// ===== طلبات إعادة الفتح: المعلم يطلب، المسؤول/الوكيل يعتمد أو يرفض =====
function reopenReqFor(kind, cellKey) {
  return (DB.reopenReqs || []).filter(r => r && r.kind === kind && String(r.cellKey) === String(cellKey))
    .sort((x, y) => (y.ts || 0) - (x.ts || 0))[0] || null;
}
function reopenReqStatusBadge(req, cellOpen) {
  if (!req) return '';
  if (req.status === 'pending') return '<span class="badge badge-amber">📨 طلب إعادة فتح منتظر</span>';
  if (req.status === 'approved') return cellOpen ? '<span class="badge badge-green">✓ تم اعتماد إعادة الفتح' + (req.decidedBy ? ' — ' + escapeHtml(req.decidedBy) : '') + '</span>' : '';
  return cellOpen ? '' : '<span class="badge badge-red">✕ رُفض طلب إعادة الفتح' + (req.decidedBy ? ' — ' + escapeHtml(req.decidedBy) : '') + '</span>';
}
function handleRequestReopen(kind, cellKey, label) {
  try {
    const existing = reopenReqFor(kind, cellKey);
    if (existing && existing.status === 'pending') { state.msg = '!يوجد طلب إعادة فتح منتظر بالفعل لهذه الخانة'; renderApp(); return; }
    const reason = prompt('سبب طلب إعادة الفتح (اختياري):\n' + label, '');
    if (reason === null) return;
    const rid = 'rr_' + Date.now() + '_' + Math.floor(Math.random() * 1000);
    const rec = {
      id: rid, kind, cellKey: String(cellKey), cid: Number(state.cid),
      label: String(label), by: U.name, login: U.login, role: U.role,
      reason: String(reason || '').slice(0, 200),
      status: 'pending', ts: Date.now(), at: getToday()
    };
    DB.reopenReqs = DB.reopenReqs || [];
    DB.reopenReqs.push(rec);
    const auditPatch = buildAuditPatch(kind === 'att' ? 'الحضور' : 'الدرجات', 'طلب إعادة فتح — ' + label, 'مغلق', 'طلب إعادة فتح' + (rec.reason ? ' (' + rec.reason + ')' : ''));
    queuePatchWrite({ [`reopenReqs/${rid}`]: rec, ...auditPatch }, true);
    state.msg = '✓ تم إرسال طلب إعادة الفتح إلى مسؤول النظام والوكيل';
    renderApp();
  } catch (err) { state.msg = '!' + (err.message || 'تعذر إرسال الطلب'); renderApp(); }
}
function canDecideReopen() {
  return !!(U && (U.role === 'admin' || U.role === 'agent' || isProtectedAdmin(U)));
}
function handleApproveReopenRequest(rid) {
  try {
    assertCanWrite('admin_manage');
    const r = (DB.reopenReqs || []).find(x => x && x.id === rid);
    if (!r) return;
    if (!canDecideReopen()) { state.msg = '!اعتماد الطلبات مقصور على مسؤول النظام والوكيل'; renderApp(); return; }
    if (String(r.login) === String(U.login)) { state.msg = '!لا يمكنك اعتماد طلبك أنت — يعتمده مسؤول آخر'; renderApp(); return; }
    if (r.status !== 'pending') { state.msg = '!هذا الطلب لم يعد منتظراً'; renderApp(); return; }
    if (!confirm('اعتماد طلب إعادة الفتح؟\n' + r.label + '\nمقدم الطلب: ' + r.by)) return;
    const patch = {
      [`reopenReqs/${rid}/status`]: 'approved',
      [`reopenReqs/${rid}/decidedBy`]: U.name,
      [`reopenReqs/${rid}/decidedAt`]: getToday(),
      [`reopenReqs/${rid}/decidedTs`]: Date.now()
    };
    if (r.kind === 'att') { patch[`closed/${r.cellKey}`] = null; delete DB.closed[r.cellKey]; }
    else { patch[`gradeClose/${r.cellKey}`] = null; delete DB.gradeClose[r.cellKey]; }
    const auditPatch = buildAuditPatch(r.kind === 'att' ? 'الحضور' : 'الدرجات', 'اعتماد طلب إعادة فتح — ' + r.label, 'طلب من ' + r.by, 'أُعيد الفتح');
    Object.assign(r, { status: 'approved', decidedBy: U.name, decidedAt: getToday() });
    queuePatchWrite({ ...patch, ...auditPatch }, true);
    state.msg = '✓ تم اعتماد الطلب وإعادة فتح الخانة';
    renderApp();
  } catch (err) { state.msg = '!' + err.message; renderApp(); }
}
function handleDeclineReopenRequest(rid) {
  try {
    assertCanWrite('admin_manage');
    const r = (DB.reopenReqs || []).find(x => x && x.id === rid);
    if (!r) return;
    if (!canDecideReopen()) { state.msg = '!رفض الطلبات مقصور على مسؤول النظام والوكيل'; renderApp(); return; }
    if (String(r.login) === String(U.login)) { state.msg = '!لا يمكنك رفض طلبك أنت'; renderApp(); return; }
    if (r.status !== 'pending') { state.msg = '!هذا الطلب لم يعد منتظراً'; renderApp(); return; }
    if (!confirm('رفض طلب إعادة الفتح؟\n' + r.label + '\nمقدم الطلب: ' + r.by)) return;
    const patch = {
      [`reopenReqs/${rid}/status`]: 'declined',
      [`reopenReqs/${rid}/decidedBy`]: U.name,
      [`reopenReqs/${rid}/decidedAt`]: getToday(),
      [`reopenReqs/${rid}/decidedTs`]: Date.now()
    };
    const auditPatch = buildAuditPatch(r.kind === 'att' ? 'الحضور' : 'الدرجات', 'رفض طلب إعادة فتح — ' + r.label, 'طلب من ' + r.by, 'مرفوض');
    Object.assign(r, { status: 'declined', decidedBy: U.name, decidedAt: getToday() });
    queuePatchWrite({ ...patch, ...auditPatch }, true);
    state.msg = '✓ تم رفض الطلب — الخانة تبقى مغلقة';
    renderApp();
  } catch (err) { state.msg = '!' + err.message; renderApp(); }
}
function renderPendingReopenRequests() {
  if (!canDecideReopen()) return '';
  const rows = (DB.reopenReqs || []).filter(r => r && r.status === 'pending').sort((x, y) => (x.ts || 0) - (y.ts || 0));
  if (!rows.length) return '';
  return `
    <div class="table-card" style="margin-bottom:16px; border-inline-start:4px solid var(--amber);">
      <h3 style="margin:0 0 10px;">📨 طلبات إعادة فتح منتظرة (${toAr(rows.length)})</h3>
      <table class="rasd-table">
        <thead><tr><th>النوع</th><th>الخانة</th><th>مقدم الطلب</th><th>السبب</th><th>التاريخ</th><th>قرار</th></tr></thead>
        <tbody>
          ${rows.map(r => `<tr>
            <td>${r.kind === 'att' ? 'حضور' : 'درجات'}</td>
            <td>${escapeHtml(r.label)}</td>
            <td>${escapeHtml(r.by)} ${String(r.login) === String(U.login) ? '<span class="helper-text">(طلبك)</span>' : ''}</td>
            <td>${escapeHtml(r.reason || '—')}</td>
            <td>${escapeHtml(formatDateAr(r.at || ''))}</td>
            <td style="display:flex; gap:6px; flex-wrap:wrap;">
              ${String(r.login) === String(U.login)
                ? '<span class="helper-text">لا يمكنك اعتماد طلبك</span>'
                : `<button class="btn btn-primary btn-sm" onclick="handleApproveReopenRequest('${escapeHtml(r.id)}')">✓ اعتماد وفتح</button>
                   <button class="btn btn-danger btn-sm" onclick="handleDeclineReopenRequest('${escapeHtml(r.id)}')">✕ رفض</button>`}
            </td>
          </tr>`).join('')}
        </tbody>
      </table>
    </div>`;
}

// ===== إغلاق رصد الدرجات (تم الانتهاء) لكل خانة: فصل + مادة + مكوّن + أسبوع =====
function gradeCellKey(cid, subjId, tid, wk) {
  return `${cid}_${subjId || 1}_${tid}_${wk}`;
}
function currentGradeCell() {
  const t = (DB.types || []).find(x => x.id == state.tid) || (DB.types || [])[0] || { id: 1 };
  const wk = t.id == 1 ? state.wk : 1;
  const subjId = activeGradeSubjId();
  return { cid: state.cid, subjId, tid: t.id, wk, key: gradeCellKey(state.cid, subjId, t.id, wk), t };
}
function gradeCellCloseInfo() {
  const c = currentGradeCell();
  const rec = (DB.gradeClose || {})[c.key];
  return rec ? { ...c, rec } : null;
}
function handleCloseGradeCell() {
  try {
    assertCanWrite('grades', state.cid, U.subjId || 1);
    const c = currentGradeCell();
    if ((DB.gradeClose || {})[c.key]) return;
    const rec = { by: U.name, login: U.login, at: getToday(), ts: Date.now() };
    DB.gradeClose = DB.gradeClose || {};
    DB.gradeClose[c.key] = rec;
    const auditPatch = buildAuditPatch('الدرجات', 'إغلاق رصد ' + getSubj(c.subjId).name + ' — ' + c.t.name + (c.t.id == 1 ? ' — الأسبوع ' + toAr(c.wk) : '') + ' — فصل ' + toAr((getCls(c.cid) || {}).name || ''), 'مفتوح', 'تم الانتهاء');
    queuePatchWrite({ [`gradeClose/${c.key}`]: rec, ...auditPatch }, true);
    state.msg = '✓ تم تسجيل الانتهاء من رصد هذه الخانة';
    renderApp();
  } catch (err) {
    state.err = err.message;
    renderApp();
  }
}
function handleReopenGradeCell() {
  try {
    if (!isProtectedAdmin(U)) { state.err = 'إعادة فتح الرصد بعد الانتهاء مقصورة على أعلى مسؤول النظام'; renderApp(); return; }
    assertCanWrite('reopen_grades');
    const c = currentGradeCell();
    const rec = (DB.gradeClose || {})[c.key];
    if (!rec) return;
    if (!confirm('إعادة فتح رصد هذه الخانة للتعديل؟')) return;
    delete DB.gradeClose[c.key];
    const auditPatch = buildAuditPatch('الدرجات', 'إعادة فتح رصد ' + getSubj(c.subjId).name + ' — ' + c.t.name + (c.t.id == 1 ? ' — الأسبوع ' + toAr(c.wk) : '') + ' — فصل ' + toAr((getCls(c.cid) || {}).name || ''), 'مغلق بواسطة ' + rec.by, 'أُعيد الفتح');
    queuePatchWrite({ [`gradeClose/${c.key}`]: null, ...auditPatch }, true);
    state.msg = '✓ تم إعادة فتح الرصد للتعديل';
    renderApp();
  } catch (err) {
    state.err = err.message;
    renderApp();
  }
}

// قائمة الخانات المنتهية — تظهر لأعلى مسؤول النظام مع زر إعادة الفتح
function renderClosedGradeCells() {
  const rows = Object.keys(DB.gradeClose || {}).map(k => {
    const seg = String(k).split('_');
    const rec = DB.gradeClose[k] || {};
    return {
      key: k,
      cls: (getCls(Number(seg[0])) || {}).name || seg[0],
      subj: (getSubj(Number(seg[1])) || {}).name || seg[1],
      type: ((DB.types || []).find(x => x.id == seg[2]) || {}).name || seg[2],
      wk: seg[3],
      rec
    };
  }).sort((x, y) => (y.rec.ts || 0) - (x.rec.ts || 0));
  if (!rows.length) return '';
  return `
    <div class="table-card" style="margin-bottom:16px;">
      <h3 style="margin:0 0 10px;">🔒 الخانات المنتهية (تم إدخال درجاتها) — إعادة الفتح لأعلى مسؤول النظام</h3>
      <table class="rasd-table">
        <thead><tr><th>الفصل</th><th>المادة</th><th>المكوّن</th><th>الأسبوع</th><th>أنهاها</th><th>التاريخ</th><th>إجراء</th></tr></thead>
        <tbody>
          ${rows.map(r => `<tr>
            <td>فصل ${escapeHtml(toAr(r.cls))}</td>
            <td>${escapeHtml(r.subj)}</td>
            <td>${escapeHtml(r.type)}</td>
            <td>${escapeHtml(toAr(r.wk))}</td>
            <td>${escapeHtml(r.rec.by || '—')}</td>
            <td>${escapeHtml(formatDateAr(r.rec.at || ''))}</td>
            <td><button class="btn btn-secondary btn-sm" onclick="reopenGradeCellByKey('${escapeHtml(r.key)}')">🔓 إعادة الفتح</button></td>
          </tr>`).join('')}
        </tbody>
      </table>
    </div>`;
}
function reopenGradeCellByKey(key) {
  try {
    if (!isProtectedAdmin(U)) { state.err = 'إعادة الفتح مقصورة على أعلى مسؤول النظام'; renderApp(); return; }
    assertCanWrite('reopen_grades');
    const rec = (DB.gradeClose || {})[key];
    if (!rec) return;
    if (!confirm('إعادة فتح رصد هذه الخانة للتعديل؟')) return;
    const seg = String(key).split('_');
    const label = 'إعادة فتح رصد ' + getSubj(Number(seg[1])).name + ' — ' + ((DB.types || []).find(x => x.id == seg[2]) || {}).name + ' — الأسبوع ' + toAr(seg[3]) + ' — فصل ' + toAr((getCls(Number(seg[0])) || {}).name || '');
    delete DB.gradeClose[key];
    const auditPatch = buildAuditPatch('الدرجات', label, 'مغلق بواسطة ' + rec.by, 'أُعيد الفتح');
    queuePatchWrite({ [`gradeClose/${key}`]: null, ...auditPatch }, true);
    state.msg = '✓ تم إعادة فتح الرصد للتعديل';
    renderApp();
  } catch (err) { state.err = err.message; renderApp(); }
}

// المادة النشطة في شاشة الدرجات: المعلم على مادته، والوكيل/مسؤول النظام يختار المادة
function activeGradeSubjId() {
  if (U && U.role === 'teacher') return Number(U.subjId || 1);
  const subs = DB.subj || [];
  const picked = Number(state.gradeSubjId || 0);
  if (picked && subs.some(s => Number(s.id) === picked)) return picked;
  return subs.length ? Number(subs[0].id) : 1;
}

// شاشة رصد الدرجات
function renderTeacherGrades() {
  const myClasses = allowedClassesForUser();
  if (myClasses.length && !myClasses.some(c => c.id == state.cid)) state.cid = myClasses[0].id;
  const ro = myClasses.length ? roster(state.cid) : [];
  const canEditGrades = !!U && (U.role === 'teacher' || U.role === 'agent');
  const mySubjId = activeGradeSubjId();
  const t = (DB.types || []).find(x => x.id == state.tid) || DB.types[0];
  const wk = t.id == 1 ? state.wk : 1;
  const closeRec = (DB.gradeClose || {})[gradeCellKey(state.cid, mySubjId, t.id, wk)] || null;
  const cellTitle = `${getSubj(mySubjId).name} — ${t.name}${t.id == 1 ? ' — الأسبوع ' + toAr(wk) : ''} — فصل ${toAr((getCls(state.cid) || {}).name || '')}`;

  return `
    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
      <div>
        <h1>رصد الدرجات — مادة ${escapeHtml(getSubj(mySubjId).name)}</h1>
        <p class="helper-text">الدرجات محفوظة لكل مادة على حدة، والحفظ تلقائي بمجرد الخروج من الخانة.
        التنقل بين الخانات بلوحة المفاتيح: <strong>Tab</strong> للطالب التالي و<strong>Shift+Tab</strong> للسابق (وبعد آخر طالب يرجع لأول خانة)، و<strong>Enter</strong> يحفظ وينتقل.</p>
      </div>
      <div style="display:flex; gap:10px; align-items:center; flex-wrap:wrap;">
        ${classSelectorHTML(true)}
        ${(!U || U.role !== 'teacher') ? `
          <select class="form-control" style="width:auto; min-height:44px;" onchange="state.gradeSubjId=Number(this.value); renderApp()">
            ${(DB.subj || []).map(s => `<option value="${s.id}" ${Number(s.id) === Number(mySubjId) ? 'selected' : ''}>${escapeHtml(s.name)}</option>`).join('')}
          </select>
        ` : ''}
        ${t.id == 1 ? `
          <select class="form-control" style="width:auto; min-height:44px;" onchange="state.wk=Number(this.value); renderApp()">
            ${[1, 2, 3, 4].map(w => `<option value="${w}" ${w == wk ? 'selected' : ''}>الأسبوع ${toAr(w)}</option>`).join('')}
          </select>
        ` : ''}
      </div>
    </div>

    <div class="tabs-bar">
      ${(DB.types || []).map(x => {
        const w = getWeight(x.id);
        return `
          <button class="tab-pill ${x.id == t.id ? 'active' : ''}" onclick="state.tid=${x.id}; state.err=''; renderApp()">
            ${escapeHtml(x.name)} (${w === null ? 'غير مُعرَّف' : '٪' + toAr(w)})
          </button>
        `;
      }).join('')}
    </div>

    <div class="kpi-card" style="margin-bottom:14px; display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap; border-inline-start-color:${closeRec ? 'var(--green)' : 'var(--turquoise)'};">
      <div>
        <div class="field-label">حالة رصد هذه الخانة</div>
        ${closeRec
          ? `<div style="font-size:17px; font-weight:700; color:var(--green);">✓ تم الانتهاء من الرصد</div>
             <div class="helper-text">أغلقتها: ${escapeHtml(closeRec.by || '—')} — بتاريخ ${escapeHtml(formatDateAr(closeRec.at || ''))}${closeRec.login ? ' (' + escapeHtml(closeRec.login) + ')' : ''}</div>`
          : `<div style="font-size:17px; font-weight:700;">⏳ الرصد مفتوح — لم يُسجَّل الانتهاء بعد</div>
             <div class="helper-text">${escapeHtml(cellTitle)}</div>`}
      </div>
      <div style="display:flex; gap:8px; flex-wrap:wrap;">
        ${closeRec
          ? (isProtectedAdmin(U)
              ? `<button class="btn btn-secondary" onclick="handleReopenGradeCell()">🔓 إعادة الفتح للتعديل</button>`
              : (canEditGrades
                  ? `<span class="badge badge-green">🔒 مغلق بعد الانتهاء</span>
                 <button class="btn btn-secondary" onclick="handleRequestReopen('grades','${escapeHtml(gradeCellKey(state.cid, mySubjId, t.id, wk))}','${escapeHtml(cellTitle)}')">📨 طلب إعادة فتح</button>`
                  : `<span class="badge badge-green">🔒 مغلق بعد الانتهاء</span>`))
          : (canEditGrades
              ? `<button class="btn btn-primary" onclick="handleCloseGradeCell()">✓ تم الانتهاء من الرصد</button>`
              : `<span class="badge badge-blue">👁 عرض فقط — تعديل الدرجات للمعلم والوكيل</span>`)}
        ${reopenReqStatusBadge(reopenReqFor('grades', gradeCellKey(state.cid, mySubjId, t.id, wk)), !closeRec)}
        ${isProtectedAdmin(U) ? `<button class="btn btn-secondary" onclick="handleOpenAllComponentsForClass()">🔓 فتح كل مكوّنات هذا الفصل</button>` : ''}
        ${isProtectedAdmin(U) && !closeRec && Object.keys(DB.gradeClose || {}).length ? `<span class="helper-text">🔒 خانات منتهية أخرى: ${toAr(Object.keys(DB.gradeClose || {}).length)} — قائمة إعادة الفتح بالأسفل</span>` : ''}
      </div>
    </div>
    <div class="ok-msg">${escapeHtml(state.msg || '')}</div>
    ${isProtectedAdmin(U) ? renderClosedGradeCells() : ''}
    ${getWeight(t.id) === null ? '<div class="error-msg">⚠️ وزن هذا المكوّن غير مُعرَّف في إعدادات الأوزان.</div>' : ''}
    <div class="error-msg">${escapeHtml(state.err || '')}</div>

    <div class="table-card">
      <table class="rasd-table cards-sm">
        <thead>
          <tr>
            <th>اسم الطالب</th>
            <th>رقم الجلوس</th>
            <th>الدرجة</th>
            <th>العظمى</th>
            <th>المعدل الفعلي (١٠٠)</th>
            <th>التقدير / الحالة</th>
          </tr>
        </thead>
        <tbody>
          ${ro.length ? ro.map(s => {
            const a = (DB.ass || []).find(x => x.sid == s.id && (x.subjId || 1) == mySubjId && x.t == t.id && x.wk == wk);
            const c = calcStudentTotal(s.id, mySubjId);
            const inp = t.id == 2
              ? `<strong>${toAr(attScore(s.id))}</strong> <span class="helper-text">(مشتقة من الغياب)</span>`
              : (!canEditGrades
                  ? `<strong>${a ? toAr(a.sc) : '—'}</strong>`
                  : `<input type="number" step="0.25" min="0" max="${t.max}" class="form-control grade-input" data-idx="${s.id}"
                  style="width:105px; min-height:42px;"
                  value="${a ? a.sc : ''}" placeholder="${closeRec ? '—' : 'ناقص'}" ${closeRec ? 'disabled title="تم الانتهاء من الرصد"' : ''}
                  onkeydown="handleGradeKey(event, this)"
                  onchange="handleSaveScore(${s.id}, this.value)">`);
            return `
              <tr class="${t.id != 2 && !a ? 'row-pending' : ''}">
                <td data-col="name"><strong>${escapeHtml(s.name)}</strong></td>
                <td data-col="seat">${toAr(getEnr(s.id).seat)}</td>
                <td data-col="score" data-label="الدرجة">${inp}<span class="card-max">من ${toAr(t.max)}</span></td>
                <td data-col="max">${toAr(t.max)}</td>
                <td data-col="avg" data-label="المعدل الفعلي"><strong>${fmtDec(c.tot)}</strong></td>
                <td data-col="grade" data-label="التقدير">${escapeHtml(c.g)} ${c.incomplete ? statusBadge('ناقص ' + toAr(c.miss), 'amber') : statusBadge('مكتمل', 'green')}</td>
              </tr>
            `;
          }).join('') : '<tr><td colspan="6">لا يوجد طلاب في هذا الفصل بعد.</td></tr>'}
        </tbody>
      </table>
    </div>
  `;
}

// التنقل بلوحة المفاتيح بين خانات الدرجات: Tab للأسفل، Shift+Tab للأعلى، Enter للحفظ والانتقال
function handleGradeKey(ev, el) {
  if (ev.key !== 'Tab' && ev.key !== 'Enter') return;
  ev.preventDefault();
  // الخانات المتاحة فقط: المقفولة بعد انتهاء الرصد أو غير القابلة للتعديل لها disabled فتُستبعد
  const list = Array.from(document.querySelectorAll('.grade-input:not([disabled])'));
  const i = list.indexOf(el);
  if (i === -1) return;
  // Tab للأمام وللخلف مع دوران: بعد آخر طالب يرجع لأول خانة، وقبل أول طالب يروح لآخر خانة
  const n = list.length;
  const nextEl = list[ev.shiftKey ? (i - 1 + n) % n : (i + 1) % n] || null;
  const sid = Number(el.getAttribute('data-idx'));
  state.focusGradeSid = nextEl ? Number(nextEl.getAttribute('data-idx')) : sid;
  const val = el.value;
  // الحفظ التلقائي عند تغيّر القيمة فقط، والتنقل يحصل في كل الأحوال (حتى لو الخانة فاضية)
  if (val !== String(el.defaultValue || '')) {
    handleSaveScore(sid, val);
  } else {
    renderApp();
  }
}

// الملاحظة ٣: حفظ الدرجة بمفتاح السجل ass/<sid>_<subjId>_<t>_<wk>
function handleSaveScore(sid, val) {
  try {
    const today = getToday();
    const mySubjId = activeGradeSubjId();
    const en = getEnr(sid);
    assertCanWrite('grades', en ? en.cid : state.cid, mySubjId);
    const closeInfo = gradeCellCloseInfo();
    if (closeInfo) {
      state.err = 'تم الانتهاء من رصد هذه الخانة — لا يمكن التعديل (بواسطة ' + closeInfo.rec.by + '). أعلى مسؤول النظام فقط يمكنه إعادة الفتح.';
      renderApp();
      return;
    }

    const t = DB.types.find(x => x.id == state.tid);
    const wk = t.id == 1 ? state.wk : 1;
    const assKey = `${sid}_${mySubjId}_${t.id}_${wk}`;
    const idx = DB.ass.findIndex(a => a.sid == sid && (a.subjId || 1) == mySubjId && a.t == t.id && a.wk == wk);
    state.err = '';

    if (val === '') return;
    const x = Math.round(Number(val) * 100) / 100;
    if (!Number.isFinite(x) || x < 0) {
      state.err = 'الدرجة يجب أن تكون رقماً من صفر إلى ' + toAr(t.max);
      renderApp();
      return;
    }
    if (x > t.max) {
      state.err = 'الدرجة أكبر من العظمى (' + toAr(t.max) + ') للطالب: ' + stuName(sid);
      renderApp();
      return;
    }

    let auditPatch;
    let targetAss;
    // الفصل إجباري في السجل: قواعد الأمان تتحقق من انتماء المعلم للفصل عبر الحقل cls
    const recCls = String((en && en.cid) || state.cid || '');
    if (idx > -1) {
      auditPatch = buildAuditPatch('الدرجات', `${stuName(sid)} (${getSubj(mySubjId).name})`, DB.ass[idx].sc, x);
      DB.ass[idx].id = assKey;
      DB.ass[idx].cls = recCls || DB.ass[idx].cls;
      DB.ass[idx].sc = x;
      DB.ass[idx].updatedAt = Date.now();
      targetAss = DB.ass[idx];
    } else {
      auditPatch = buildAuditPatch('الدرجات', `${stuName(sid)} (${getSubj(mySubjId).name})`, '—', x);
      targetAss = {
        id: assKey,
        sid: Number(sid),
        cls: recCls,
        subjId: mySubjId,
        t: t.id,
        wk,
        sc: x,
        date: today,
        updatedAt: Date.now()
      };
      DB.ass.push(targetAss);
    }
    queuePatchWrite({ [`ass/${assKey}`]: targetAss, ...auditPatch });
    renderApp();
  } catch (err) {
    state.err = err.message;
    renderApp();
  }
}

// =========================================================================
// شاشة الطلاب الأوائل والمواظبين + منع الشهادة عند نقص الرصد (الملاحظة ٩)
// =========================================================================
function renderHonorsAndCertificates() {
  const ro = roster(state.cid);
  const subjId = (U && U.role === 'teacher') ? (U.subjId || 1) : null;
  const ranked = ro.map(s => {
    const scoreObj = subjId
      ? calcStudentTotal(s.id, subjId)
      : (() => {
          const all = calcStudentAllSubjects(s.id);
          return { tot: all.pct, g: all.g, incomplete: all.incomplete, miss: all.perSubj.reduce((acc, p) => acc + p.miss, 0) };
        })();
    const abs = absCount(s.id);
    return { s, tot: scoreObj.tot, g: scoreObj.g, incomplete: scoreObj.incomplete, abs };
  }).sort((a, b) => (a.incomplete === b.incomplete ? 0 : (a.incomplete ? 1 : -1)) || b.tot - a.tot || a.abs - b.abs);

  const topStudents = ranked.slice(0, 5);
  const selectedEntry = state.certSid
    ? (ranked.find(r => r.s.id == state.certSid) || topStudents[0] || null)
    : (topStudents[0] || null);
  const schoolName = DB.set.schoolName || 'مدرسة النور الإعدادية';
  const cls = getCls(state.cid);
  const canPrintCert = selectedEntry && !selectedEntry.incomplete;

  return `
    <div class="no-print" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
      <div>
        <h1>🏆 لوحة المتفوقين وشهادات التقدير الفورية</h1>
        <p class="helper-text">ترتيب أوائل الفصل تلقائياً. لا تُصدر شهادة تقدير لطالب لم يكتمل رصد درجاته.</p>
      </div>
      <div style="display:flex; gap:10px; align-items:center;">
        ${classSelectorHTML(U && U.role === 'teacher')}
        <button class="btn btn-primary" ${!canPrintCert ? 'disabled' : ''} onclick="window.print()">🖨️ طباعة الشهادة المعروضة</button>
      </div>
    </div>

    <div class="table-card no-print">
      <table class="rasd-table">
        <thead>
          <tr>
            <th>المركز</th>
            <th>اسم الطالب</th>
            <th>رقم الجلوس</th>
            <th>${subjId ? `درجة ${escapeHtml(getSubj(subjId).name)} (١٠٠)` : 'النسبة العامة (١٠٠٪)'}</th>
            <th>أيام الغياب</th>
            <th>التقدير</th>
            <th>شهادة التقدير</th>
          </tr>
        </thead>
        <tbody>
          ${topStudents.map((item, idx) => `
            <tr>
              <td>${statusBadge('المركز ' + toAr(idx + 1), 'gold')}</td>
              <td><strong>${escapeHtml(item.s.name)}</strong></td>
              <td>${toAr(getEnr(item.s.id).seat)}</td>
              <td><strong>${fmtDec(item.tot)}</strong></td>
              <td>${item.abs === 0 ? statusBadge('مواظبة ١٠٠٪', 'green') : toAr(item.abs) + ' يوم'}</td>
              <td>${item.incomplete ? statusBadge(item.g, 'amber') : escapeHtml(item.g)}</td>
              <td>
                ${item.incomplete
                  ? '<span class="helper-text">بانتظار استكمال الرصد</span>'
                  : `<button class="btn btn-gold btn-sm" onclick="state.certSid=${item.s.id}; renderApp()">📜 معاينة الشهادة</button>`}
              </td>
            </tr>
          `).join('') || '<tr><td colspan="7">لا يوجد طلاب في هذا الفصل بعد.</td></tr>'}
        </tbody>
      </table>
    </div>

    ${selectedEntry ? (selectedEntry.incomplete ? `
      <div class="kpi-card no-print" style="margin-top:16px; border-inline-start-color:var(--amber);">
        <div class="error-msg">⚠️ لا يمكن إصدار شهادة تقدير للطالب (${escapeHtml(selectedEntry.s.name)}) لوجود مكوّنات درجات غير مرصودة بعد.</div>
      </div>
    ` : `
      <div class="certificate-box">
        <div class="cert-header">${escapeHtml(schoolName)} — العام الدراسي ${escapeHtml(DB.set.academicYear || '٢٠٢٦ / ٢٠٢٧')}</div>
        <div class="cert-title">شهادة تفوق ومواظبة</div>
        <p style="font-size:18px; color:var(--text-muted);">تتقدم إدارة المدرسة وأسرة الإشراف بخالص التهنئة والتقدير إلى الطالب / الطالبة:</p>
        <div class="cert-student">${escapeHtml(selectedEntry.s.name)}</div>
        <div class="cert-body">
          المقيد بـ <strong>${escapeHtml(cls.grade)} — فصل (${escapeHtml(toAr(cls.name))})</strong>،<br>
          وذلك لتفوقه الدراسي الملحوظ وحصوله على تقدير <strong>(${escapeHtml(selectedEntry.g)})</strong> بمجموع <strong>(${fmtDec(selectedEntry.tot)})</strong> والتزامه بالانضباط والمواظبة،<br>
          متمنين له دوام التوفيق والنجاح.
        </div>
        <div class="sig-row" style="margin-top:36px;">
          <span>معلم المادة: ${U && U.role === 'teacher' ? escapeHtml(U.name) : '....................'}</span>
          <span>وكيل المرحلة: ....................</span>
          <span>يُعتمد، مدير المدرسة: ....................</span>
        </div>
      </div>
    `) : ''}
  `;
}

// =========================================================================
// 4. التقارير والكشوف الرسمية وقوالب الطباعة
// =========================================================================
const chunkArray = (arr, size) => {
  const out = [];
  for (let i = 0; i < arr.length; i += size) out.push(arr.slice(i, i + size));
  return out;
};

function buildSheetHeader(c, tp, title, subjId = 1) {
  const today = getToday();
  const subjName = getSubj(subjId).name;
  const teacherName = U ? U.name : 'معلم المادة';
  return `
    <h3>${escapeHtml(tp.head)}</h3>
    <h3>${escapeHtml(title)}</h3>
    <p style="text-align:center; font-size:14px; margin:6px 0;">
      الفصل: <strong>${escapeHtml(toAr(c.name))}</strong> — ${escapeHtml(c.grade)} | المادة: <strong>${escapeHtml(subjName)}</strong> |
      المعلم: <strong>${escapeHtml(teacherName)}</strong> | العام الدراسي: <strong>${escapeHtml(DB.set.academicYear || '٢٠٢٦ / ٢٠٢٧')}</strong> |
      تاريخ الإصدار: <strong>${formatDateAr(today)}</strong>
    </p>
  `;
}

// أعمدة كشف الدرجات الافتراضية — مطابقة لملف التصميم (٢-ي):
// أربعة أسابيع للمهام التحريرية (٢٠ لكل أسبوع = ٨٠)، المهام الأدائية ١٠، المواظبة والسلوك ٥،
// الاختبار القصير ٥ = مجموع الشهر ١٠٠، ثم مجموع الأشهر ٣٠٠، ثم التقدير.
// لا تُنقل أي درجة مسجلة ولا تُحذف: كل عمود يُقرأ من نوع التقييم المسجّل ويُحوَّل نسبياً إلى مقياس العمود.
const DESIGN_GRADE_COLUMNS = [
  { k: 'w1', label: 'المهام التحريرية — الأسبوع ١', max: 20, src: 'w1' },
  { k: 'w2', label: 'المهام التحريرية — الأسبوع ٢', max: 20, src: 'w2' },
  { k: 'w3', label: 'المهام التحريرية — الأسبوع ٣', max: 20, src: 'w3' },
  { k: 'w4', label: 'المهام التحريرية — الأسبوع ٤', max: 20, src: 'w4' },
  { k: 'perf', label: 'المهام الأدائية', max: 10, src: 't3' },
  { k: 'beh', label: 'المواظبة والسلوك', max: 5, src: 't2' },
  { k: 'quiz', label: 'الاختبار القصير', max: 5, src: 't4' },
  { k: 'month', label: 'مجموع الشهر', max: 100, src: 'month' },
  { k: 'months', label: 'مجموع الأشهر', max: 300, src: 'months' },
  { k: 'grade', label: 'التقدير', max: 0, src: 'grade' }
];

const GRADE_COL_SOURCES = [
  { v: 'w1', t: 'المهام التحريرية — الأسبوع ١ (من التقييم الأسبوعي)' },
  { v: 'w2', t: 'المهام التحريرية — الأسبوع ٢ (من التقييم الأسبوعي)' },
  { v: 'w3', t: 'المهام التحريرية — الأسبوع ٣ (من التقييم الأسبوعي)' },
  { v: 'w4', t: 'المهام التحريرية — الأسبوع ٤ (من التقييم الأسبوعي)' },
  { v: 't3', t: 'المهام الأدائية (نوع التقييم ٣)' },
  { v: 't2', t: 'المواظبة والسلوك (نوع التقييم ٢ — مشتقة)' },
  { v: 't4', t: 'الاختبار القصير (نوع التقييم ٤)' },
  { v: 't5', t: 'أعمال السنة (نوع التقييم ٥)' },
  { v: 'month', t: 'مجموع الشهر (محسوب)' },
  { v: 'months', t: 'مجموع الأشهر (محسوب)' },
  { v: 'grade', t: 'التقدير (محسوب)' }
];

const gradeCols = tp => (Array.isArray(tp && tp.cols) && tp.cols.length ? tp.cols : DESIGN_GRADE_COLUMNS);
const isComputedCol = src => src === 'month' || src === 'months' || src === 'grade';

// قيمة عمود واحد لطالب: تُقرأ من النوع المسجّل ثم تُقاس على عظمى العمود
function colValueFor(sid, subjId, col) {
  const types = DB.types || [];
  if (col.src === 't2') {
    const ty = types.find(x => x.id == 2);
    if (!ty) return null;
    return attScore(sid);
  }
  const wm = /^w([1-4])$/.exec(String(col.src || ''));
  if (wm) {
    const wk = Number(wm[1]);
    const ty = types.find(x => x.id == 1);
    const a = (DB.ass || []).find(x => x.sid == sid && Number(x.subjId || 1) === Number(subjId) && Number(x.t) === 1 && Number(x.wk) === wk && x.sc !== null && x.sc !== undefined && x.sc !== '');
    if (!a || !ty) return null;
    return Number(a.sc);
  }
  const tm = /^t(\d+)$/.exec(String(col.src || ''));
  if (tm) {
    const ty = types.find(x => String(x.id) === tm[1]);
    if (!ty) return null;
    const entries = (DB.ass || []).filter(a => a.sid == sid && Number(a.subjId || 1) === Number(subjId) && String(a.t) === tm[1] && a.sc !== null && a.sc !== undefined && a.sc !== '');
    if (!entries.length) return null;
    const avg = entries.reduce((acc, a) => acc + Number(a.sc), 0) / entries.length;
    return Math.round(avg * 10) / 10;
  }
  return null;
}

// صف الطالب في الكشف: قيم الأعمدة + مجموع الشهر + مجموع الأشهر + التقدير
function calcSheetRow(sid, subjId, cols) {
  const vals = {};
  let sum = 0;
  let sumMax = 0;
  cols.forEach(c => {
    if (isComputedCol(c.src)) return;
    const v = colValueFor(sid, subjId, c);
    vals[c.k] = v;
    sumMax += Number(colMaxOf(c) || 0);
    if (v !== null && v !== undefined) sum += v;
  });
  const pct = sumMax ? (sum / sumMax) * 100 : 0;
  vals.__month = Math.round(sum * 10) / 10;
  vals.__monthMax = sumMax;
  vals.__months = Math.round(sum * 10) / 10;
  vals.__pct = pct;
  vals.__grade = getGradeLabel(pct);
  return vals;
}

function buildGradesSheetHTML(cid, tp, subjId = 1) {
  let ro = roster(cid);
  if (!ro.length) return '<div class="kpi-card">لا يوجد طلاب في هذا الفصل لعرض الكشف.</div>';
  if (tp.rows > 0) ro = ro.slice(0, tp.rows);
  const cols = gradeCols(tp);
  const monthTotals = ro.map(s => calcSheetRow(s.id, subjId, cols).__month);
  let counter = 0;

  return chunkArray(ro, tp.pr).map((pageRows, pi, pages) => `
    <div class="print-sheet">
      ${buildSheetHeader(getCls(cid), tp, 'كشف درجات الفصل — ' + getSubj(subjId).name, subjId)}
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr>
              <th>م</th>
              <th>اسم الطالب</th>
              <th>رقم الجلوس</th>
              ${cols.map(c => {
                const mx = colMaxOf(c);
                const lbl = c.src === 'grade' ? 'التقدير' : (mx === null ? (c.src === 'months' ? toAr(cols.filter(x => !isComputedCol(x.src)).reduce((a, x) => a + (colMaxOf(x) || 0), 0) * 3) : toAr(cols.filter(x => !isComputedCol(x.src)).reduce((a, x) => a + (colMaxOf(x) || 0), 0))) : toAr(mx));
                return `<th>${escapeHtml(c.label)}<br><small>(${lbl})</small></th>`;
              }).join('')}
            </tr>
          </thead>
          <tbody>
            ${pageRows.map(s => {
              const v = calcSheetRow(s.id, subjId, cols);
              counter++;
              return `
                <tr>
                  <td>${toAr(counter)}</td>
                  <td><strong>${escapeHtml(s.name)}</strong></td>
                  <td>${toAr(getEnr(s.id).seat)}</td>
                  ${cols.map(c => {
                    if (c.src === 'grade') return `<td>${escapeHtml(v.__grade)}</td>`;
                    if (c.src === 'month') return `<td><strong>${fmtDec(v.__month)}</strong></td>`;
                    if (c.src === 'months') return `<td>${fmtDec(v.__months)}</td>`;
                    const x = v[c.k];
                    return `<td>${x === null || x === undefined ? '—' : fmtDec(x)}</td>`;
                  }).join('')}
                </tr>
              `;
            }).join('')}
          </tbody>
        </table>
      </div>
      ${pi === pages.length - 1 ? `
        <p style="margin-top:12px; font-weight:700; font-size:14px;">
          عدد الطلاب: ${toAr(ro.length)} — أعلى درجة: ${fmtDec(Math.max(...monthTotals))} —
          أدنى درجة: ${fmtDec(Math.min(...monthTotals))} — متوسط الفصل: ${fmtDec(avgArr(monthTotals))}
        </p>
        <div class="sig-row">
          ${tp.foot.split('|').map(sig => `<span>${escapeHtml(sig)}: ........................</span>`).join('')}
        </div>
      ` : `<p class="helper-text">صفحة ${toAr(pi + 1)} من ${toAr(pages.length)}</p>`}
      <p class="helper-text" style="margin-top:8px;">
        القالب: ${escapeHtml(tp.name)} — النسخة ${toAr(tp.ver)} | مجموع الأشهر تراكمي على ثلاثة أشهر.
        الدرجة العظمى لكل عمود تُقرأ من إعدادات نوع التقييم، والدرجات معروضة كما سُجّلت بلا أي تحويل.
      </p>
    </div>
  `).join('');
}

function buildAttendanceSheetHTML(cid, tp) {
  const today = getToday();
  const ro = roster(cid);
  if (!ro.length) return '<div class="kpi-card">لا يوجد طلاب في هذا الفصل لعرض السجل.</div>';
  const d0 = new Date(today + 'T12:00:00+02:00');
  const sat = addDays(today, -((d0.getDay() + 1) % 7));
  const weeks = [];
  for (let w = tp.weeks - 1; w >= 0; w--) {
    const start = addDays(sat, -7 * w);
    weeks.push([0, 1, 2, 3, 4, 5].map(i => addDays(start, i)));
  }
  const ds = weeks.flat();
  const studyDaysCount = ds.filter(d => d <= today && isStudyDay(d)).length;
  let counter = 0;

  return chunkArray(ro, tp.pr).map((pageRows, pi, pages) => `
    <div class="print-sheet">
      ${buildSheetHeader(getCls(cid), tp, 'سجل رصد الغياب الأسبوعي', U.subjId || 1)}
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr>
              <th>م</th>
              <th>الاسم</th>
              ${ds.map(d => `<th>${toAr(d.slice(8))}</th>`).join('')}
              <th>إجمالي الغياب</th>
              <th>إجمالي الحضور</th>
              <th>ملاحظات</th>
            </tr>
          </thead>
          <tbody>
            ${pageRows.map(s => {
              counter++;
              let ab = 0;
              const cells = ds.map(d => {
                const r = DB.rec.find(x => x.sid == s.id && x.date === d);
                if (r && (r.st === 'غائب' || r.st === 'بعذر')) ab++;
                const code = r ? ({ 'غائب': 'غ', 'متأخر': 'ت', 'بعذر': 'ع' }[r.st] || '') : '';
                return `<td>${code}</td>`;
              }).join('');
              return `
                <tr>
                  <td>${toAr(counter)}</td>
                  <td><strong>${escapeHtml(s.name)}</strong></td>
                  ${cells}
                  <td>${toAr(ab)}</td>
                  <td>${toAr(Math.max(0, studyDaysCount - ab))}</td>
                  <td></td>
                </tr>
              `;
            }).join('')}
          </tbody>
        </table>
      </div>
      <p class="helper-text">غ = غائب، ت = متأخر، ع = بعذر. (${toAr(tp.weeks)} أسابيع من السبت إلى الخميس)</p>
      ${pi === pages.length - 1 ? `
        <div class="sig-row">
          ${tp.foot.split('|').map(sig => `<span>${escapeHtml(sig)}: ........................</span>`).join('')}
        </div>
      ` : ''}
      <p class="helper-text">القالب: ${escapeHtml(tp.name)} — النسخة ${toAr(tp.ver)} — صفحة ${toAr(pi + 1)}</p>
    </div>
  `).join('');
}

function renderTeacherReports() {
  const ty = state.rp === 'a' ? 'a' : 'g';
  const mySubjId = activeGradeSubjId();
  const tps = tplsFor(ty, state.cid, mySubjId);
  const tp = tps.find(t => t.id == state.tp[ty]) || defaultTpl(ty, state.cid, mySubjId) || tps[0];

  return `
    <div class="no-print" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
      <div>
        <h1>الكشوف والتقارير الرسمية</h1>
        <p class="helper-text">مطابقة لقاعدة البيانات السحابية لحظة الإصدار دون نقل يدوي.</p>
      </div>
      <div style="display:flex; gap:10px; flex-wrap:wrap;">
        <button class="btn btn-secondary" onclick="${ty === 'g' ? `exportGradesExcelCSV(${state.cid}, ${mySubjId})` : `exportAttendanceExcelCSV(${state.cid})`}">📊 تصدير Excel (CSV)</button>
        <button class="btn btn-secondary" onclick="handleIssueReport()">✓ توثيق الإصدار</button>
        <button class="btn btn-primary" onclick="window.print()">🖨️ طباعة / حفظ PDF</button>
      </div>
    </div>

    <div class="tabs-bar no-print">
      <button class="tab-pill ${ty === 'g' ? 'active' : ''}" onclick="state.rp='g'; renderApp()">كشف الدرجات</button>
      <button class="tab-pill ${ty === 'a' ? 'active' : ''}" onclick="state.rp='a'; renderApp()">سجل الغياب</button>
    </div>

    <div class="no-print" style="display:flex; gap:10px; align-items:center; margin-bottom:12px;">
      ${classSelectorHTML(true)}
      <select class="form-control" style="width:auto; min-height:44px;" onchange="state.tp['${ty}']=Number(this.value); renderApp()">
        ${tps.map(t => `<option value="${t.id}" ${t.id == tp.id ? 'selected' : ''}>${escapeHtml(t.name)} (نسخة ${toAr(t.ver)})</option>`).join('')}
      </select>
    </div>

    <div class="ok-msg no-print">${escapeHtml(state.msg || '')}</div>
    ${ty === 'g' ? buildGradesSheetHTML(state.cid, tp, mySubjId) : buildAttendanceSheetHTML(state.cid, tp)}
  `;
}

async function handleIssueReport() {
  const today = getToday();
  const ty = state.rp === 'a' ? 'a' : 'g';
  const tp = DB.tpl.find(t => t.id == state.tp[ty]) || defaultTpl(ty, state.cid, activeGradeSubjId());
  const issId = await allocateCloudSeq(1);
  const item = { id: issId, cid: state.cid, ty, tpl: tp.name, ver: tp.ver, date: today, by: U.name };
  DB.issued.push(item);
  const auditPatch = buildAuditPatch('الكشوف', 'إصدار ' + (ty === 'g' ? 'كشف درجات' : 'سجل غياب') + ' فصل ' + getCls(state.cid).name, '—', tp.name + ' / نسخة ' + tp.ver);
  state.msg = 'سُجّل الإصدار في المخزن: ' + tp.name + ' — نسخة ' + toAr(tp.ver);
  queuePatchWrite({ [`issued/${issId}`]: item, ...auditPatch });
  renderApp();
}

// =========================================================================
// قوالب المخرجات (و١٥): اختيار القالب، الأعمدة وترتيبها، الأسابيع والصفوف،
// الترويسة والتذييل، ربط القالب بمادة وفصل، قالب افتراضي لكل نوع، ومعاينة قبل الطباعة.
// الدرجة العظمى لكل عمود تُقرأ من إعدادات نوع التقييم (الأوزان وقواعد الرصد) ولا تُحرَّر هنا.
// =========================================================================
const TYPE_FOR_SRC = src => {
  if (/^w[1-4]$/.test(String(src || ''))) return 1;
  const m = /^t(\d+)$/.exec(String(src || ''));
  return m ? Number(m[1]) : null;
};
const typeOfSrc = src => {
  const id = TYPE_FOR_SRC(src);
  return id ? (DB.types || []).find(t => Number(t.id) === id) || null : null;
};
const colMaxOf = col => {
  if (!col) return 0;
  if (col.src === 'grade') return 0;
  if (col.src === 'month' || col.src === 'months') return null; // محسوبة من الأعمدة
  const t = typeOfSrc(col.src);
  return t ? Number(t.max || 0) : 0;
};
const isTplReadOnly = () => !!U && (U.role === 'agent' || U.role === 'manager');
const tplScopeLabel = t => {
  const subj = t.subjId ? (getSubj(t.subjId) || {}).name : null;
  const cls = t.cid ? (getCls(t.cid) || {}).name : null;
  if (!subj && !cls) return 'قالب عام (كل المواد والفصول)';
  return 'المادة: ' + (subj || 'كل المواد') + ' — الفصل: ' + (cls ? toAr(cls) : 'كل الفصول');
};
const tplMatches = (t, cid, subjId) => (!t.cid || Number(t.cid) === Number(cid)) && (!t.subjId || Number(t.subjId) === Number(subjId));
const tplsFor = (ty, cid, subjId) => (DB.tpl || []).filter(t => t.type === ty && tplMatches(t, cid, subjId));
const defaultTpl = (ty, cid, subjId) => {
  const list = tplsFor(ty, cid, subjId);
  return list.find(t => t.def) || list[0] || (DB.tpl || []).find(t => t.type === ty) || null;
};

function renderTeacherTemplates() {
  const ty = state.tty || 'g';
  const ro = isTplReadOnly();
  const tps = (DB.tpl || []).filter(t => t.type === ty);
  const tp = tps.find(t => t.id == state.tid2) || tps[0];
  if (!tp) return '<div class="kpi-card">لا يوجد قالب من هذا النوع بعد.</div>';
  const cols = gradeCols(tp);
  const compMax = cols.filter(c => !isComputedCol(c.src)).reduce((a, c) => a + (colMaxOf(c) || 0), 0);

  return `
    <h1>قوالب المخرجات ${ro ? '<span class="badge badge-blue">عرض فقط</span>' : ''}</h1>
    <p class="helper-text">${ro
      ? 'الوكيل والمدير يقرأان القوالب ولا يعدّلانها. القوالب يحفظها المعلم أو مسؤول النظام.'
      : 'يختار المعلم القالب ويضبط الأعمدة وترتيبها وعدد الأسابيع وعدد الصفوف والترويسة والتذييل، ويُحفظ لكل مادة وفصل، وكل حفظ يرفع رقم النسخة تلقائياً (المتطلب و١٥). الدرجة العظمى لكل عمود تُقرأ من إعدادات نوع التقييم ولا تُحرَّر هنا.'}</p>

    <div class="tabs-bar">
      <button class="tab-pill ${ty === 'g' ? 'active' : ''}" onclick="state.tty='g'; state.tid2=0; state.msg=''; state.previewTid=null; renderApp()">قوالب كشف الدرجات</button>
      <button class="tab-pill ${ty === 'a' ? 'active' : ''}" onclick="state.tty='a'; state.tid2=0; state.msg=''; state.previewTid=null; renderApp()">قوالب سجل الغياب</button>
    </div>

    <div class="kpi-card">
      <div class="form-group">
        <label>اختر القالب ${ro ? 'للعرض' : 'للتعديل'}:</label>
        <select class="form-control" onchange="state.tid2=Number(this.value); state.msg=''; state.previewTid=null; renderApp()">
          ${tps.map(t => `<option value="${t.id}" ${t.id == tp.id ? 'selected' : ''}>${escapeHtml(t.name)} — نسخة ${toAr(t.ver)}${t.def ? ' ★ افتراضي' : ''}</option>`).join('')}
        </select>
        <div class="helper-text">${escapeHtml(tplScopeLabel(tp))}${tp.def ? ' — القالب الافتراضي لهذا النوع' : ''}</div>
      </div>

      <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap:12px;">
        <div class="form-group">
          <label>اسم القالب</label>
          ${ro ? `<div class="form-control" style="background:#f4f9fb;">${escapeHtml(tp.name)}</div>` : `<input id="t_name" class="form-control" value="${escapeHtml(tp.name)}">`}
        </div>
        <div class="form-group">
          <label>عدد الأسابيع (١–٦)</label>
          ${ro ? `<div class="form-control" style="background:#f4f9fb;">${toAr(tp.weeks)}</div>` : `<input id="t_weeks" type="number" class="form-control" value="${tp.weeks}">`}
        </div>
        <div class="form-group">
          <label>عدد الصفوف (٠ = كل طلاب الفصل)</label>
          ${ro ? `<div class="form-control" style="background:#f4f9fb;">${toAr(tp.rows)}</div>` : `<input id="t_rows" type="number" class="form-control" value="${tp.rows}">`}
        </div>
        <div class="form-group">
          <label>صفوف الصفحة (١٠–٤٠)</label>
          ${ro ? `<div class="form-control" style="background:#f4f9fb;">${toAr(tp.pr)}</div>` : `<input id="t_pr" type="number" class="form-control" value="${tp.pr}">`}
        </div>
        <div class="form-group">
          <label>المادة المرتبطة</label>
          ${ro
            ? `<div class="form-control" style="background:#f4f9fb;">${escapeHtml(tp.subjId ? (getSubj(tp.subjId) || {}).name : 'كل المواد')}</div>`
            : `<select id="t_subj" class="form-control">
                 <option value="">كل المواد (عام)</option>
                 ${(DB.subj || []).map(sb => `<option value="${sb.id}" ${Number(tp.subjId) === Number(sb.id) ? 'selected' : ''}>${escapeHtml(sb.name)}</option>`).join('')}
               </select>`}
        </div>
        <div class="form-group">
          <label>الفصل المرتبط</label>
          ${ro
            ? `<div class="form-control" style="background:#f4f9fb;">${escapeHtml(tp.cid ? toAr((getCls(tp.cid) || {}).name || '') : 'كل الفصول')}</div>`
            : `<select id="t_cid" class="form-control">
                 <option value="">كل الفصول (عام)</option>
                 ${(DB.classes || []).map(c => `<option value="${c.id}" ${Number(tp.cid) === Number(c.id) ? 'selected' : ''}>فصل ${escapeHtml(toAr(c.name))}</option>`).join('')}
               </select>`}
        </div>
      </div>

      ${ty === 'g' ? `
        <h3 style="margin-top:18px;">أعمدة الورقة وترتيبها وأوزانها</h3>
        <p class="helper-text">ترتيب الأعمدة من اليمين إلى اليسار كما ستُطبع. العمود «المحسوب» لا يُدخل، بل يُحسب من الأعمدة التي قبله. العظمى تأتي من إعدادات نوع التقييم.</p>
        <div class="table-card">
          <table class="rasd-table">
            <thead>
              <tr><th>عنوان العمود</th><th>المصدر</th><th>العظمى (من إعدادات النوع)</th>${ro ? '' : '<th>الترتيب</th><th>حذف</th>'}</tr>
            </thead>
            <tbody>
              ${cols.map((c, i) => {
                const mx = colMaxOf(c);
                const mxText = mx === null ? (c.src === 'months' ? toAr(compMax * 3) + ' (تراكمي)' : toAr(compMax)) : (c.src === 'grade' ? 'التقدير' : toAr(mx));
                return `
                <tr>
                  <td>${ro
                    ? `<strong>${escapeHtml(c.label)}</strong>`
                    : `<input id="c_lab_${i}" class="form-control" value="${escapeHtml(c.label)}">`}</td>
                  <td>${ro
                    ? escapeHtml((GRADE_COL_SOURCES.find(o => o.v === c.src) || {}).t || c.src)
                    : `<select id="c_src_${i}" class="form-control">
                         ${GRADE_COL_SOURCES.map(o => `<option value="${o.v}" ${o.v === c.src ? 'selected' : ''}>${escapeHtml(o.t)}</option>`).join('')}
                       </select>`}</td>
                  <td><span class="badge badge-blue">${mxText}</span></td>
                  ${ro ? '' : `<td style="white-space:nowrap;">
                    <button class="btn btn-secondary btn-sm" onclick="moveTplCol(${i}, -1)" title="لأعلى">▲</button>
                    <button class="btn btn-secondary btn-sm" onclick="moveTplCol(${i}, 1)" title="لأسفل">▼</button>
                  </td>
                  <td><button class="btn btn-secondary btn-sm" onclick="delTplCol(${i})" title="حذف العمود">✕</button></td>`}
                </tr>`;
              }).join('')}
            </tbody>
          </table>
        </div>
        ${ro ? '' : `
        <div style="display:flex; gap:10px; align-items:end; flex-wrap:wrap; margin-bottom:12px;">
          <div class="form-group" style="margin:0;">
            <label>عنوان العمود الجديد</label>
            <input id="c_new_label" class="form-control" placeholder="مثال: الواجب المنزلي">
          </div>
          <div class="form-group" style="margin:0;">
            <label>مصدره</label>
            <select id="c_new_src" class="form-control">
              ${GRADE_COL_SOURCES.map(o => `<option value="${o.v}">${escapeHtml(o.t)}</option>`).join('')}
            </select>
          </div>
          <button class="btn btn-secondary" onclick="addTplCol()">+ إضافة عمود</button>
          <button class="btn btn-secondary" onclick="resetTplCols(${tp.id})">استعادة أعمدة التصميم</button>
        </div>`}
      ` : ''}

      <div class="form-group">
        <label>الترويسة أعلى الورقة</label>
        ${ro ? `<div class="form-control" style="background:#f4f9fb;">${escapeHtml(tp.head)}</div>` : `<input id="t_head" class="form-control" value="${escapeHtml(tp.head)}">`}
      </div>
      <div class="form-group">
        <label>التذييل والتواقيع (افصل بينها بـ |)</label>
        ${ro ? `<div class="form-control" style="background:#f4f9fb;">${escapeHtml(tp.foot)}</div>` : `<input id="t_foot" class="form-control" value="${escapeHtml(tp.foot)}">`}
      </div>

      <div class="${state.msg && state.msg[0] === '!' ? 'error-msg' : 'ok-msg'}">${escapeHtml((state.msg || '').replace(/^!/, ''))}</div>

      <div style="display:flex; gap:10px; flex-wrap:wrap; align-items:center;">
        ${ro ? '' : `<label style="display:flex; align-items:center; gap:8px; cursor:pointer;">
          <input id="t_def" type="checkbox" style="width:20px; height:20px;" ${tp.def ? 'checked' : ''}>
          اجعله القالب الافتراضي لهذا النوع
        </label>
        <button class="btn btn-primary" onclick="handleSaveTemplate(${tp.id})">حفظ كنسخة جديدة (رفع رقم النسخة)</button>`}
        <button class="btn btn-secondary" onclick="state.previewTid=${tp.id}; renderApp()">👁 معاينة قبل الطباعة</button>
        ${state.previewTid == tp.id ? `<button class="btn btn-primary" onclick="window.print()">🖨️ طباعة المعاينة</button>
        <button class="btn btn-secondary" onclick="state.previewTid=null; renderApp()">إغلاق المعاينة</button>` : ''}
      </div>
    </div>

    ${state.previewTid == tp.id ? `
      <div class="no-print"><h2 style="margin-top:18px;">معاينة الورقة قبل الطباعة</h2>
      <p class="helper-text">المعاينة بقالب «${escapeHtml(tp.name)}» — نسخة ${toAr(tp.ver)} على فصل ${escapeHtml(toAr((getCls(state.cid) || {}).name || ''))} ومادة ${escapeHtml((getSubj(state.cid ? (U && U.subjId) || 1 : 1) || {}).name || '')}.</p></div>
      ${ty === 'g'
        ? buildGradesSheetHTML(state.cid, tp, (U && U.subjId) || 1)
        : buildAttendanceSheetHTML(state.cid, tp)}
    ` : ''}
  `;
}

// مسودة أعمدة القالب أثناء التعديل (تُحفظ مع القالب كنسخة جديدة)
function tplDraftCols(tp) {
  if (state.tplColsTid != tp.id || !Array.isArray(state.tplCols)) {
    state.tplColsTid = tp.id;
    state.tplCols = gradeCols(tp).map(c => ({ ...c }));
  }
  return state.tplCols;
}

// قراءة تعديلات الحقول الظاهرة إلى المسودة قبل أي إعادة رسم
function syncTplColsFromDOM() {
  if (!Array.isArray(state.tplCols)) return;
  state.tplCols.forEach((c, i) => {
    const lab = document.getElementById('c_lab_' + i);
    const src = document.getElementById('c_src_' + i);
    if (lab) c.label = lab.value.trim() || c.label;
    if (src) c.src = src.value;
    c.max = colMaxOf(c) === null ? 0 : (colMaxOf(c) || 0);
  });
}

function moveTplCol(i, dir) {
  syncTplColsFromDOM();
  const a = state.tplCols;
  const j = i + dir;
  if (!a || j < 0 || j >= a.length) return;
  const t = a[i]; a[i] = a[j]; a[j] = t;
  renderApp();
}

function delTplCol(i) {
  syncTplColsFromDOM();
  if (!state.tplCols || state.tplCols.length <= 1) { state.msg = '!لا يمكن حذف كل الأعمدة'; renderApp(); return; }
  state.tplCols.splice(i, 1);
  renderApp();
}

function addTplCol() {
  syncTplColsFromDOM();
  const lab = (document.getElementById('c_new_label').value || '').trim();
  const src = document.getElementById('c_new_src').value;
  const meta = GRADE_COL_SOURCES.find(o => o.v === src);
  const probe = { src };
  const mx = colMaxOf(probe);
  if (!state.tplCols) state.tplCols = [];
  state.tplCols.push({ k: 'c' + Date.now().toString(36), label: lab || (meta ? meta.t : 'عمود'), src, max: mx === null ? 0 : (mx || 0) });
  renderApp();
}

function resetTplCols(id) {
  state.tplColsTid = id;
  state.tplCols = DESIGN_GRADE_COLUMNS.map(c => ({ ...c }));
  renderApp();
}

async function handleSaveTemplate(id) {
  if (isTplReadOnly()) { state.msg = '!عرض فقط — التعديل من صلاحية المعلم أو مسؤول النظام'; renderApp(); return; }
  const o = DB.tpl.find(t => t.id == id);
  const name = document.getElementById('t_name').value.trim();
  const weeks = Number(document.getElementById('t_weeks').value);
  const rows = Number(document.getElementById('t_rows').value);
  const pr = Number(document.getElementById('t_pr').value);
  const head = document.getElementById('t_head').value.trim();
  const foot = document.getElementById('t_foot').value.trim();
  const subjSel = document.getElementById('t_subj');
  const cidSel = document.getElementById('t_cid');
  const subjId = subjSel && subjSel.value ? Number(subjSel.value) : null;
  const cid = cidSel && cidSel.value ? Number(cidSel.value) : null;
  const defEl = document.getElementById('t_def');
  const makeDef = !!(defEl && defEl.checked);
  syncTplColsFromDOM();
  const cols = (Array.isArray(state.tplCols) && state.tplColsTid == id)
    ? state.tplCols.map(c => ({ k: c.k, label: String(c.label || '').trim(), src: c.src, max: colMaxOf(c) === null ? 0 : (colMaxOf(c) || 0) }))
    : gradeCols(o).map(c => ({ ...c }));

  if (!name) { state.msg = '!اسم القالب مطلوب'; renderApp(); return; }
  if (!(weeks >= 1 && weeks <= 6)) { state.msg = '!عدد الأسابيع من ١ إلى ٦'; renderApp(); return; }
  if (!(rows >= 0 && rows <= 60)) { state.msg = '!عدد الصفوف من ٠ إلى ٦٠'; renderApp(); return; }
  if (!(pr >= 10 && pr <= 40)) { state.msg = '!صفوف الصفحة من ١٠ إلى ٤٠'; renderApp(); return; }
  if (o.type === 'g' && !cols.length) { state.msg = '!القالب يحتاج عموداً واحداً على الأقل'; renderApp(); return; }

  const newId = await allocateCloudSeq(1);
  const nt = { ...o, id: newId, name, weeks, rows, pr, head, foot, cols, subjId, cid, def: makeDef, ver: o.ver + 1 };
  const patch = { [`tpl/${newId}`]: nt };
  // قالب افتراضي واحد لكل نوع
  if (makeDef) {
    (DB.tpl || []).filter(t => t.type === o.type && t.def).forEach(t => {
      t.def = false;
      patch[`tpl/${t.id}/def`] = false;
    });
  }
  DB.tpl.push(nt);
  state.tid2 = nt.id;
  const auditPatch = buildAuditPatch('قالب مخرجات', nt.name, 'نسخة ' + o.ver, 'نسخة ' + nt.ver);
  state.msg = 'تم حفظ القالب كنسخة جديدة رقم (' + toAr(nt.ver) + ')' + (makeDef ? ' وجُعل الافتراضي لهذا النوع' : '');
  queuePatchWrite({ ...patch, ...auditPatch });
  renderApp();
}

// =========================================================================
// 5. شاشات الوكيل والمدير
// =========================================================================
function renderMasterControlSheet() {
  const ro = roster(state.cid);
  const subjects = DB.subj || [];
  const ranked = ro.map(s => ({ s, all: calcStudentAllSubjects(s.id) }))
    .sort((a, b) => b.all.grandTotal - a.all.grandTotal);

  return `
    <div class="no-print" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
      <div>
        <h1>📑 شيت الكنترول المجمّع (جميع المواد الدراسية)</h1>
        <p class="helper-text">تجميع تلقائي لدرجات جميع المواد، وحساب المجموع الكلي والنسبة المئوية وترتيب الطلاب على الفصل.</p>
      </div>
      <div style="display:flex; gap:10px; align-items:center; flex-wrap:wrap;">
        ${classSelectorHTML(false)}
        <button class="btn btn-secondary" onclick="exportMasterControlCSV(${state.cid})">📊 تصدير شيت الكنترول Excel</button>
        <button class="btn btn-primary" onclick="window.print()">🖨️ طباعة الشيت الرسمي</button>
      </div>
    </div>

    <div class="print-sheet" style="margin-top:14px;">
      <h3>${escapeHtml(DB.set.schoolName || 'مدرسة النور الإعدادية')} — شيت الرصد المجمع (الكنترول)</h3>
      <p style="text-align:center; font-size:14px; margin:6px 0;">
        الفصل: <strong>${escapeHtml(toAr(getCls(state.cid).name))}</strong> — ${escapeHtml(getCls(state.cid).grade)} | العام الدراسي: <strong>${escapeHtml(DB.set.academicYear || '٢٠٢٦ / ٢٠٢٧')}</strong>
      </p>
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr>
              <th>الترتيب</th>
              <th>اسم الطالب</th>
              <th>رقم الجلوس</th>
              ${subjects.map(sub => `<th>${escapeHtml(sub.name)} (١٠٠)</th>`).join('')}
              <th>المجموع الكلي (${toAr(subjects.length * 100)})</th>
              <th>النسبة المئوية</th>
              <th>التقدير العام</th>
            </tr>
          </thead>
          <tbody>
            ${ranked.map((item, idx) => `
              <tr>
                <td><strong>${toAr(idx + 1)}</strong></td>
                <td><strong>${escapeHtml(item.s.name)}</strong></td>
                <td>${toAr(getEnr(item.s.id).seat)}</td>
                ${item.all.perSubj.map(p => `<td>${fmtDec(p.tot)}${p.incomplete ? '*' : ''}</td>`).join('')}
                <td><strong>${fmtDec(item.all.grandTotal)}</strong></td>
                <td><strong>٪${fmtDec(item.all.pct)}</strong></td>
                <td>${escapeHtml(item.all.g)}</td>
              </tr>
            `).join('') || `<tr><td colspan="${6 + subjects.length}">لا يوجد طلاب في هذا الفصل.</td></tr>`}
          </tbody>
        </table>
      </div>
      <div class="sig-row">
        <span>رئيس الكنترول: ........................</span>
        <span>وكيل المرحلة: ........................</span>
        <span>مدير المدرسة: ........................</span>
      </div>
    </div>
  `;
}

function renderBranchReport() {
  const pm = avgArr((DB.classes || []).map(c => classAvg(c.id)));
  return `
    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px;">
      <div>
        <h1>تقرير الفصل والمرحلة</h1>
        <p class="helper-text">مقارنة الفصول بلا حساب يدوي. متوسط المرحلة: <strong>${fmtDec(pm)}</strong></p>
      </div>
      ${U.role === 'manager' ? `<button class="btn btn-primary" onclick="handleManagerApprove()">اعتماد التقرير الرسمي</button>` : ''}
    </div>
    <div class="ok-msg">${escapeHtml(state.msg || '')}</div>

    <div class="table-card">
      <table class="rasd-table">
        <thead>
          <tr>
            <th>الفصل</th>
            <th>الطلاب</th>
            <th>نسبة الحضور</th>
            <th>متوسط الدرجات</th>
            <th>المتكررون في الغياب</th>
            <th>اكتمال الرصد</th>
            <th>المقارنة بمتوسط المرحلة</th>
          </tr>
        </thead>
        <tbody>
          ${(DB.classes || []).map(c => {
            const ro = roster(c.id);
            const ab = ro.reduce((s, x) => s + absCount(x.id), 0);
            const att = ro.length ? 100 - (ab / (ro.length * termDays())) * 100 : 100;
            const av = classAvg(c.id);
            const rep = ro.filter(x => absPct(x.id) > DB.set.limit).length;
            const cd = (DB.days || []).filter(d => d.date >= DB.set.termStart && isClassClosed(c.id, d.date)).length;
            const comp = (cd / termDays()) * 100;
            const diff = av - pm;
            return `
              <tr>
                <td><strong>فصل ${escapeHtml(toAr(c.name))}</strong></td>
                <td>${toAr(ro.length)}</td>
                <td>٪${fmtDec(att)}</td>
                <td><strong>${fmtDec(av)}</strong></td>
                <td>${toAr(rep)}</td>
                <td>٪${fmtDec(comp)} ${comp < 99.5 ? statusBadge('رصد ناقص', 'amber') : statusBadge('مكتمل', 'green')}</td>
                <td>${diff >= 0 ? '▲' : '▼'} ${fmtDec(Math.abs(diff))}</td>
              </tr>
            `;
          }).join('')}
        </tbody>
      </table>
    </div>
  `;
}

async function handleManagerApprove() {
  try {
    assertCanWrite('approve_report');
    const today = getToday();
    const issId = await allocateCloudSeq(1);
    const item = { id: issId, ty: 'm', tpl: 'تقرير الفصول', ver: 1, date: today, by: U.name };
    DB.issued.push(item);
    const auditPatch = buildAuditPatch('التقارير', 'اعتماد التقرير الرسمي', '—', formatDateAr(today));
    state.msg = 'تم اعتماد التقرير الرسمي للمدرسة وتوثيقه في السحابة';
    queuePatchWrite({ [`issued/${issId}`]: item, ...auditPatch });
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

function renderRepeatedAbsences() {
  const list = frequentAbsentees();
  const atRisk = detectAtRiskStudents();
  const dropouts = detectPeriodDropouts();

  return `
    <h1>المتابعة الوقائية والانضباطية</h1>
    <p class="helper-text">تشمل قائمة المتجاوزين لنسبة الغياب (<strong>${toAr(DB.set.limit)}٪</strong>)، ومؤشر التدخل المبكر لتعثر الطلاب.
    النظام <strong>يُصدر إشعاراً تلقائياً</strong> لولي الأمر والوكيل لحظة تجاوز الطالب الحد (عند إغلاق رصد اليوم)، ويظهر في صندوق الإشعارات أدناه،
    وتُبلَّغ به المدرسة ولي الأمر عبر واتساب بنقرة واحدة (المتطلب و١٣).</p>

    <div class="kpi-card" style="border-inline-start-color:var(--red);">
      <div style="display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap;">
        <div>
          <h2 style="margin:0;">🔔 صندوق الإشعارات الصادرة تلقائياً</h2>
          <div class="helper-text">إشعارات هذا الشهر: <strong>${toAr(newAlertsCount())}</strong> — إجمالي الإشعارات: <strong>${toAr(absenceAlerts().length)}</strong></div>
        </div>
        <button class="btn btn-primary" onclick="handleIssueAbsenceAlertsNow()">إصدار الإشعارات المستحقة الآن</button>
      </div>
      <div class="table-card" style="margin-top:12px;">
        <table class="rasd-table">
          <thead>
            <tr><th>تاريخ الإشعار</th><th>الطالب</th><th>الفصل</th><th>أيام الغياب</th><th>النسبة</th><th>الحد</th><th>إبلاغ ولي الأمر</th></tr>
          </thead>
          <tbody>
            ${absenceAlerts().slice(0, 20).map(a => {
              const st = getStu(a.sid);
              const en = getEnr(a.sid);
              return `
                <tr>
                  <td>${formatDateAr(a.date)}</td>
                  <td><strong>${escapeHtml(st ? st.name : '—')}</strong></td>
                  <td>${en ? 'فصل ' + escapeHtml(toAr(getCls(en.cid).name)) : '—'}</td>
                  <td>${toAr(a.abs)}</td>
                  <td style="color:var(--red); font-weight:700;">٪${fmtDec(a.pct)}</td>
                  <td>٪${toAr(a.limit)}</td>
                  <td><a href="${buildWhatsAppLinkForStudent(a.sid)}" target="_blank" rel="noopener" class="btn btn-whatsapp btn-sm">💬 واتساب</a></td>
                </tr>
              `;
            }).join('') || '<tr><td colspan="7">لم يصدر أي إشعار بعد — يصدر تلقائياً عند تجاوز طالب لحد الغياب.</td></tr>'}
          </tbody>
        </table>
      </div>
    </div>

    ${dropouts.length ? `
      <div class="kpi-card" style="border-inline-start-color:var(--red); background:#fff8f7;">
        <h2 style="color:var(--red);">🚨 تنبيه تسرب من الحصص اليوم</h2>
        ${dropouts.map(d => `
          <div style="margin-top:6px;">
            • الطالب <strong>${escapeHtml(d.s.name)}</strong> (فصل ${escapeHtml(toAr(getCls(getEnr(d.s.id).cid).name))}): حضر الحصة (${toAr(d.presentPeriod)}) وتغيّب في الحصة (${toAr(d.absentPeriod)}).
          </div>
        `).join('')}
      </div>
    ` : ''}

    <h2>١. المتجاوزون لنسبة الغياب المقررة</h2>
    <div class="table-card">
      <table class="rasd-table">
        <thead>
          <tr>
            <th>اسم الطالب</th>
            <th>الفصل</th>
            <th>أيام الغياب</th>
            <th>النسبة</th>
            <th>آخر غياب</th>
            <th>التواصل اليدوي مع ولي الأمر</th>
          </tr>
        </thead>
        <tbody>
          ${list.map(x => `
            <tr>
              <td><strong>${escapeHtml(x.s.name)}</strong></td>
              <td>فصل ${escapeHtml(toAr(getCls(getEnr(x.s.id).cid).name))}</td>
              <td>${toAr(x.a)}</td>
              <td style="color:var(--red); font-weight:700;">٪${fmtDec(x.p)}</td>
              <td>${lastAbsenceDate(x.s.id) ? formatDateAr(lastAbsenceDate(x.s.id)) : '—'}</td>
              <td>
                <a href="${buildWhatsAppLinkForStudent(x.s.id)}" target="_blank" rel="noopener" class="btn btn-whatsapp btn-sm">
                  💬 إشعار واتساب يدوي
                </a>
              </td>
            </tr>
          `).join('') || '<tr><td colspan="6">لا يوجد طلاب فوق حد التنبيه حالياً.</td></tr>'}
        </tbody>
      </table>
    </div>

    <h2 style="margin-top:22px;">٢. 🧠 مؤشر التدخل التربوي المبكر (تحليل الغياب + الدرجات)</h2>
    <div class="table-card">
      <table class="rasd-table">
        <thead>
          <tr>
            <th>اسم الطالب</th>
            <th>الفصل</th>
            <th>نسبة الغياب</th>
            <th>المتوسط الدراسي</th>
            <th>سبب التنبيه المبكر</th>
          </tr>
        </thead>
        <tbody>
          ${atRisk.slice(0, 15).map(x => `
            <tr>
              <td><strong>${escapeHtml(x.s.name)}</strong></td>
              <td>فصل ${escapeHtml(toAr(getCls(getEnr(x.s.id).cid).name))}</td>
              <td>٪${fmtDec(x.abP)}</td>
              <td>${fmtDec(x.sc)} / ١٠٠</td>
              <td>${statusBadge(x.reasons.join(' • '), 'amber')}</td>
            </tr>
          `).join('') || '<tr><td colspan="5">لا توجد مؤشرات تعثر مبكر حالياً.</td></tr>'}
        </tbody>
      </table>
    </div>
  `;
}

// =========================================================================
// شاشة أيام الدراسة — يدخلها الوكيل في بداية العام (تاريخ، هل هو يوم دراسة، سبب الإيقاف)
// =========================================================================
function renderStudyDays() {
  const today = getToday();
  const dates = Array.from(new Set((DB.days || []).map(d => d.date).filter(Boolean).concat(Object.keys(studyDayFlags()))))
    .filter(d => d >= DB.set.termStart).sort().reverse();
  const ps = 31;
  const pages = Math.max(1, Math.ceil(dates.length / ps));
  const page = Math.min(pages, Math.max(1, Number(state.daysPage || 1)));
  const slice = dates.slice((page - 1) * ps, page * ps);
  const studyCount = dates.filter(d => d <= today && isStudyDay(d)).length;
  const stoppedCount = dates.filter(d => !isStudyDay(d)).length;

  return `
    <h1>أيام الدراسة</h1>
    <p class="helper-text">جدول أيام الدراسة للفصل الدراسي: لكل تاريخ بيان «هل هو يوم دراسة» و«سبب الإيقاف».
    كل نسب الحضور والغياب في النظام تُقرأ من هذا الجدول، وأيام الإيقاف لا تُحسب ضمن أيام الدراسة.</p>

    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="field-label">أيام الدراسة المحتسبة حتى اليوم</div>
        <div class="kpi-value">${toAr(studyCount)}</div>
        <div class="helper-text">من بداية الترم ${formatDateAr(DB.set.termStart)}</div>
      </div>
      <div class="kpi-card" style="border-inline-start-color:var(--amber);">
        <div class="field-label">أيام موقوفة (ليست دراسة)</div>
        <div class="kpi-value">${toAr(stoppedCount)}</div>
        <div class="helper-text">تُستبعد من كل النسب</div>
      </div>
      <div class="kpi-card" style="border-inline-start-color:var(--turquoise);">
        <div class="field-label">إجمالي الأيام في الجدول</div>
        <div class="kpi-value">${toAr(dates.length)}</div>
        <div class="helper-text">منها ${toAr(dates.filter(d => d > today).length)} يوماً قادماً</div>
      </div>
    </div>

    <div class="kpi-card" style="display:flex; gap:12px; align-items:end; flex-wrap:wrap;">
      <div class="form-group" style="margin:0;">
        <label>إضافة يوم إلى الجدول</label>
        <input id="sd_new_date" type="date" class="form-control" value="${today}">
      </div>
      <button class="btn btn-primary" onclick="handleAddStudyDay()">+ إضافة</button>
      <button class="btn btn-secondary" onclick="handleGenerateStudyDays()">توليد أيام الترم حتى اليوم</button>
    </div>

    <div class="ok-msg">${escapeHtml((state.msg || '').replace(/^!/, ''))}</div>
    <div class="${state.msg && state.msg[0] === '!' ? 'error-msg' : 'ok-msg'}"></div>

    <div class="table-card">
      <table class="rasd-table">
        <thead>
          <tr><th>التاريخ</th><th>اليوم</th><th>هل هو يوم دراسة</th><th>سبب الإيقاف</th><th>حفظ</th></tr>
        </thead>
        <tbody>
          ${slice.map(d => {
            const dayName = ['الأحد', 'الاثنين', 'الثلاثاء', 'الأربعاء', 'الخميس', 'الجمعة', 'السبت'][new Date(d + 'T12:00:00+02:00').getDay()];
            const on = isStudyDay(d);
            return `
              <tr class="${on ? '' : 'row-pending'}">
                <td>${formatDateAr(d)} <span class="helper-text" dir="ltr">${d}</span></td>
                <td>${dayName}</td>
                <td>
                  <select id="sd_day_${d}" class="form-control" style="width:auto; min-height:40px;">
                    <option value="1" ${on ? 'selected' : ''}>يوم دراسة</option>
                    <option value="0" ${on ? '' : 'selected'}>إيقاف</option>
                  </select>
                </td>
                <td><input id="sd_reason_${d}" class="form-control" value="${escapeHtml(studyDayReason(d))}" placeholder="مثال: عيد، إجازة رسمية"></td>
                <td><button class="btn btn-primary btn-sm" onclick="handleSaveStudyDay('${d}')">حفظ</button></td>
              </tr>
            `;
          }).join('') || '<tr><td colspan="5">لا توجد أيام في الجدول بعد — أضف يوماً أو ولّد أيام الترم.</td></tr>'}
        </tbody>
      </table>
    </div>
    ${renderPaginationControls(dates.length, page, ps, 'daysPage')}
  `;
}

async function handleSaveStudyDay(date) {
  try {
    if (!U || (U.role !== 'agent' && U.role !== 'admin')) throw new Error('تعديل أيام الدراسة من صلاحية وكيل المرحلة أو مسؤول النظام');
    const dEl = document.getElementById('sd_day_' + date);
    const rEl = document.getElementById('sd_reason_' + date);
    const flag = { d: Number(dEl.value) === 0 ? 0 : 1, r: (rEl.value || '').trim() };
    if (!DB.set.dayFlags) DB.set.dayFlags = {};
    DB.set.dayFlags[date] = flag;
    const auditPatch = buildAuditPatch('أيام الدراسة', date, '—', flag.d ? 'يوم دراسة' : ('إيقاف: ' + (flag.r || '—')));
    state.msg = 'تم حفظ يوم ' + formatDateAr(date);
    queuePatchWrite({ [`set/dayFlags/${date}`]: flag, ...auditPatch });
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

async function handleAddStudyDay() {
  try {
    if (!U || (U.role !== 'agent' && U.role !== 'admin')) throw new Error('إضافة أيام الدراسة من صلاحية وكيل المرحلة أو مسؤول النظام');
    const d = document.getElementById('sd_new_date').value;
    if (!d) throw new Error('اختر التاريخ أولاً');
    if (!DB.set.dayFlags) DB.set.dayFlags = {};
    DB.set.dayFlags[d] = { d: 1, r: '' };
    const auditPatch = buildAuditPatch('أيام الدراسة', d, '—', 'إضافة يوم دراسة');
    state.msg = 'أُضيف يوم ' + formatDateAr(d) + ' كيوم دراسة';
    queuePatchWrite({ [`set/dayFlags/${d}`]: { d: 1, r: '' }, ...auditPatch });
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

async function handleGenerateStudyDays() {
  try {
    if (!U || (U.role !== 'agent' && U.role !== 'admin')) throw new Error('توليد أيام الدراسة من صلاحية وكيل المرحلة أو مسؤول النظام');
    const today = getToday();
    const patch = {};
    let n = 0;
    if (!DB.set.dayFlags) DB.set.dayFlags = {};
    for (let d = DB.set.termStart; d <= today; d = addDays(d, 1)) {
      if (new Date(d + 'T12:00:00+02:00').getDay() === 5) continue; // الجمعة إجازة أسبوعية
      if (studyDayFlag(d)) continue;
      const flag = { d: 1, r: '' };
      DB.set.dayFlags[d] = flag;
      patch[`set/dayFlags/${d}`] = flag;
      n++;
    }
    if (!n) { state.msg = 'الجدول مكتمل بالفعل حتى اليوم'; renderApp(); return; }
    const auditPatch = buildAuditPatch('أيام الدراسة', 'توليد أيام الترم', '—', toAr(n) + ' يوماً');
    state.msg = 'تم توليد ' + toAr(n) + ' يوماً دراسياً حتى اليوم';
    queuePatchWrite({ ...patch, ...auditPatch });
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

function renderAgentHome() {
  return renderAgentHomeInner();
}

// أعلى ٥ من قائمة المتكررين على الرئيسية — القائمة الكاملة في شاشتها
function renderAgentTopAbsentees() {
  const list = frequentAbsentees();
  const top = list.slice(0, 5);
  return `
    <div class="table-card">
      <div style="display:flex; justify-content:space-between; align-items:center; gap:10px; flex-wrap:wrap; padding:14px 14px 0;">
        <h2 style="margin:0;">أعلى ٥ طلاب في قائمة المتكررين</h2>
        <button class="btn btn-secondary btn-sm" onclick="goView('rpt')">القائمة الكاملة</button>
      </div>
      <table class="rasd-table">
        <thead>
          <tr><th>الطالب</th><th>الفصل</th><th>أيام الغياب</th><th>نسبة الغياب</th></tr>
        </thead>
        <tbody>
          ${top.map(x => {
            const en = getEnr(x.s.id);
            return `<tr>
              <td><strong>${escapeHtml(x.s.name)}</strong></td>
              <td>${en ? 'فصل ' + escapeHtml(toAr((getCls(en.cid) || {}).name || '')) : '—'}</td>
              <td>${toAr(x.a)}</td>
              <td style="color:var(--red); font-weight:700;">٪${fmtDec(x.p)}</td>
            </tr>`;
          }).join('') || '<tr><td colspan="4">لا يوجد طلاب فوق حد التنبيه حالياً.</td></tr>'}
        </tbody>
      </table>
    </div>`;
}

function renderAgentHomeInner() {
  const today = getToday();
  const list = frequentAbsentees();
  const lateClasses = (DB.classes || []).filter(c => !isClassClosed(c.id, today));
  const pendingReopen = (DB.reopenReqs || []).filter(r => r && r.status === 'pending');
  const pendingExcuses = (DB.excuseReqs || []).filter(r => r.status === 'pending');

  // نسبة الغياب في المرحلة: نفس حساب المدير، على كل فصول المرحلة المرصودة اليوم
  const closedClasses = (DB.classes || []).filter(c => isClassClosed(c.id, today));
  const stN = closedClasses.reduce((s, c) => s + roster(c.id).length, 0);
  const ab = (DB.rec || []).filter(r => r.date === today && (r.st === 'غائب' || r.st === 'بعذر')).length;

  return `
    ${renderHomeAlertBar()}
    <h1>متابعة المرحلة (الوكيل)</h1>
    <p class="helper-text">${formatDateAr(today)} — ما الذي عليّ الآن؟</p>

    <div class="kpi-grid">
      ${pendingReopen.length ? `
      <div class="kpi-card" style="border-inline-start-color: var(--turquoise);">
        <div class="field-label">طلبات إعادة فتح منتظرة</div>
        <div class="kpi-value">${toAr(pendingReopen.length)}</div>
        <div class="helper-text">بانتظار قرارك: اعتماد يفتح الخانة، ورفض يُبقيها مغلقة</div>
        <button class="btn btn-primary" style="width:100%; margin-top:8px;" onclick="goView('reopen_reqs')">راجع الطلبات</button>
      </div>` : ''}

      <div class="kpi-card" style="border-inline-start-color: var(--amber);">
        <div class="field-label">فصول لم يُغلق رصدها اليوم</div>
        <div class="kpi-value">${toAr(lateClasses.length)}</div>
        <div class="helper-text">${escapeHtml(lateClasses.map(c => 'فصل ' + toAr(c.name)).join('، ') || 'جميع الفصول مرصودة')}</div>
        <button class="btn btn-secondary" style="width:100%; margin-top:8px;" onclick="goView('rep')">تقرير الفصل والمرحلة</button>
      </div>

      <div class="kpi-card" style="border-inline-start-color: var(--teal-dark);">
        <div class="field-label">نسبة الغياب في المرحلة</div>
        <div class="kpi-value">٪${stN ? fmtDec(ab / stN * 100) : '—'}</div>
        <div class="helper-text">${stN ? 'من ' + toAr(stN) + ' طالباً في ' + (closedClasses.length === 1 ? 'فصل واحد' : toAr(closedClasses.length) + ' فصلاً') + ' مرصوداً اليوم' : 'لم يُرصد أي فصل اليوم بعد'}</div>
      </div>

      <div class="kpi-card" style="border-inline-start-color: var(--red);">
        <div class="field-label">طلاب فوق حد التنبيه</div>
        <div class="kpi-value">${toAr(list.length)}</div>
        <div class="helper-text">الحد المقرر: ٪${toAr(DB.set.limit)}</div>
        <button class="btn btn-secondary" style="width:100%; margin-top:8px;" onclick="goView('rpt')">قائمة المتكررين</button>
      </div>

      <div class="hidden-feature kpi-card" style="border-inline-start-color: var(--turquoise);">
        <div class="field-label">طلبات أعذار أولياء الأمور</div>
        <div class="kpi-value">${toAr(pendingExcuses.length)}</div>
        <div class="helper-text">بانتظار الاعتماد</div>
      </div>
    </div>

    <div class="quick-actions no-print">
      <button class="btn btn-primary" onclick="goView('grades')">رصد الدرجات (تعديل)</button>
      <button class="btn btn-secondary" onclick="goView('rep')">تقرير المرحلة</button>
      <button class="btn btn-secondary" onclick="goView('cfg')">الأوزان وقواعد الرصد</button>
    </div>

    ${renderAgentTopAbsentees()}

    <div class="hidden-feature kpi-card">
      <h2>📩 طلبات أعذار الغياب والاستئذان الواردة من أولياء الأمور</h2>
      <div class="${state.msg && state.msg[0] === '!' ? 'error-msg' : 'ok-msg'}">${escapeHtml((state.msg || '').replace(/^!/, ''))}</div>
      <div class="table-card">
        <table class="rasd-table">
          <thead>
            <tr>
              <th>الطالب</th>
              <th>الفصل</th>
              <th>تاريخ الغياب</th>
              <th>السبب والبيان</th>
              <th>القرار</th>
            </tr>
          </thead>
          <tbody>
            ${pendingExcuses.map(req => {
              const en = getEnr(req.sid);
              return `
                <tr>
                  <td><strong>${escapeHtml(stuName(req.sid))}</strong></td>
                  <td>فصل ${en ? escapeHtml(toAr(getCls(en.cid).name)) : '—'}</td>
                  <td>${formatDateAr(req.date)}${req.date > getToday() ? ' ' + statusBadge('استئذان مسبق', 'blue') : ''}</td>
                  <td><strong>${escapeHtml(req.reason)}</strong> ${req.note ? '— ' + escapeHtml(req.note) : ''}</td>
                  <td style="display:flex; gap:6px;">
                    <button class="btn btn-primary btn-sm" onclick="handleDecideExcuse(${req.id}, 'approved')">✓ قبول وتحويل لبعذر</button>
                    <button class="btn btn-danger btn-sm" onclick="handleDecideExcuse(${req.id}, 'rejected')">✕ رفض</button>
                  </td>
                </tr>
              `;
            }).join('') || '<tr><td colspan="5">لا توجد طلبات أعذار معلقة حالياً.</td></tr>'}
          </tbody>
        </table>
      </div>
    </div>
  `;
}

// شاشة طلبات إعادة الفتح (تُفتح من كارت الرئيسية عند الوكيل)
function renderReopenRequestsScreen() {
  const all = (DB.reopenReqs || []).filter(r => r && r);
  const done = all.filter(r => r.status !== 'pending')
    .sort((a, b) => (b.decidedTs || 0) - (a.decidedTs || 0)).slice(0, 10);
  return `
    <h1>طلبات إعادة الفتح</h1>
    <p class="helper-text">كل طلب يحتاج قراراً منك: الاعتماد يفتح الخانة، والرفض يُبقيها مغلقة.</p>
    <div class="${state.msg && state.msg[0] === '!' ? 'error-msg' : 'ok-msg'}">${escapeHtml((state.msg || '').replace(/^!/, ''))}</div>
    ${renderPendingReopenRequests() || '<div class="kpi-card"><div class="helper-text">لا توجد طلبات معلقة حالياً.</div></div>'}
    ${done.length ? `
      <div class="table-card">
        <h3 style="padding:14px 14px 0; margin:0;">آخر الطلبات المبتوت فيها</h3>
        <table class="rasd-table">
          <thead>
            <tr><th>النوع</th><th>الخانة</th><th>مقدم الطلب</th><th>القرار</th><th>بواسطة</th><th>التاريخ</th></tr>
          </thead>
          <tbody>
            ${done.map(r => `<tr>
              <td>${r.kind === 'att' ? 'حضور' : 'درجات'}</td>
              <td>${escapeHtml(r.label || '')}</td>
              <td>${escapeHtml(r.by || '')}</td>
              <td>${r.status === 'approved' ? statusBadge('مُعتمد', 'green') : statusBadge('مرفوض', 'red')}</td>
              <td>${escapeHtml(r.decidedBy || '—')}</td>
              <td>${escapeHtml(formatDateAr(r.decidedAt || ''))}</td>
            </tr>`).join('')}
          </tbody>
        </table>
      </div>` : ''}
  `;
}

// الملاحظتان ٣ و١٣: فحص إغلاق اليوم قبل اعتماد العذر + الكتابة بمفتاح السجل
function handleDecideExcuse(reqId, decision) {
  try {
    assertCanWrite('excuse_decision');
    const req = (DB.excuseReqs || []).find(r => r.id == reqId);
    if (!req) return;
    const en = getEnr(req.sid);
    const cid = en ? en.cid : null;
    const dayClosed = cid !== null && isClassClosed(cid, req.date);

    let overrideNote = '';
    if (decision === 'approved' && dayClosed) {
      const ok = confirm(`تنبيه: رصد فصل (${getCls(cid).name}) بتاريخ (${req.date}) مُغلق ومُعتمد مسبقاً.\nهل تؤكد قبول العذر وتعديل السجل المغلق مع تسجيل ذلك في سجل العمليات؟`);
      if (!ok) return;
      overrideNote = ' [تعديل على يوم مغلق]';
    }

    req.status = decision;
    const patch = {
      [`excuseReqs/${req.id}`]: req
    };
    let auditPatch;

    if (decision === 'approved') {
      const recKey = `${req.sid}_${req.date}`;
      let rec = DB.rec.find(r => r.sid == req.sid && r.date === req.date);
      if (rec) {
        rec.id = recKey;
        rec.st = 'بعذر';
        rec.reason = req.reason;
        rec.updatedAt = Date.now();
      } else {
        rec = { id: recKey, sid: req.sid, uid: U.id, date: req.date, st: 'بعذر', reason: req.reason, note: req.note || '', updatedAt: Date.now() };
        DB.rec.push(rec);
      }
      patch[`rec/${recKey}`] = rec;
      auditPatch = buildAuditPatch('اعتماد عذر', stuName(req.sid) + ' — ' + req.date, 'معلق', 'مقبول (بعذر)' + overrideNote);
    } else {
      auditPatch = buildAuditPatch('رفض عذر', stuName(req.sid) + ' — ' + req.date, 'معلق', 'مرفوض');
    }

    state.msg = decision === 'approved'
      ? (req.date > getToday() ? '✓ تم اعتماد الاستئذان المسبق وتسجيله في سجل الطالب' : '✓ تم قبول العذر وتحديث سجل الطالب')
      : 'تم رفض طلب العذر';
    queuePatchWrite({ ...patch, ...auditPatch }, true);
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

function renderWeightsConfig() {
  if (!state.w) state.w = DB.wts.map(x => ({ ...x, max: DB.types.find(t => t.id == x.t).max }));
  if (!state.g) state.g = DB.grades.map(x => ({ ...x }));

  const sum = state.w.reduce((s, x) => s + (Number(x.w) || 0), 0);
  const gradesValid = state.g.every((x, i) => i === 0 || x.min < state.g[i - 1].min) && state.g[state.g.length - 1].min == 0;

  return `
    <h1>أوزان التقييم وقواعد الانضباط والقفل الزمني</h1>
    <p class="helper-text">يعتمدها الوكيل؛ أي تعديل يُسجَّل في سجل العمليات ولا يُنفَّذ صامتاً.</p>

    <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap:16px; margin-top:14px;">
      <div class="kpi-card">
        <h2>الأوزان النسبية للتقييمات</h2>
        <div class="table-card">
          <table class="rasd-table">
            <thead><tr><th>النوع</th><th>الدرجة العظمى</th><th>الوزن ٪</th></tr></thead>
            <tbody>
              ${DB.types.map((t, i) => `
                <tr>
                  <td><strong>${escapeHtml(t.name)}</strong></td>
                  <td><input type="number" class="form-control" style="width:90px; min-height:40px;" value="${state.w[i].max}" onchange="state.w[${i}].max=Number(this.value); renderApp()"></td>
                  <td><input type="number" class="form-control" style="width:90px; min-height:40px;" value="${state.w[i].w}" onchange="state.w[${i}].w=Number(this.value); state.msg=''; renderApp()"></td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
        <p class="${sum === 100 ? 'ok-msg' : 'error-msg'}" style="margin-top:10px;">
          مجموع الأوزان: ٪${toAr(sum)} ${sum === 100 ? '— مطابق، يمكن الاعتماد' : `— الفرق عن ٪١٠٠ هو (${toAr(sum - 100)})، يجب أن يساوي ٪١٠٠`}
        </p>
      </div>

      <div class="kpi-card">
        <h2>جدول التقديرات (الحد الأدنى)</h2>
        <div class="table-card">
          <table class="rasd-table">
            <thead><tr><th>التقدير</th><th>من درجة</th></tr></thead>
            <tbody>
              ${state.g.map((x, i) => `
                <tr>
                  <td><strong>${escapeHtml(x.n)}</strong></td>
                  <td><input type="number" class="form-control" style="width:90px; min-height:40px;" value="${x.min}" ${i === state.g.length - 1 ? 'disabled' : ''} onchange="state.g[${i}].min=Number(this.value); renderApp()"></td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
        ${gradesValid ? '' : '<p class="error-msg">تداخل بين تقديرين — عدّل الحدود</p>'}
      </div>
    </div>

    <div class="ok-msg">${escapeHtml(state.msg || '')}</div>
    <button class="btn btn-primary" style="margin-top:10px;" ${sum === 100 && gradesValid ? '' : 'disabled'} onclick="handleApproveWeights()">اعتماد الأوزان والتقديرات</button>

    <div class="kpi-card" style="margin-top:18px;">
      <h2>قواعد المواظبة والسلوك</h2>
      <div style="display:flex; gap:16px; flex-wrap:wrap; align-items:center; margin-top:10px;">
        <label>خصم الغياب: <input type="number" class="form-control" style="width:80px; display:inline-block;" value="${DB.rules.abs}" onchange="handleRuleChange('abs', Number(this.value))"></label>
        <label>خصم التأخر: <input type="number" class="form-control" style="width:80px; display:inline-block;" value="${DB.rules.late}" onchange="handleRuleChange('late', Number(this.value))"></label>
        <label>حد التنبيه ٪: <input type="number" class="form-control" style="width:80px; display:inline-block;" value="${DB.set.limit}" onchange="handleSetChange('limit', Number(this.value))"></label>
        <span class="badge badge-green" style="font-size:13.5px;">✓ الغياب بعذر مستثنى من العدّ والنسب وحد التنبيه (قاعدة ثابتة)</span>
      </div>

      <div class="hidden-feature" style="border-top:1px dashed var(--border); margin-top:14px; padding-top:14px; display:flex; gap:14px; flex-wrap:wrap; align-items:center;">
        <label style="display:flex; align-items:center; gap:8px; cursor:pointer;">
          <input type="checkbox" style="width:20px; height:20px;" ${DB.set.timeLockEnabled ? 'checked' : ''} onchange="handleSetChange('timeLockEnabled', this.checked)">
          <strong>تفعيل القفل الزمني للرصد اليومي</strong>
        </label>
        <label>من الساعة: <input type="time" class="form-control" style="width:130px; display:inline-block;" value="${escapeHtml(DB.set.lockStart || '07:00')}" onchange="handleSetChange('lockStart', this.value)"></label>
        <label>إلى الساعة: <input type="time" class="form-control" style="width:130px; display:inline-block;" value="${escapeHtml(DB.set.lockEnd || '15:00')}" onchange="handleSetChange('lockEnd', this.value)"></label>
      </div>
    </div>
  `;
}

function handleRuleChange(field, val) {
  assertCanWrite('weights_config');
  const auditPatch = buildAuditPatch('قواعد المواظبة', field, DB.rules[field], val);
  DB.rules[field] = val;
  queuePatchWrite({ [`rules/${field}`]: val, ...auditPatch });
}

function handleSetChange(field, val) {
  assertCanWrite('weights_config');
  const auditPatch = buildAuditPatch('الإعدادات', field, DB.set[field], val);
  DB.set[field] = val;
  queuePatchWrite({ [`set/${field}`]: val, ...auditPatch });
  renderApp();
}

// الملاحظة ٨: التحقق الصارم أن مجموع الأوزان يساوي 100
function handleApproveWeights() {
  try {
    assertCanWrite('weights_config');
    const sum = state.w.reduce((s, x) => s + (Number(x.w) || 0), 0);
    if (sum !== 100) {
      state.msg = `!مجموع الأوزان يساوي ٪${toAr(sum)} — يجب أن يساوي ٪١٠٠ بالضبط (الفرق: ${toAr(sum - 100)})`;
      renderApp();
      return;
    }
    if (state.w.some(x => !(x.max > 0))) {
      state.msg = '!الدرجة العظمى يجب أن تكون أكبر من صفر';
      renderApp();
      return;
    }
    let auditPatch = {};
    const addAudit = p => { if (p && typeof p === 'object') auditPatch = Object.assign({}, auditPatch, p); };
    state.w.forEach(x => {
      const o = DB.wts.find(w => w.t == x.t);
      const t = DB.types.find(y => y.id == x.t);
      if (o.w != x.w) addAudit(buildAuditPatch('وزن التقييم', t.name, o.w, x.w));
      if (t.max != x.max) addAudit(buildAuditPatch('الدرجة العظمى', t.name, t.max, x.max));
      o.w = x.w;
      t.max = x.max;
    });
    state.g.forEach((x, i) => {
      if (DB.grades[i].min != x.min) addAudit(buildAuditPatch('جدول التقديرات', x.n, DB.grades[i].min, x.min));
    });
    DB.grades = state.g.map(x => ({ ...x }));
    state.w = null;
    state.g = null;
    state.msg = 'تم اعتماد الأوزان والتقديرات وتسجيل التعديلات في السحابة';
    queuePatchWrite({ wts: DB.wts, types: DB.types, grades: DB.grades, ...auditPatch });
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

function renderManagerNotices() {
  const notices = (DB.notices || []).slice().reverse();
  const staffCount = (DB.users || []).filter(u => u.role === 'teacher' || u.role === 'agent').length;
  return `
    <h1>📢 لوحة التعميمات الإدارية للمدرسة</h1>
    <p class="helper-text">أرسل تعميماً رسمياً يظهر فوراً في أعلى شاشات المعلمين والوكيل مع متابعة تأكيد الاطلاع.</p>

    <div class="kpi-card">
      <h2>إصدار تعميم جديد</h2>
      <div class="form-group">
        <label>عنوان التعميم <span class="required-star">*</span></label>
        <input id="not_title" class="form-control" placeholder="مثال: موعد تسليم كشوف درجات أعمال السنة">
      </div>
      <div class="form-group">
        <label>نص التعميم <span class="required-star">*</span></label>
        <textarea id="not_body" class="form-control" style="min-height:80px;" placeholder="اكتب تفاصيل التعميم..."></textarea>
      </div>
      <div class="ok-msg">${escapeHtml(state.msg || '')}</div>
      <button class="btn btn-primary" onclick="handlePublishNotice()">نشر التعميم لجميع المعلمين</button>
    </div>

    <div class="table-card" style="margin-top:18px;">
      <table class="rasd-table">
        <thead><tr><th>التاريخ</th><th>العنوان</th><th>التفاصيل</th><th>تأكيد الاطلاع</th></tr></thead>
        <tbody>
          ${notices.map(n => `
            <tr>
              <td>${formatDateAr(n.date)}</td>
              <td><strong>${escapeHtml(n.title)}</strong></td>
              <td>${escapeHtml(n.body)}</td>
              <td>${statusBadge(`${toAr((n.ackBy || []).length)} / ${toAr(staffCount)} اطلعوا`, 'blue')}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
  `;
}

async function handlePublishNotice() {
  try {
    assertCanWrite('notices');
    const today = getToday();
    const title = document.getElementById('not_title').value.trim();
    const body = document.getElementById('not_body').value.trim();
    if (!title || !body) return;
    DB.notices = DB.notices || [];
    const notId = await allocateCloudSeq(1);
    const noticeObj = { id: notId, title, body, by: U.name, date: today, ackBy: [] };
    DB.notices.push(noticeObj);
    const auditPatch = buildAuditPatch('التعميمات', 'نشر تعميم', '—', title);
    state.msg = 'تم نشر التعميم الإداري بنجاح';
    queuePatchWrite({ [`notices/${notId}`]: noticeObj, ...auditPatch }, true);
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

function renderManagerDashboard() {
  const today = getToday();
  const cs = DB.classes || [];
  const rc = (DB.rec || []).filter(r => r.date === today);
  const closedClasses = cs.filter(c => isClassClosed(c.id, today));
  const stN = closedClasses.reduce((s, c) => s + roster(c.id).length, 0);
  const ab = rc.filter(r => r.st === 'غائب' || r.st === 'بعذر').length;
  const allActive = (DB.students || []).filter(s => s.st === 'نشط');

  const bars = cs.map(c => {
    const ro = roster(c.id);
    const v = ro.length ? ro.reduce((s, x) => s + absCount(x.id), 0) / (ro.length * termDays()) * 100 : 0;
    return { l: 'فصل ' + toAr(c.name), v };
  });
  const maxBar = Math.max(...bars.map(b => b.v), 1);

  const mon = [];
  for (let i = 5; i >= 0; i--) {
    const d = new Date(today + 'T12:00:00+02:00');
    d.setDate(1);
    d.setMonth(d.getMonth() - i);
    const ym = ymd(d).slice(0, 7);
    const sd = Array.from(new Set((DB.days || []).map(x => x.date).filter(Boolean).concat(Object.keys(studyDayFlags()))))
      .filter(d => d.startsWith(ym) && isStudyDay(d)).length;
    if (sd && allActive.length) {
      const a = (DB.rec || []).filter(r => r.date.startsWith(ym) && (r.st === 'غائب' || r.st === 'بعذر')).length;
      mon.push({ l: MONTHS_AR[d.getMonth()], v: a / (allActive.length * sd) * 100 });
    }
  }
  const maxLine = Math.max(...mon.map(m => m.v), 1);

  return `
    ${renderHomeAlertBar()}
    <h1>مؤشرات ${escapeHtml(DB.set.schoolName || 'المدرسة')}</h1>
    <p class="helper-text">صورة واحدة للمدير: نسبة الغياب، والمتوسطات، واكتمال الرصد، والفصول التي تحتاج متابعة.</p>

    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="field-label">نسبة الغياب اليوم</div>
        <div class="kpi-value">٪${stN ? fmtDec(ab / stN * 100) : '—'}</div>
      </div>
      <div class="kpi-card" style="border-inline-start-color: var(--green);">
        <div class="field-label">متوسط المدرسة العام (كل المواد)</div>
        <div class="kpi-value">٪${allActive.length ? fmtDec(avgArr(allActive.map(s => calcStudentAllSubjects(s.id).pct))) : '—'}</div>
      </div>
      <div class="kpi-card" style="border-inline-start-color: var(--amber);">
        <div class="field-label">اكتمال الرصد اليوم</div>
        <div class="kpi-value">${toAr(closedClasses.length)} / ${toAr(cs.length)}</div>
        <div class="error-msg">${escapeHtml(cs.filter(c => !isClassClosed(c.id, today)).map(c => 'فصل ' + toAr(c.name) + ' لم يُرصد').join('، '))}</div>
      </div>
      <div class="kpi-card" style="border-inline-start-color: var(--red);">
        <div class="field-label">طلاب فوق حد التنبيه</div>
        <div class="kpi-value">${toAr(frequentAbsentees().length)}</div>
      </div>
    </div>

    <div class="quick-actions no-print">
      <button class="btn btn-primary" onclick="goView('rep')">تقارير الفصول</button>
      <button class="btn btn-secondary" onclick="goView('tpl')">قوالب المخرجات (عرض فقط)</button>
      <button class="btn btn-secondary" onclick="goView('rpt')">المتكررون والتدخل المبكر</button>
    </div>

    <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap:16px; margin-top:16px;">
      <div class="kpi-card">
        <h2>نسبة الغياب لكل فصل (الترم)</h2>
        <svg viewBox="0 0 320 190" width="100%">
          ${bars.map((b, i) => {
            const h = (b.v / maxBar) * 120;
            const x = 235 - i * 75;
            return `
              <rect x="${x}" y="${150 - h}" width="50" height="${h}" rx="4" fill="${b.v >= maxBar && b.v > 0 ? '#C0392B' : '#1FB5AD'}"/>
              <text x="${x + 25}" y="${143 - h}" text-anchor="middle" font-size="13" font-weight="bold" fill="#12283A">${fmtDec(b.v)}٪</text>
              <text x="${x + 25}" y="172" text-anchor="middle" font-size="13" font-weight="bold" fill="#12283A">${escapeHtml(b.l)}</text>
            `;
          }).join('')}
        </svg>
      </div>

      <div class="kpi-card">
        <h2>اتجاه نسبة الغياب — ستة أشهر</h2>
        <svg viewBox="0 0 320 190" width="100%">
          ${mon.length ? (() => {
            const pt = mon.map((m, i) => [300 - i * (mon.length > 1 ? 260 / (mon.length - 1) : 0), 150 - (m.v / maxLine) * 110]);
            return `<polyline fill="none" stroke="#0F5E73" stroke-width="3" points="${pt.map(p => p.join(',')).join(' ')}"/>` +
              pt.map((p, i) => `
                <circle cx="${p[0]}" cy="${p[1]}" r="5" fill="#1FB5AD" stroke="#0F5E73" stroke-width="2"/>
                <text x="${p[0]}" y="${p[1] - 10}" text-anchor="middle" font-size="12" font-weight="bold" fill="#12283A">${fmtDec(mon[i].v)}٪</text>
                <text x="${p[0]}" y="172" text-anchor="middle" font-size="12" fill="#12283A">${escapeHtml(mon[i].l)}</text>
              `).join('');
          })() : '<text x="160" y="95" text-anchor="middle" font-size="14" fill="#526775">لا توجد سجلات كافية للرسم بعد</text>'}
        </svg>
      </div>
    </div>
  `;
}

// =========================================================================
// 6. شاشات مسؤول النظام (الرئيسية + الطلاب + النقل والترقية + الأرشيف + إعادة فتح اليوم)
// =========================================================================

// رئيسية مسؤول النظام: لوحة حالة فوق جدول الطلاب والفصول (ملف التصميم: الرئيسية لكل دور)
function renderAdminHome() {
  const today = getToday();
  const users = DB.users || [];
  const activeStudents = (DB.students || []).filter(s => s.st === 'نشط');
  const archivedStudents = (DB.students || []).filter(s => s.st === 'مؤرشف');
  const countRole = r => users.filter(u => u && u.role === r && u.active !== false).length;
  const initialPw = users.filter(u => u && u.mustChangePw).length;
  const bd = backupDueInfo();
  const pend = (DB.reopenReqs || []).filter(r => r && r.status === 'pending');
  const pendToday = pend.filter(r => r.at === today);

  return `
    ${renderHomeAlertBar()}
    <div>
      <h1>الرئيسية — حالة النظام</h1>
      <p class="helper-text">${formatDateAr(today)} — ما الذي يحتاج تصرفاً الآن؟</p>
    </div>

    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="field-label">حالة الفصول والطلاب</div>
        <div class="kpi-value">${toAr((DB.classes || []).length)} فصل</div>
        <div class="helper-text">طلاب نشطون: <strong>${toAr(activeStudents.length)}</strong> — في الأرشيف: <strong>${toAr(archivedStudents.length)}</strong></div>
        <button class="btn btn-secondary btn-sm" style="margin-top:8px;" onclick="goView('stu')">الفصول والطلاب</button>
      </div>

      <div class="kpi-card" style="border-inline-start-color: var(--turquoise);">
        <div class="field-label">الحسابات</div>
        <div class="kpi-value">${toAr(countRole('teacher') + countRole('agent') + countRole('manager'))}</div>
        <div class="helper-text">معلمون: ${toAr(countRole('teacher'))} — وكلاء: ${toAr(countRole('agent'))} — مديرون: ${toAr(countRole('manager'))}</div>
        <div class="${initialPw ? 'error-msg' : 'helper-text'}">على كلمة المرور الأولية: <strong>${toAr(initialPw)}</strong></div>
        <button class="btn btn-secondary btn-sm" style="margin-top:8px;" onclick="goView('staff')">المعلمون والمستخدمون</button>
      </div>

      <div class="kpi-card" style="border-inline-start-color:${bd.due ? 'var(--red)' : 'var(--green)'};">
        <div class="field-label">آخر نسخة احتياطية</div>
        <div class="kpi-value" style="font-size:26px;">${bd.last ? 'منذ ' + toAr(bd.days) + ' يوماً' : 'لا توجد نسخة'}</div>
        <div class="helper-text">${bd.last ? 'آخر نسخة: ' + escapeHtml(formatDateAr(bd.last)) : 'لم تُؤخذ نسخة احتياطية بعد على هذا النظام'}</div>
        <button class="btn btn-primary btn-sm" style="margin-top:8px;" onclick="downloadJSONBackup()">أخذ نسخة الآن</button>
      </div>

      <div class="kpi-card" style="border-inline-start-color: var(--amber);">
        <div class="field-label">طلبات إعادة فتح اليوم</div>
        <div class="kpi-value">${toAr(pendToday.length)}</div>
        <div class="helper-text">إجمالي الطلبات المعلقة: ${toAr(pend.length)}</div>
        <button class="btn btn-secondary btn-sm" style="margin-top:8px;" onclick="goView('reopen')">إعادة فتح رصد اليوم</button>
      </div>
    </div>

    <div class="quick-actions no-print">
      <button class="btn btn-primary" onclick="focusAddStudentCard()">إضافة طالب</button>
      <button class="btn btn-secondary" onclick="goView('school')">الفصول والمواد والمدرسة</button>
      <button class="btn btn-secondary" onclick="goView('staff')">المعلمون والمستخدمون</button>
    </div>

    ${renderAdminStudentsInner({ hideBackupBanner: true })}
  `;
}

function focusAddStudentCard() {
  const el = document.getElementById('add-stu-card');
  if (el) {
    el.scrollIntoView({ behavior: 'smooth', block: 'center' });
    const inp = document.getElementById('a_nm');
    if (inp) setTimeout(() => inp.focus(), 350);
  }
}
function renderAdminStudents() {
  return renderPendingReopenRequests() + renderAdminStudentsInner();
}
function renderAdminStudentsInner(opts) {
  const hideBackupBanner = !!(opts && opts.hideBackupBanner);
  const today = getToday();
  const fullRo = roster(state.cid);
  const startIdx = (state.stuPage - 1) * state.pageSize;
  const ro = fullRo.slice(startIdx, startIdx + state.pageSize);
  const im = state.imp;
  const bd = backupDueInfo();

  return `
    ${bd.due && !hideBackupBanner ? `
      <div class="kpi-card no-print" style="border-inline-start-color:var(--red); background:#fff8f7;">
        <strong>🔔 تنبيه دوري:</strong>
        ${bd.last ? `آخر نسخة احتياطية كانت بتاريخ ${formatDateAr(bd.last)} (منذ ${toAr(bd.days)} يوماً).` : 'لم تُؤخذ نسخة احتياطية بعد.'}
        <button class="btn btn-secondary btn-sm" style="margin-inline-start:8px;" onclick="goView('bak')">أخذ نسخة الآن</button>
      </div>
    ` : ''}

    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px;">
      <div>
        <h1>بيانات الطلاب والفصول</h1>
        <p class="helper-text">إدارة الطلاب، النقل بين الفصول، الترقية الفردية، وإصدار أكواد أولياء الأمور.</p>
      </div>
      <div style="display:flex; gap:10px; align-items:center; flex-wrap:wrap;">
        ${classSelectorHTML(false)}
        <strong>${toAr(fullRo.length)} طالباً</strong>
      </div>
    </div>

    <div class="${state.msg && state.msg[0] === '!' ? 'error-msg' : 'ok-msg'}">${escapeHtml((state.msg || '').replace(/^!/, ''))}</div>

    <div class="table-card">
      <table class="rasd-table">
        <thead>
          <tr>
            <th>اسم الطالب</th>
            <th>رقم الجلوس</th>
            <th>نقل / ترقية إلى فصل</th>
            <th>هاتف ولي الأمر</th>
            <th>إجراءات</th>
          </tr>
        </thead>
        <tbody>
          ${ro.length ? ro.map(s => {
            const p = (DB.parents || []).find(x => x.id == s.id);
            const en = getEnr(s.id);
            return `
              <tr>
                <td><strong>${escapeHtml(s.name)}</strong></td>
                <td>${toAr(en.seat)}</td>
                <td>
                  <select class="form-control" style="width:auto; min-height:38px; font-size:14.5px;"
                    onchange="handleMoveOrPromoteStudent(${s.id}, Number(this.value))">
                    ${(DB.classes || []).map(c => `<option value="${c.id}" ${c.id == en.cid ? 'selected' : ''}>${escapeHtml(c.grade)} — فصل ${escapeHtml(toAr(c.name))}</option>`).join('')}
                  </select>
                </td>
                <td>
                  <input type="text" class="form-control" style="width:140px; min-height:38px; font-size:15px;"
                    value="${escapeHtml(p && p.phone ? p.phone : '')}" placeholder="010..."
                    onchange="handleUpdateParentPhone(${s.id}, this.value)">
                </td>
                <td style="display:flex; gap:6px; flex-wrap:wrap;">
                  <button class="btn btn-secondary btn-sm" onclick="handleRegenerateParentCode(${s.id})">🔑 كود جديد</button>
                  <a href="${buildWhatsAppLinkForStudent(s.id)}" target="_blank" rel="noopener" class="btn btn-whatsapp btn-sm">💬 واتساب</a>
                  <button class="btn btn-danger btn-sm" onclick="handleArchiveStudent(${s.id})">أرشفة</button>
                </td>
              </tr>
            `;
          }).join('') : '<tr><td colspan="5">لا يوجد طلاب في هذا الفصل بعد. أضف طلاباً من النماذج أدناه.</td></tr>'}
        </tbody>
      </table>
      ${renderPaginationControls(fullRo.length, state.stuPage, state.pageSize, 'stuPage')}
    </div>

    <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap:16px; margin-top:20px;">
      <div class="kpi-card" id="add-stu-card">
        <h2>إضافة طالب جديد</h2>
        <div class="form-group">
          <label>اسم الطالب <span class="required-star">*</span></label>
          <input id="a_nm" class="form-control" placeholder="الاسم ثلاثياً">
        </div>
        <div style="display:grid; grid-template-columns: 1fr 1fr; gap:10px;">
          <div class="form-group">
            <label>رقم الجلوس (٤ أرقام) <span class="required-star">*</span></label>
            <input id="a_seat" class="form-control" inputmode="numeric" maxlength="4" placeholder="مثال: 1099">
          </div>
          <div class="form-group">
            <label>هاتف ولي الأمر (اختياري)</label>
            <input id="a_phone" class="form-control" inputmode="tel" placeholder="01000000000">
          </div>
        </div>
        <div class="form-group">
          <label>تاريخ الميلاد <span class="required-star">*</span></label>
          <input id="a_dob" type="date" class="form-control" max="${today}" value="2012-05-15">
        </div>
        <button class="btn btn-primary" onclick="handleAddStudent()">حفظ الطالب وإصدار الكود</button>
      </div>

      <div class="kpi-card">
        <h2>استيراد قائمة فصل (فحص قبل الحفظ)</h2>
        <p class="helper-text" style="margin-bottom:8px;">سطر لكل طالب: <code>الاسم، رقم الجلوس، الهاتف (اختياري)</code></p>
        <textarea id="imp" class="form-control" style="min-height:110px; font-size:15px;">${escapeHtml(state.impTxt || '')}</textarea>
        <div style="display:flex; gap:10px; margin-top:10px;">
          <button class="btn btn-secondary" onclick="handleCheckImport()">فحص القائمة</button>
          ${im ? `<button class="btn btn-primary" ${im.ok.length ? '' : 'disabled'} onclick="handleConfirmImport()">تأكيد حفظ المقبول (${toAr(im.ok.length)})</button>` : ''}
        </div>
        ${im ? `
          <div style="margin-top:10px;">
            <div class="ok-msg">سيُضاف: ${toAr(im.ok.length)} — سيُرفض: ${toAr(im.bad.length)}</div>
            ${im.bad.map(b => `<div class="error-msg">• ${escapeHtml(b[0])} — (${escapeHtml(b[1])})</div>`).join('')}
          </div>
        ` : ''}
      </div>
    </div>
  `;
}

// الملاحظة ٣: النقل/الترقية بمفتاح السجل enr/<sid>/cid
function handleMoveOrPromoteStudent(sid, targetCid) {
  try {
    assertCanWrite('admin_manage');
    const en = getEnr(sid);
    if (!en || en.cid == targetCid) return;
    const oldCls = getCls(en.cid);
    const newCls = getCls(targetCid);
    en.cid = Number(targetCid);
    const auditPatch = buildAuditPatch('نقل / ترقية طالب', stuName(sid), `${oldCls.grade} (${oldCls.name})`, `${newCls.grade} (${newCls.name})`);
    state.msg = `✓ تم نقل/ترقية الطالب (${stuName(sid)}) إلى ${newCls.grade} — فصل ${toAr(newCls.name)}`;
    queuePatchWrite({ [`enr/${sid}/cid`]: Number(targetCid), ...auditPatch }, true);
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

// شاشة أرشيف الطلاب واستعادتهم
function renderAdminArchivedStudents() {
  const archived = (DB.students || []).filter(s => s.st === 'مؤرشف');
  return `
    <div>
      <h1>📦 أرشيف الطلاب واستعادتهم</h1>
      <p class="helper-text">الطلاب المؤرشفون تُحرَّر أرقام جلوسهم ويُوقف دخول أولياء أمورهم، ويمكنك استعادتهم عند توفر رقم الجلوس. الحذف النهائي متاح من هنا فقط، ويحذف الطالب مع حضوره ودرجاته وأعذاره وسجل ولي أمره.</p>
    </div>

    <div class="${state.msg && state.msg[0] === '!' ? 'error-msg' : 'ok-msg'}">${escapeHtml((state.msg || '').replace(/^!/, ''))}</div>

    <div class="table-card">
      <table class="rasd-table">
        <thead>
          <tr>
            <th>اسم الطالب</th>
            <th>رقم الجلوس السابق</th>
            <th>آخر فصل مسجل</th>
            <th>إجراء</th>
          </tr>
        </thead>
        <tbody>
          ${archived.length ? archived.map(s => {
            const en = (DB.enr || []).find(e => e.sid == s.id);
            const cls = en ? getCls(en.cid) : null;
            return `
              <tr>
                <td><strong>${escapeHtml(s.name)}</strong></td>
                <td>${en ? toAr(en.seat) : '—'}</td>
                <td>${cls ? `${escapeHtml(cls.grade)} — فصل ${escapeHtml(toAr(cls.name))}` : '—'}</td>
                <td style="display:flex; gap:6px; flex-wrap:wrap;">
                  <button class="btn btn-primary btn-sm" onclick="handleRestoreArchivedStudent(${s.id})">♻️ استعادة إلى النشطين</button>
                  <button class="btn btn-danger btn-sm" onclick="handleDeleteArchivedStudent(${s.id})">🗑️ حذف نهائي</button>
                </td>
              </tr>
            `;
          }).join('') : '<tr><td colspan="4">لا يوجد طلاب مؤرشفون حالياً.</td></tr>'}
        </tbody>
      </table>
    </div>
  `;
}

// حذف نهائي لطالب مؤرشف: يُحذف مع حضوره ودرجاته وأعذاره وسجل ولي أمره (من الأرشيف فقط، وبتأكيد بالاسم)
function handleDeleteArchivedStudent(sid) {
  try {
    assertCanWrite('admin_manage');
    const s = getStu(sid);
    if (!s) return;
    if (s.st !== 'مؤرشف') {
      state.msg = '!الحذف النهائي متاح فقط للطلاب الموجودين في الأرشيف — أرشف الطالب أولاً';
      renderApp();
      return;
    }
    const en = (DB.enr || []).find(e => e.sid == sid);
    const typed = prompt(
      'حذف نهائي للطالب: ' + s.name + (en ? ' (رقم الجلوس ' + en.seat + ')' : '') +
      '\n\nسيُحذف الطالب مع سجل حضوره ودرجاته وأعذاره وسجل ولي أمره، ولا يمكن التراجع.\n' +
      'للتأكيد اكتب اسم الطالب كما هو تمامًا:'
    );
    if (typed === null) return;
    if (typed.trim() !== String(s.name).trim()) {
      state.msg = '!لم يتم الحذف — الاسم المكتوب لا يطابق اسم الطالب';
      renderApp();
      return;
    }

    const seat = en ? en.seat : '—';
    const linkedPids = (DB.ps || []).filter(l => l.sid == sid).map(l => l.pid);
    const stillUsedPids = linkedPids.filter(pid => (DB.ps || []).some(l => l.pid == pid && l.sid != sid));

    const patch = {};
    patch['students/' + sid] = null;
    if (en) patch['enr/' + sid] = null;
    (DB.ps || []).filter(l => l.sid == sid).forEach(l => { patch['ps/' + l.pid + '_' + l.sid] = null; });
    linkedPids.filter(pid => !stillUsedPids.includes(pid)).forEach(pid => { patch['parents/' + pid] = null; });
    (DB.rec || []).filter(r => r.sid == sid).forEach(r => { patch['rec/' + r.sid + '_' + r.date] = null; });
    (DB.periodRec || []).filter(p => p.sid == sid).forEach(p => { patch['periodRec/' + p.sid + '_' + p.date + '_p' + (p.period != null ? p.period : p.p)] = null; });
    (DB.ass || []).filter(a => a.sid == sid).forEach(a => { patch['ass/' + a.sid + '_' + (a.subjId || 1) + '_' + a.t + '_' + a.wk] = null; });
    (DB.excuseReqs || []).filter(r => r.sid == sid).forEach(r => { patch['excuseReqs/' + r.id] = null; });

    const auditPatch = buildAuditPatch('أرشيف الطلاب', 'حذف نهائي', s.name + ' — جلوس ' + seat, 'محذوف نهائيًا');

    DB.students = (DB.students || []).filter(x => x.id != sid);
    DB.enr = (DB.enr || []).filter(x => x.sid != sid);
    DB.ps = (DB.ps || []).filter(x => x.sid != sid);
    DB.parents = (DB.parents || []).filter(p => !(linkedPids.includes(p.id) && !stillUsedPids.includes(p.id)));
    DB.rec = (DB.rec || []).filter(r => r.sid != sid);
    DB.periodRec = (DB.periodRec || []).filter(p => p.sid != sid);
    DB.ass = (DB.ass || []).filter(a => a.sid != sid);
    DB.excuseReqs = (DB.excuseReqs || []).filter(r => r.sid != sid);

    state.msg = '✓ تم حذف الطالب (' + s.name + ') نهائيًا مع سجلاته، وتحرير رقم الجلوس ' + seat;
    queuePatchWrite({ ...patch, ...auditPatch }, true);
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

// الملاحظتان ٣ و٧: التحقق من توفر رقم الجلوس عند الاستعادة وتفعيل ولي الأمر
function handleRestoreArchivedStudent(sid) {
  try {
    assertCanWrite('admin_manage');
    const s = getStu(sid);
    if (!s) return;
    const en = (DB.enr || []).find(e => e.sid == sid);
    if (!en) {
      state.msg = '!لا يوجد سجل قيد محفوظ لهذا الطالب';
      renderApp();
      return;
    }

    const seatTaken = (DB.enr || []).some(e => e.sid != sid && !e.archived && String(e.seat) === String(en.seat));
    if (seatTaken) {
      const newSeat = prompt(`رقم الجلوس السابق (${en.seat}) مستخدم حالياً لطالب نشط.\nأدخل رقم جلوس جديد مكون من ٤ أرقام لاستعادة الطالب:`);
      if (!newSeat || !/^\d{4}$/.test(newSeat.trim())) {
        state.msg = '!يجب إدخال رقم جلوس صحيح مكون من ٤ أرقام';
        renderApp();
        return;
      }
      if ((DB.enr || []).some(e => !e.archived && String(e.seat) === newSeat.trim())) {
        state.msg = '!رقم الجلوس المدخل مستخدم بالفعل لطالب آخر';
        renderApp();
        return;
      }
      en.seat = Number(newSeat.trim());
    }

    s.st = 'نشط';
    en.archived = false;
    const patch = {
      [`students/${sid}/st`]: 'نشط',
      [`enr/${sid}`]: en
    };
    const linkedPids = (DB.ps || []).filter(l => l.sid == sid).map(l => l.pid);
    (DB.parents || []).filter(p => linkedPids.includes(p.id) || p.id == sid).forEach(p => {
      p.active = true;
      patch[`parents/${p.id}/active`] = true;
    });

    const auditPatch = buildAuditPatch('أرشيف الطلاب', 'استعادة طالب ' + s.name, 'مؤرشف', 'نشط (جلوس ' + en.seat + ')');
    state.msg = `✓ تمت استعادة الطالب (${s.name}) برقم الجلوس (${en.seat})`;
    queuePatchWrite({ ...patch, ...auditPatch }, true);
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

// الملاحظة ١٦: تمرير المعرّف فقط داخل onclick وقراءة البيانات من DB داخل الدالة
// فتح الرصد للجميع: حضور كل الفصول في يوم واحد + كل خانات الدرجات — لأعلى مسؤول النظام فقط
function handleBulkReopenAttendance() {
  try {
    if (!isProtectedAdmin(U)) { state.msg = '!فتح الرصد للجميع مقصور على أعلى مسؤول النظام'; renderApp(); return; }
    assertCanWrite('admin_manage');
    const today = getToday();
    const keys = Object.keys(DB.closed || {}).filter(k => DB.closed[k] && String(k).split('_')[1] === today);
    if (!keys.length) { state.msg = '!لا توجد فصول مغلقة اليوم (' + formatDateAr(today) + ') لفتحها'; renderApp(); return; }
    const names = keys.map(k => toAr((getCls(Number(String(k).split('_')[0])) || {}).name || '?')).join('، ');
    if (!confirm('فتح رصد الحضور لجميع الفصول المغلقة اليوم (' + formatDateAr(today) + ')?\nعدد الفصول: ' + toAr(keys.length) + ' — ' + names)) return;
    const patch = {};
    keys.forEach(k => { patch[`closed/${k}`] = null; });
    const auditPatch = buildAuditPatch('الحضور', 'فتح الرصد للجميع — ' + formatDateAr(today), toAr(keys.length) + ' فصل مغلق', 'أُعيد الفتح');
    keys.forEach(k => { delete DB.closed[k]; });
    queuePatchWrite({ ...patch, ...auditPatch }, true);
    state.msg = '✓ تم فتح الرصد لجميع الفصول (' + toAr(keys.length) + ' فصل) — ' + formatDateAr(today);
    renderApp();
  } catch (err) { state.msg = '!' + err.message; renderApp(); }
}
// فتح كل مكوّنات الدرجات لفصل واحد مرة واحدة (أعلى مسؤول النظام)
function handleOpenAllComponentsForClass() {
  try {
    if (!isProtectedAdmin(U)) { state.msg = '!فتح مكوّنات الفصل مقصور على أعلى مسؤول النظام'; renderApp(); return; }
    assertCanWrite('admin_manage');
    const cid = state.cid;
    const keys = Object.keys(DB.gradeClose || {}).filter(k => String(k).split('_')[0] === String(cid));
    if (!keys.length) { state.msg = '!لا توجد مكوّنات منتهية لهذا الفصل لفتحها'; renderApp(); return; }
    const compNames = [];
    keys.forEach(k => { const tid = String(k).split('_')[2]; const t = (DB.types || []).find(x => String(x.id) === tid); const nm = t ? t.name : tid; if (!compNames.includes(nm)) compNames.push(nm); });
    const clsName = toAr((getCls(cid) || {}).name || '');
    if (!confirm('فتح رصد كل مكوّنات الدرجات لفصل ' + clsName + '؟\nالمكوّنات: ' + compNames.join('، ') + '\nعدد الخانات: ' + toAr(keys.length))) return;
    const patch = {};
    keys.forEach(k => { patch[`gradeClose/${k}`] = null; delete DB.gradeClose[k]; });
    const auditPatch = buildAuditPatch('الدرجات', 'فتح رصد كل مكوّنات فصل ' + clsName + ' (' + compNames.join('، ') + ')', toAr(keys.length) + ' خانة منتهية', 'أُعيد الفتح');
    queuePatchWrite({ ...patch, ...auditPatch }, true);
    state.msg = '✓ تم فتح كل مكوّنات فصل ' + clsName + ' (' + toAr(keys.length) + ' خانة)';
    renderApp();
  } catch (err) { state.msg = '!' + err.message; renderApp(); }
}

function handleBulkReopenGrades() {
  try {
    if (!isProtectedAdmin(U)) { state.msg = '!فتح رصد الدرجات للجميع مقصور على أعلى مسؤول النظام'; renderApp(); return; }
    assertCanWrite('admin_manage');
    const keys = Object.keys(DB.gradeClose || {});
    if (!keys.length) { state.msg = '!لا توجد خانات درجات منتهية لفتحها'; renderApp(); return; }
    if (!confirm('فتح رصد الدرجات لجميع الخانات المنتهية؟\nعدد الخانات: ' + toAr(keys.length))) return;
    const patch = {};
    keys.forEach(k => { patch[`gradeClose/${k}`] = null; });
    const auditPatch = buildAuditPatch('الدرجات', 'فتح رصد الدرجات للجميع', toAr(keys.length) + ' خانة منتهية', 'أُعيد الفتح');
    keys.forEach(k => { delete DB.gradeClose[k]; });
    queuePatchWrite({ ...patch, ...auditPatch }, true);
    state.msg = '✓ تم فتح رصد الدرجات لجميع الخانات (' + toAr(keys.length) + ')';
    renderApp();
  } catch (err) { state.msg = '!' + err.message; renderApp(); }
}

function renderAdminReopenDay() {
  const closedKeys = Object.keys(DB.closed || {}).filter(k => DB.closed[k]);
  const parsedEntries = closedKeys.map(k => {
    const [cidStr, dateStr] = k.split('_');
    const cls = getCls(Number(cidStr));
    return { key: k, cid: Number(cidStr), clsName: cls ? cls.name : cidStr, date: dateStr };
  }).sort((a, b) => b.date.localeCompare(a.date));

  return `
    <div>
      <h1>🔓 إعادة فتح رصد اليوم (مسؤول النظام)</h1>
      <p class="helper-text">يتيح هذا الإجراء إعادة فتح رصد حضور يوم تم إغلاقه مسبقاً، مع توثيق السبب إلزامياً في سجل العمليات.</p>
    </div>

    <div class="${state.msg && state.msg[0] === '!' ? 'error-msg' : 'ok-msg'}">${escapeHtml((state.msg || '').replace(/^!/, ''))}</div>

    ${renderPendingReopenRequests()}

    <div class="kpi-card" style="margin-bottom:16px; display:flex; gap:12px; flex-wrap:wrap; align-items:center; justify-content:space-between;">
      <div>
        <div class="field-label">فتح الرصد للجميع (مرة واحدة)</div>
        <div class="helper-text">يفتح كل الفصول المغلقة اليوم في الحضور، وكل خانات الدرجات المنتهية — ويُسجَّل في سجل العمليات باسمك.</div>
      </div>
      <div style="display:flex; gap:8px; flex-wrap:wrap;">
        <button class="btn btn-primary" onclick="handleBulkReopenAttendance()">🔓 فتح رصد الحضور للجميع</button>
        <button class="btn btn-secondary" onclick="handleBulkReopenGrades()">🔓 فتح رصد الدرجات للجميع</button>
      </div>
    </div>

    <div class="table-card">
      <table class="rasd-table">
        <thead>
          <tr>
            <th>الفصل</th>
            <th>التاريخ</th>
            <th>الحالة</th>
            <th>إجراء</th>
          </tr>
        </thead>
        <tbody>
          ${parsedEntries.slice(0, 40).map(item => `
            <tr>
              <td><strong>فصل ${escapeHtml(toAr(item.clsName))}</strong></td>
              <td>${formatDateAr(item.date)}</td>
              <td>${statusBadge('مُغلق', 'green')}</td>
              <td>
                <button class="btn btn-secondary btn-sm" onclick="handleReopenClosedDay('${escapeHtml(item.key)}')">
                  🔓 إعادة فتح الرصد
                </button>
              </td>
            </tr>
          `).join('') || '<tr><td colspan="4">لا توجد أيام مغلقة حالياً.</td></tr>'}
        </tbody>
      </table>
    </div>
  `;
}

function handleReopenClosedDay(closeKey) {
  try {
    assertCanWrite('reopen_day');
    if (!DB.closed || !DB.closed[closeKey]) return;
    const [cidStr, dateStr] = closeKey.split('_');
    const cls = getCls(Number(cidStr));
    const clsName = cls ? cls.name : cidStr;

    const reason = prompt(`أدخل سبب إعادة فتح رصد فصل (${clsName}) بتاريخ (${dateStr}) [إلزامي]:`);
    if (!reason || reason.trim().length < 4) {
      state.msg = '!يجب إدخال سبب واضح لإعادة فتح الرصد (٤ أحرف على الأقل)';
      renderApp();
      return;
    }
    delete DB.closed[closeKey];
    const auditPatch = buildAuditPatch('إعادة فتح رصد', `فصل ${clsName} — ${dateStr}`, 'مغلق', `مفتوح (السبب: ${reason.trim()})`);
    state.msg = `✓ تمت إعادة فتح رصد فصل (${toAr(clsName)}) بتاريخ ${formatDateAr(dateStr)}`;
    queuePatchWrite({ [`closed/${closeKey}`]: null, ...auditPatch }, true);
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

// الملاحظتان ٣ و٢١: تعديل هاتف ولي الأمر بمفتاح السجل + أثر تدقيقي
function handleUpdateParentPhone(sid, phoneVal) {
  try {
    assertCanWrite('admin_manage');
    const p = DB.parents.find(x => x.id == sid);
    if (p) {
      const cleanPhone = phoneVal.trim();
      const oldPhone = p.phone || '—';
      p.phone = cleanPhone;
      const auditPatch = buildAuditPatch('بيانات أولياء الأمور', 'تعديل هاتف ولي أمر ' + stuName(sid), oldPhone, cleanPhone || '—');
      queuePatchWrite({
        [`parents/${p.id}/phone`]: cleanPhone,
        ...auditPatch
      });
    }
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

// الملاحظتان ٣ و٦: حذف الكود النصي القديم صراحةً عند إصدار كود جديد
async function handleRegenerateParentCode(sid) {
  try {
    assertCanWrite('admin_manage');
    const p = DB.parents.find(x => x.id == sid);
    const en = getEnr(sid);
    if (!p || !en) return;
    const arr = new Uint32Array(1);
    crypto.getRandomValues(arr);
    const plainCode = String(100000 + (arr[0] % 900000));
    const salt = generateSalt();
    const codeHash = await hashSecretWithSalt(plainCode, salt);
    p.salt = salt;
    p.codeHash = codeHash;
    delete p.code;
    const auditPatch = buildAuditPatch('أكواد أولياء الأمور', 'إصدار كود جديد للطالب ' + stuName(sid), '—', 'تم التحديث وإبطال القديم');
    queuePatchWrite({
      [`parents/${p.id}/salt`]: salt,
      [`parents/${p.id}/codeHash`]: codeHash,
      [`parents/${p.id}/code`]: null,
      ...auditPatch
    }, true);
    alert(`تم إصدار كود دخول جديد وإبطال الكود القديم لولي أمر الطالب (${stuName(sid)}):\n• رقم الجلوس: ${en.seat}\n• الكود الجديد: ${plainCode}\n(يرجى تسليمه لولي الأمر الآن لأن النظام لا يخزن الكود كنص صريح).`);
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

async function addStudentRecord(nm, seat, dob, phone = '') {
  const seatStr = String(seat == null ? '' : seat).trim();
  const clash = (DB.enr || []).find(e => !e.archived && String(e.seat) === seatStr);
  if (clash) {
    const holder = (DB.students || []).find(st => st.id == clash.sid);
    throw new Error('رقم الجلوس ' + seatStr + ' مستخدم بالفعل' + (holder ? ' للطالب: ' + holder.name : ''));
  }
  const id = await allocateCloudSeq(1);
  const arr = new Uint32Array(1);
  crypto.getRandomValues(arr);
  const plainCode = String(100000 + (arr[0] % 900000));
  const salt = generateSalt();
  const codeHash = await hashSecretWithSalt(plainCode, salt);

  const studentObj = { id, name: nm, dob, st: 'نشط' };
  const enrObj = { id, sid: id, cid: state.cid, seat: Number(seatStr), archived: false };
  const parentObj = { id, name: 'ولي أمر ' + (String(nm).trim().split(/\s+/)[0] || ''), phone: phone.trim(), salt, codeHash, active: true };
  const psKey = `${id}_${id}`;
  const psObj = { id: psKey, pid: id, sid: id, main: true };

  DB.students.push(studentObj);
  DB.enr.push(enrObj);
  DB.parents.push(parentObj);
  DB.ps.push(psObj);
  const auditPatch = buildAuditPatch('الطلاب', nm, '—', 'رقم الجلوس ' + seat);
  const patch = {
    [`students/${id}`]: studentObj,
    [`enr/${id}`]: enrObj,
    [`parents/${id}`]: parentObj,
    [`ps/${psKey}`]: psObj,
    ...auditPatch
  };
  return { plainCode, patch };
}

async function handleAddStudent() {
  try {
    assertCanWrite('admin_manage');
    const today = getToday();
    const nm = document.getElementById('a_nm').value.trim();
    const seat = document.getElementById('a_seat').value.trim();
    const phone = document.getElementById('a_phone').value.trim();
    const dob = document.getElementById('a_dob').value;
    state.msg = '';

    if (nm.length < 3 || nm.length > 60) { state.msg = '!اسم الطالب من ٣ إلى ٦٠ حرفاً'; renderApp(); return; }
    if (!/^\d{4}$/.test(seat)) { state.msg = '!رقم الجلوس يجب أن يكون أربعة أرقام'; renderApp(); return; }
    if (DB.enr.some(e => !e.archived && String(e.seat) === seat)) { state.msg = '!رقم الجلوس مستخدم بالفعل — اختر رقماً آخر'; renderApp(); return; }
    if (!dob || dob > today) { state.msg = '!تاريخ ميلاد صحيح لا يتجاوز اليوم'; renderApp(); return; }

    const { plainCode, patch } = await addStudentRecord(nm, seat, dob, phone);
    state.msg = `تم حفظ الطالب (${nm}) — رقم الجلوس: ${seat} — كود ولي الأمر: ${plainCode}`;
    queuePatchWrite(patch, true);
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

// الملاحظتان ٣ و٧: عند الأرشفة تُحرَّر أرقام الجلوس ويُوقف دخول ولي الأمر مع حفظ سجل القيد للأرشيف
function handleArchiveStudent(sid) {
  try {
    assertCanWrite('admin_manage');
    const s = getStu(sid);
    if (!s) return;
    const en = getEnr(sid);
    const today = getToday();
    s.st = 'مؤرشف';

    const patch = {
      [`students/${sid}/st`]: 'مؤرشف'
    };

    if (en) {
      en.archived = true;
      en.archivedAt = today;
      patch[`enr/${sid}`] = en;
      patch[`archives/enr_${sid}_${Date.now()}`] = {
        sid,
        cid: en.cid,
        seat: en.seat,
        archivedAt: today,
        academicYear: DB.set.academicYear || '٢٠٢٦ / ٢٠٢٧'
      };
    }

    const linkedPids = (DB.ps || []).filter(l => l.sid == sid).map(l => l.pid);
    (DB.parents || []).filter(p => linkedPids.includes(p.id) || p.id == sid).forEach(p => {
      p.active = false;
      patch[`parents/${p.id}/active`] = false;
    });

    const auditPatch = buildAuditPatch('الطلاب', s.name, 'نشط', 'مؤرشف (تحرير رقم الجلوس وإيقاف بوابة ولي الأمر)');
    state.msg = 'تمت أرشفة الطالب وتحرير رقم جلوسه وإيقاف وصول ولي الأمر: ' + s.name;
    queuePatchWrite({ ...patch, ...auditPatch }, true);
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

// توحيد الأرقام العربية/الفارسية إلى أرقام إنجليزية قبل أي فحص
function normalizeDigits(str) {
  return String(str == null ? '' : str)
    .replace(/[\u0660-\u0669]/g, d => String(d.charCodeAt(0) - 0x0660))
    .replace(/[\u06F0-\u06F9]/g, d => String(d.charCodeAt(0) - 0x06F0));
}

// تحليل سطر استيراد واحد: الاسم، رقم الجلوس، الهاتف — يتقبل الفواصل العربية والمسافات والترقيم
function parseImportLine(line) {
  const raw = normalizeDigits(line).replace(/[\u200e\u200f]/g, '').trim();
  let parts = raw.split(/[,،;\t|]+/).map(x => x.trim()).filter(Boolean);
  if (parts.length === 1) {
    const m = parts[0].match(/^(.*?)[\s\-–]+(\d{3,6})(?:[\s\-–]+(\d{7,15}))?$/);
    if (m) parts = m[3] ? [m[1].trim(), m[2], m[3]] : [m[1].trim(), m[2]];
  }
  let name = (parts[0] || '').trim();
  let seat = (parts[1] || '').trim();
  const phone = parts.slice(2).join(' ').trim();
  name = name.replace(/^\d+\s*[\.\)\-–:]\s*/, '').trim();
  seat = seat.replace(/[\s\-–]/g, '');
  return { name, seat, phone };
}

function handleCheckImport() {
  state.impTxt = document.getElementById('imp').value;
  const ok = [], bad = [], seen = {};
  state.impTxt.split('\n').forEach((line, idx) => {
    const rawLine = line.trim();
    if (!rawLine) return;
    const lineNo = idx + 1;
    const parsed = parseImportLine(rawLine);
    const nm = parsed.name, seat = parsed.seat, phone = parsed.phone;
    if (!nm || nm.length < 3 || nm.length > 60) {
      bad.push([rawLine, 'اسم غير صالح (٣ أحرف على الأقل) — سطر ' + lineNo]);
      return;
    }
    if (!/^\d{4}$/.test(seat)) {
      bad.push([rawLine, (seat ? 'رقم الجلوس «' + seat + '» غير صالح — لازم ٤ أرقام' : 'رقم الجلوس ناقص — اكتب الاسم ثم رقم الجلوس') + ' — سطر ' + lineNo]);
      return;
    }
    const holder = (DB.enr || []).find(e => !e.archived && String(e.seat) === seat);
    if (holder) {
      const hs = (DB.students || []).find(st => st.id == holder.sid);
      bad.push([rawLine, 'رقم الجلوس ' + seat + ' مستخدم بالفعل' + (hs ? ' للطالب: ' + hs.name : '') + ' — سطر ' + lineNo]);
      return;
    }
    if (seen[seat]) { bad.push([rawLine, 'رقم الجلوس ' + seat + ' مكرر داخل القائمة — سطر ' + lineNo]); return; }
    seen[seat] = true;
    ok.push([nm, seat, phone]);
  });
  state.imp = { ok, bad };
  state.msg = ok.length ? '' : '!لم يُقبل أي سطر — راجع أسباب الرفض بالأسفل';
  renderApp();
}

async function handleConfirmImport() {
  try {
    assertCanWrite('admin_manage');
    if (!state.imp || !state.imp.ok.length) { state.msg = '!لا يوجد سطر مقبول للحفظ'; renderApp(); return; }
    const issuedCodes = [];
    const combinedPatch = {};
    const failed = [];
    const added = [];
    for (const x of state.imp.ok) {
      try {
        const res = await addStudentRecord(x[0], x[1], '2012-01-01', x[2]);
        issuedCodes.push(`${x[0]} (جلوس ${x[1]}): ${res.plainCode}`);
        Object.assign(combinedPatch, res.patch);
        added.push(x);
      } catch (e) {
        failed.push([x[0] + '، ' + x[1], (e && e.message) ? e.message : 'تعذر الحفظ']);
      }
    }
    if (Object.keys(combinedPatch).length) queuePatchWrite(combinedPatch, true);
    state.imp = null;
    state.impTxt = failed.map(f => f[0]).join('\n');
    if (failed.length) {
      state.msg = '!تم إضافة ' + toAr(added.length) + ' طالب — وتعذّر إضافة ' + toAr(failed.length) + ': ' +
        failed.map(f => f[0] + ' (' + f[1] + ')').join(' — ');
    } else {
      state.msg = 'تم استيراد ' + toAr(added.length) + ' طالباً وحفظهم في السحابة';
    }
    if (issuedCodes.length) alert('أكواد دخول أولياء الأمور للطلاب المضافين:\n\n' + issuedCodes.join('\n'));
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

// توليد بطاقات QR حقيقية محلياً بالكامل بدون أي رابط خارجي
function renderAdminQRCards() {
  const ro = roster(state.cid);
  const cls = getCls(state.cid);
  const schoolName = DB.set.schoolName || 'مدرسة النور الإعدادية';
  const baseUrl = window.location.origin + window.location.pathname;

  return `
    <div class="no-print" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
      <div>
        <h1>بطاقات دخول أولياء الأمور (QR محلي قياسي)</h1>
        <p class="helper-text">تُولَّد رموز QR متوافقة مع معيار ISO/IEC 18004 محلياً داخل المتصفح دون إرسال أي بيانات لطرف ثالث.</p>
      </div>
      <div style="display:flex; gap:10px; align-items:center;">
        ${classSelectorHTML(false)}
        <button class="btn btn-primary" onclick="window.print()">🖨️ طباعة بطاقات الفصل</button>
      </div>
    </div>

    ${ro.length ? `
      <div class="qr-cards-grid">
        ${ro.map(s => {
          const en = getEnr(s.id);
          const qrSvg = generateLocalQRSVG(`${baseUrl}#parent-${en.seat}`, 104);
          return `
            <div class="qr-card-item">
              <div class="qr-card-info">
                <div class="qr-card-school">${escapeHtml(schoolName)} — بوابة «رصد» لولي الأمر</div>
                <div style="font-size:16px; font-weight:800; color:var(--navy);">${escapeHtml(s.name)}</div>
                <div style="font-size:13px; color:var(--text-muted);">${escapeHtml(cls.grade)} — فصل ${escapeHtml(toAr(cls.name))}</div>
                <div class="qr-card-code-box">
                  رقم الجلوس: <strong>${toAr(en.seat)}</strong> &nbsp;|&nbsp; الكود السري: <strong>مُسلَّم لولي الأمر</strong>
                </div>
              </div>
              <div style="text-align:center;">
                ${qrSvg}
                <div style="font-size:10px; color:var(--text-muted);">امسح لفتح البوابة</div>
              </div>
            </div>
          `;
        }).join('')}
      </div>
    ` : '<div class="kpi-card" style="margin-top:16px;">لا يوجد طلاب مسجلون في هذا الفصل بعد.</div>'}
  `;
}

function renderAdminStaff() {
  const isTopAdmin = isProtectedAdmin(U);
  return `
    <div>
      <h1>إدارة المعلمين والمستخدمين</h1>
      <p class="helper-text">إنشاء حسابات عبر Firebase Authentication بدون تخزين أي كلمة مرور في قاعدة البيانات، مع إلزام تغيير كلمة المرور الأولية.</p>
    </div>

    <div class="table-card">
      <table class="rasd-table">
        <thead>
          <tr>
            <th>الاسم الكامل</th>
            <th>اسم الدخول</th>
            <th>الدور الوظيفي</th>
            <th>المادة / الفصول المسندة</th>
            <th>الحالة</th>
            <th>إجراءات الحساب</th>
          </tr>
        </thead>
        <tbody>
          ${(DB.users || []).map(u => {
            const isActive = u.active !== false;
            const assignedClasses = u.role === 'teacher'
              ? (Array.isArray(u.classIds) && u.classIds.length
                  ? u.classIds.map(cid => toAr((getCls(cid) || {}).name || '')).filter(Boolean).join('، ')
                  : 'لا توجد فصول مسندة')
              : '—';
            const subjStr = u.role === 'teacher' ? `(${escapeHtml(getSubj(u.subjId).name)}) — ` : '';
            const email = staffLoginToEmail(u.login);
            const hasExternalEmail = !email.endsWith(`@${STAFF_EMAIL_DOMAIN}`);
            return `
              <tr>
                <td><strong>${escapeHtml(u.name)}</strong></td>
                <td dir="ltr" style="text-align:right; font-family:monospace;">${escapeHtml(u.login)}</td>
                <td>${escapeHtml(ROLE_TITLES[u.role] || u.role)}</td>
                <td style="font-size:15px;">${subjStr}${escapeHtml(assignedClasses)}</td>
                <td>${isActive ? statusBadge('نشط', 'green') : statusBadge('موقوف', 'red')}</td>
                <td style="min-width:250px; vertical-align:middle;">
                  <div style="display:flex; gap:6px; flex-wrap:wrap; align-items:center;">
                  ${isProtectedAdmin(u) ? `
                    <span class="badge badge-blue" title="${escapeHtml(PROTECTED_ADMIN_MSG)}">🔒 أعلى مسؤول — محمي</span>
                  ` : `
                    ${hasExternalEmail ? `<button class="btn btn-secondary btn-sm" onclick="handleResetUserPassword(${u.id})">🔑 إرسال رابط استعادة</button>` : ''}
                    ${isTopAdmin ? `<button class="btn btn-primary btn-sm" onclick="handleResetUserPassword(${u.id})">🔑 كلمة مرور جديدة</button>` : ''}
                    ${u.id !== U.id ? `
                      <button class="btn ${isActive ? 'btn-danger' : 'btn-primary'} btn-sm" onclick="handleToggleUserActive(${u.id})">
                        ${isActive ? 'إيقاف' : 'تفعيل'}
                      </button>
                    ` : ''}
                    ${isTopAdmin && u.id !== U.id ? `<button class="btn btn-danger btn-sm" onclick="handleDeleteStaffUser(${u.id})">🗑 حذف الحساب</button>` : ''}
                  `}
                  </div>
                </td>
              </tr>
            `;
          }).join('')}
        </tbody>
      </table>
    </div>

    <div class="kpi-card" style="margin-top:20px;">
      <h2>إضافة حساب جديد (معلم / وكيل / مدير / مسؤول نظام)</h2>
      <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap:14px; margin-top:10px;">
        <div class="form-group">
          <label>الاسم الكامل للموظف <span class="required-star">*</span></label>
          <input id="u_name" class="form-control" placeholder="مثال: أ. محمد محمود">
        </div>
        <div class="form-group">
          <label>اسم الدخول أو البريد (بدون مسافات) <span class="required-star">*</span></label>
          <input id="u_login" class="form-control" dir="ltr" placeholder="mohamed.mahmoud">
        </div>
        <div class="form-group">
          <label>كلمة المرور الأولية (٨ أحرف فأكثر) <span class="required-star">*</span></label>
          <input id="u_pw" type="password" class="form-control" placeholder="أدخل كلمة مرور قوية">
        </div>
        <div class="form-group">
          <label>الدور الوظيفي <span class="required-star">*</span></label>
          <select id="u_role" class="form-control" onchange="document.getElementById('teacher-assign-box').style.display = this.value === 'teacher' ? 'block' : 'none'">
            <option value="teacher">معلم</option>
            <option value="agent">وكيل المرحلة</option>
            <option value="manager">مدير المدرسة</option>
            <option value="admin">مسؤول النظام</option>
          </select>
        </div>
      </div>

      <div id="teacher-assign-box" style="background:#f4f9fb; padding:14px; border-radius:8px; border:1px solid var(--border); margin-bottom:14px;">
        <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap:14px;">
          <div class="form-group" style="margin-bottom:0;">
            <label>المادة الدراسية التي يدرّسها المعلم:</label>
            <select id="u_subj" class="form-control">
              ${(DB.subj || []).map(s => `<option value="${s.id}">${escapeHtml(s.name)}</option>`).join('')}
            </select>
          </div>
          <div class="form-group" style="margin-bottom:0;">
            <label>الفصول المسندة للمعلم (اختر فصلاً واحداً على الأقل) <span class="required-star">*</span>:</label>
            <div style="display:flex; gap:12px; flex-wrap:wrap; margin-top:8px;">
              ${(DB.classes || []).map(c => `
                <label style="display:inline-flex; align-items:center; gap:6px; cursor:pointer; font-size:15px;">
                  <input type="checkbox" class="u-cls-chk" value="${c.id}" style="width:18px; height:18px;">
                  فصل ${escapeHtml(toAr(c.name))}
                </label>
              `).join('')}
            </div>
          </div>
        </div>
      </div>

      <div class="${state.msg && state.msg[0] === '!' ? 'error-msg' : 'ok-msg'}">${escapeHtml((state.msg || '').replace(/^!/, ''))}</div>
      <button class="btn btn-primary" onclick="handleCreateStaffUser()">إنشاء الحساب في Firebase Auth وحفظه</button>
    </div>

    ${renderPasswordOnceOverlay()}
  `;
}

// عرض كلمة المرور الجديدة مرة واحدة فقط (لا تُخزَّن في القاعدة ولا في التخزين المحلي)
function renderPasswordOnceOverlay() {
  if (!state.pwReveal) return '';
  const r = state.pwReveal;
  return `
    <div style="position:fixed; inset:0; background:rgba(0,0,0,.55); display:flex; align-items:center; justify-content:center; z-index:9999; padding:20px;">
      <div class="kpi-card" style="max-width:540px; width:100%; background:#fff; margin:0;">
        <h2>🔑 كلمة مرور جديدة</h2>
        <p class="helper-text">الحساب: <strong>${escapeHtml(r.name)}</strong> — اسم الدخول: <span dir="ltr" style="font-family:monospace;">${escapeHtml(r.login)}</span></p>
        <div style="font-family:monospace; font-size:24px; direction:ltr; text-align:center; padding:16px; background:#f4f9fb; border:1px dashed #2a7f9e; border-radius:8px; letter-spacing:1px; user-select:all;">${escapeHtml(r.password)}</div>
        <div class="error-msg">تظهر هذه الكلمة الآن فقط، ولا تُحفظ في أي مكان. انسخها وسلّمها لصاحب الحساب قبل إغلاق النافذة.</div>
        <div style="display:flex; gap:10px; margin-top:12px;">
          <button class="btn btn-primary" onclick="copyPasswordOnce()">📋 نسخ كلمة المرور</button>
          <button class="btn btn-secondary" onclick="state.pwReveal=null; renderApp();">إغلاق</button>
        </div>
      </div>
    </div>
  `;
}

function copyPasswordOnce() {
  const r = state.pwReveal;
  if (!r) return;
  const done = () => { state.msg = '✓ تم نسخ كلمة المرور — سلّمها لصاحب الحساب الآن'; renderApp(); };
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(r.password).then(done).catch(() => { state.msg = '!انسخ الكلمة يدوياً من المربع'; renderApp(); });
      return;
    }
  } catch (e) {}
  state.msg = '!انسخ الكلمة يدوياً من المربع';
  renderApp();
}

// كلمة مرور مؤقتة قوية (١٢ حرفاً + ٤ أرقام)
function generateTempPassword() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
  let out = '';
  try {
    const buf = new Uint32Array(12);
    (window.crypto || window.msCrypto).getRandomValues(buf);
    for (let i = 0; i < 12; i++) out += chars[buf[i] % chars.length];
  } catch (e) {
    for (let i = 0; i < 12; i++) out += chars[Math.floor(Math.random() * chars.length)];
  }
  return out + '#' + Math.floor(1000 + Math.random() * 9000);
}

// الملاحظات ٣، ١٧، ١٩، ٢٢: منع إنشاء المعلم بلا فصول، التحقق من قوة كلمة المرور، وحجز السجل قبل Auth
async function handleCreateStaffUser() {
  try {
    assertCanWrite('admin_manage');
    const name = document.getElementById('u_name').value.trim();
    const login = document.getElementById('u_login').value.trim();
    const pw = document.getElementById('u_pw').value.trim();
    const role = document.getElementById('u_role').value;
    state.msg = '';

    if (name.length < 3) { state.msg = '!يرجى كتابة الاسم الكامل للموظف'; renderApp(); return; }
    if (login.length < 4 || login.length > 30 || login.includes(' ')) { state.msg = '!اسم الدخول يجب أن يكون من ٤ إلى ٣٠ حرفاً بدون مسافات'; renderApp(); return; }
    if (DB.users.some(u => u.login.toLowerCase() === login.toLowerCase())) { state.msg = '!اسم الدخول مستخدم بالفعل — اختر اسماً آخر'; renderApp(); return; }

    const weakErr = validateNewPasswordStrength(pw);
    if (weakErr) { state.msg = '!' + weakErr; renderApp(); return; }

    let checkedClasses = [];
    if (role === 'teacher') {
      checkedClasses = Array.from(document.querySelectorAll('.u-cls-chk:checked')).map(el => Number(el.value));
      if (checkedClasses.length === 0) {
        state.msg = '!يجب اختيار فصل دراسي واحد على الأقل للمعلم';
        renderApp();
        return;
      }
    }

    const userId = await allocateCloudSeq(1);
    const newUser = {
      id: userId,
      name,
      login,
      role,
      active: true,
      mustChangePw: true,
      pendingAuth: true
    };
    if (role === 'teacher') {
      newUser.subjId = Number(document.getElementById('u_subj').value);
      newUser.classIds = checkedClasses;
    }

    // 1. حجز السجل في قاعدة البيانات أولاً قبل استدعاء Firebase Auth (الملاحظة ١٩)
    DB.users.push(newUser);
    queuePatchWrite({ [`users/${userId}`]: newUser }, true);

    try {
      const authUid = await firebaseCreateStaffAuthAccount(login, pw);
      newUser.authUid = authUid;
      newUser.authEmail = staffLoginToEmail(login);
      delete newUser.pendingAuth;
      const staffEntry = { id: login, role };
      if (role === 'teacher') { staffEntry.subjId = Number(newUser.subjId || 1); staffEntry.classIds = classIdsMap(checkedClasses); }
      const auditPatch = buildAuditPatch('المستخدمون', 'إضافة ' + ROLE_TITLES[role], '—', name + ' (' + login + ')');
      state.msg = 'تم إنشاء حساب (' + name + ') في Firebase Auth بنجاح (سيُطلب منه تغيير كلمة المرور عند أول دخول)';
      queuePatchWrite({ [`users/${userId}`]: newUser, [`staffIndex/${authUid}`]: staffEntry, ...auditPatch }, true);
    } catch (authErr) {
      if (authErr.message === 'EMAIL_EXISTS') {
        // اسم الدخول موجود في Auth (حساب قديم محذوف أو معلق) — نُنشئ هوية نسخة ونربطها
        let linked = null;
        for (let rev = 1; rev <= 3 && !linked; rev++) {
          const altEmail = `${login.toLowerCase()}.r${rev}@${STAFF_EMAIL_DOMAIN}`;
          try {
            const altUid = await firebaseCreateStaffAuthAccount(altEmail, pw);
            linked = { uid: altUid, email: altEmail, rev };
          } catch (e2) { if (e2.message !== 'EMAIL_EXISTS') throw e2; }
        }
        if (linked) {
          newUser.authUid = linked.uid;
          newUser.authEmail = linked.email;
          newUser.authRev = linked.rev;
          delete newUser.pendingAuth;
          const staffEntry2 = { id: login, role };
          if (role === 'teacher') { staffEntry2.subjId = Number(newUser.subjId || 1); staffEntry2.classIds = classIdsMap(checkedClasses); }
          const auditPatch2 = buildAuditPatch('المستخدمون', 'إضافة ' + ROLE_TITLES[role], '—', name + ' (' + login + ')');
          state.msg = 'تم إنشاء الحساب (' + name + ') بربط هوية جديدة في Firebase Auth';
          queuePatchWrite({
            [`users/${userId}`]: newUser,
            [`loginAuth/${staffLoginKey(login)}`]: linked.email,
            [`staffIndex/${linked.uid}`]: staffEntry2,
            ...auditPatch2
          }, true);
        } else {
          state.msg = '!البريد/اسم الدخول موجود مسبقاً في Firebase Auth. تم حفظ السجل بحالة معلقة ويمكنك ربطه أو حذف السجل.';
        }
      } else {
        // التراجع عن السجل المحجوز عند فشل إنشاء الحساب
        DB.users = DB.users.filter(u => u.id !== userId);
        queuePatchWrite({ [`users/${userId}`]: null }, true);
        state.msg = '!' + (authErr.message || 'تعذر إنشاء الحساب في Firebase Auth');
      }
    }
    renderApp();
  } catch (err) {
    state.msg = '!' + (err.message || 'تعذر إنشاء الحساب');
    renderApp();
  }
}

async function handleResetUserPassword(uid) {
  try {
    assertCanWrite('admin_manage');
    const u = DB.users.find(x => x.id == uid);
    if (!u) return;
    if (isProtectedAdmin(u)) { state.msg = '!' + PROTECTED_ADMIN_MSG; renderApp(); return; }
    const email = staffLoginToEmail(u.login);

    // حساب ببريد خارجي: يبقى خيار إرسال رابط الاستعادة
    if (!email.endsWith(`@${STAFF_EMAIL_DOMAIN}`)) {
      const sent = await firebaseSendPasswordReset(email);
      if (sent) {
        state.msg = `✓ تم إرسال رابط إعادة تعيين كلمة المرور إلى البريد الإلكتروني للمستخدم: ${u.name}`;
        const auditPatch = buildAuditPatch('المستخدمون', 'إرسال رابط استعادة كلمة المرور', u.login, 'تم الإرسال');
        queuePatchWrite(auditPatch, true);
        renderApp();
        return;
      }
      state.msg = '!تعذر إرسال رابط الاستعادة لهذا البريد';
      renderApp();
      return;
    }

    // الحسابات الداخلية: إعادة تعيين بكلمة مرور مؤقتة — مقصورة على أعلى مسؤول النظام
    if (!isProtectedAdmin(U)) {
      state.msg = '!إعادة تعيين كلمة المرور مقصورة على أعلى مسؤول النظام';
      renderApp();
      return;
    }
    if (!confirm(`إعادة تعيين كلمة المرور للحساب: ${u.name} (${u.login})؟\nستظهر كلمة المرور الجديدة مرة واحدة فقط.`)) return;

    state.msg = 'جارٍ إنشاء كلمة مرور جديدة...';
    renderApp();

    const tempPw = generateTempPassword();
    let rev = Number(u.authRev || 0) + 1;
    let created = null;
    for (let attempt = 0; attempt < 3 && !created; attempt++) {
      const altEmail = `${String(u.login).toLowerCase()}.r${rev}@${STAFF_EMAIL_DOMAIN}`;
      try {
        const newUid = await firebaseCreateStaffAuthAccount(altEmail, tempPw);
        created = { uid: newUid, email: altEmail, rev };
      } catch (e) {
        if (e.message === 'EMAIL_EXISTS') { rev++; continue; }
        throw e;
      }
    }
    if (!created) throw new Error('تعذر إنشاء هوية جديدة للحساب — حاول مرة أخرى');

    const oldUid = u.authUid || null;
    u.authUid = created.uid;
    u.authEmail = created.email;
    u.authRev = created.rev;
    u.mustChangePw = true;

    const staffEntry = { id: u.login, role: u.role };
    if (u.role === 'teacher') {
      staffEntry.subjId = Number(u.subjId || 1);
      staffEntry.classIds = classIdsMap(u.classIds);
    }
    const patch = {
      [`users/${u.id}/authUid`]: created.uid,
      [`users/${u.id}/authEmail`]: created.email,
      [`users/${u.id}/authRev`]: created.rev,
      [`users/${u.id}/mustChangePw`]: true,
      [`loginAuth/${staffLoginKey(u.login)}`]: created.email,
      [`staffIndex/${created.uid}`]: staffEntry,
      ...buildAuditPatch('المستخدمون', 'إعادة تعيين كلمة المرور', u.login, 'تم')
    };
    if (oldUid && oldUid !== created.uid) patch[`staffIndex/${oldUid}`] = null;
    queuePatchWrite(patch, true);

    state.pwReveal = { login: u.login, name: u.name, password: tempPw };
    state.msg = '✓ تم إنشاء كلمة مرور جديدة — انسخها الآن، لن تظهر مرة أخرى';
    renderApp();
  } catch (err) {
    state.msg = '!' + (err.message || 'تعذر إعادة تعيين كلمة المرور');
    renderApp();
  }
}

// حذف حساب مستخدم — لأعلى مسؤول النظام فقط، ولا يشمل حسابه هو
function handleDeleteStaffUser(uid) {
  try {
    assertCanWrite('admin_manage');
    const u = DB.users.find(x => x.id == uid);
    if (!u) return;
    if (!isProtectedAdmin(U)) { state.msg = '!حذف الحسابات مقصور على أعلى مسؤول النظام'; renderApp(); return; }
    if (isProtectedAdmin(u)) { state.msg = '!' + PROTECTED_ADMIN_MSG; renderApp(); return; }
    if (String(u.id) === String(U.id)) { state.msg = '!لا يمكنك حذف حسابك الحالي'; renderApp(); return; }

    const typed = prompt(`حذف نهائي للحساب: ${u.name} (${u.login}).\nاكتب اسم الدخول للتأكيد:`);
    if (typed === null) return;
    if (String(typed).trim().toLowerCase() !== String(u.login).trim().toLowerCase()) {
      state.msg = '!اسم الدخول غير مطابق — لم يتم حذف الحساب';
      renderApp();
      return;
    }

    const patch = {
      [`users/${u.id}`]: null,
      [`loginAuth/${staffLoginKey(u.login)}`]: null,
      ...buildAuditPatch('المستخدمون', 'حذف حساب مستخدم', u.login, 'محذوف')
    };
    if (u.authUid) patch[`staffIndex/${u.authUid}`] = null;

    DB.users = DB.users.filter(x => String(x.id) !== String(u.id));
    queuePatchWrite(patch, true);
    state.msg = `✓ تم حذف حساب: ${u.name} — لن يستطيع الدخول إلى النظام`;
    renderApp();
  } catch (err) {
    state.msg = '!' + (err.message || 'تعذر حذف الحساب');
    renderApp();
  }
}


// الملاحظة ٣: تفعيل/إيقاف المستخدم بمفتاح السجل users/<uid>/active
function handleToggleUserActive(uid) {
  try {
    assertCanWrite('admin_manage');
    const u = DB.users.find(x => x.id == uid);
    if (!u) return;
    if (isProtectedAdmin(u)) { state.msg = '!' + PROTECTED_ADMIN_MSG; renderApp(); return; }
    const nextState = u.active === false ? true : false;
    u.active = nextState;
    const auditPatch = buildAuditPatch('المستخدمون', u.name, nextState ? 'موقوف' : 'نشط', nextState ? 'نشط' : 'موقوف');
    state.msg = `تم ${nextState ? 'تفعيل' : 'إيقاف'} حساب: ${u.name}`;
    queuePatchWrite({ [`users/${u.id}/active`]: nextState, ...auditPatch }, true);
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

function renderAdminSchoolSettings() {
  return `
    <div>
      <h1>إعدادات المدرسة والفصول والمواد</h1>
      <p class="helper-text">تخصيص اسم المدرسة، وإضافة الفصول الدراسية الحقيقية والمواد الدراسية.</p>
    </div>

    <div class="kpi-card">
      <h2>هوية المدرسة والعام الدراسي</h2>
      <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap:14px; margin-top:10px;">
        <div class="form-group">
          <label>اسم المدرسة الرسمي</label>
          <input id="sch_name" class="form-control" value="${escapeHtml(DB.set.schoolName || 'مدرسة النور الإعدادية')}">
        </div>
        <div class="form-group">
          <label>العام الدراسي</label>
          <input id="sch_year" class="form-control" value="${escapeHtml(DB.set.academicYear || '٢٠٢٦ / ٢٠٢٧')}">
        </div>
      </div>
      <button class="btn btn-primary" onclick="handleSaveSchoolIdentity()">حفظ بيانات المدرسة</button>
      <div class="ok-msg">${escapeHtml(state.msg || '')}</div>
    </div>

    <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap:16px; margin-top:16px;">
      <div class="kpi-card">
        <h2>الفصول الدراسية (${toAr((DB.classes || []).length)})</h2>
        <div class="table-card">
          <table class="rasd-table">
            <thead><tr><th>الفصل</th><th>الصف الدراسي</th><th>الطلاب</th><th>حذف</th></tr></thead>
            <tbody>
              ${(DB.classes || []).map(c => {
                const blockers = classDeleteBlockers(c.id);
                return `
                <tr>
                  <td><strong>فصل ${escapeHtml(toAr(c.name))}</strong></td>
                  <td>${escapeHtml(c.grade)}</td>
                  <td>${toAr(roster(c.id).length)}</td>
                  <td style="font-size:15px; text-align:center;">
                    ${blockers.length
                      ? `<span style="cursor:help;" title="${escapeHtml(blockers.join(' — '))}">🔒</span>`
                      : `<button class="btn btn-danger btn-sm" onclick="handleDeleteClass(${c.id})">🗑️ حذف</button>`}
                  </td>
                </tr>`;
              }).join('')}
            </tbody>
          </table>
        </div>
        <div style="display:flex; gap:8px; margin-top:12px; flex-wrap:wrap;">
          <input id="new_cls_name" class="form-control" style="width:120px;" placeholder="مثال: 1/1">
          <input id="new_cls_grade" class="form-control" style="flex:1; min-width:160px;" value="الصف الأول الإعدادي">
          <button class="btn btn-secondary" onclick="handleAddClass()">+ إضافة فصل</button>
        </div>
        <p class="helper-text" style="margin-top:8px;">🔒 = لا يُحذف إلا فصل بلا طلاب (نشطين أو مؤرشفين) وبلا معلمين مسندين وبلا أيام رصد مغلقة. مرّر المؤشر على العلامة لمعرفة السبب.</p>
      </div>

      <div class="kpi-card">
        <h2>المواد الدراسية (${toAr((DB.subj || []).length)})</h2>
        <div class="table-card">
          <table class="rasd-table">
            <thead><tr><th>م</th><th>اسم المادة</th></tr></thead>
            <tbody>
              ${(DB.subj || []).map((s, idx) => `
                <tr>
                  <td>${toAr(idx + 1)}</td>
                  <td><strong>${escapeHtml(s.name)}</strong></td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
        <div style="display:flex; gap:8px; margin-top:12px;">
          <input id="new_subj_name" class="form-control" placeholder="اسم المادة (مثل: اللغة الإنجليزية)">
          <button class="btn btn-secondary" onclick="handleAddSubject()">+ إضافة مادة</button>
        </div>
      </div>
    </div>
  `;
}

function handleSaveSchoolIdentity() {
  try {
    assertCanWrite('admin_manage');
    const name = document.getElementById('sch_name').value.trim();
    const year = document.getElementById('sch_year').value.trim();
    if (!name) return;
    const auditPatch = buildAuditPatch('إعدادات المدرسة', 'اسم المدرسة', DB.set.schoolName, name);
    DB.set.schoolName = name;
    DB.set.academicYear = year;
    const patch = {
      'set/schoolName': name,
      'set/academicYear': year,
      ...auditPatch
    };
    DB.tpl.forEach(t => {
      t.head = name + ' — ' + (t.type === 'g' ? 'إدارة غياب الطلاب ودرجاتهم «رصد»' : 'سجل رصد الغياب');
      patch[`tpl/${t.id}/head`] = t.head;
    });
    const schoolTitleEl = document.getElementById('sidebar-school-title');
    if (schoolTitleEl) schoolTitleEl.textContent = name;
    state.msg = 'تم تحديث اسم المدرسة وترويسات التقارير في السحابة';
    queuePatchWrite(patch, true);
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

function handleAddClass() {
  try {
    assertCanWrite('admin_manage');
    const name = document.getElementById('new_cls_name').value.trim();
    const grade = document.getElementById('new_cls_grade').value.trim();
    if (!name) return;
    if (DB.classes.some(c => c.name === name)) {
      alert('هذا الفصل موجود بالفعل');
      return;
    }
    const newId = DB.classes.reduce((m, c) => Math.max(m, c.id), 0) + 1;
    const clsObj = { id: newId, name, grade: grade || 'الصف الإعدادي', coord: '' };
    DB.classes.push(clsObj);
    const auditPatch = buildAuditPatch('الفصول', 'إضافة فصل', '—', name);
    state.msg = 'تمت إضافة فصل: ' + name;
    queuePatchWrite({ [`classes/${newId}`]: clsObj, ...auditPatch }, true);
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

// أسباب منع حذف فصل: لا يُحذف إلا فصل فارغ من الطلاب والمواد وإسناد المعلمين
function classDeleteBlockers(cid) {
  const blockers = [];
  if ((DB.classes || []).length <= 1) blockers.push('الفصل الأخير لا يُحذف');
  const enrs = (DB.enr || []).filter(e => e.cid == cid);
  if (enrs.length) blockers.push('فيه ' + toAr(enrs.length) + ' طالب');
  const teachers = (DB.users || []).filter(u => u.role === 'teacher' && Array.isArray(u.classIds) && u.classIds.map(Number).includes(Number(cid)));
  if (teachers.length) blockers.push('مسند لـ' + toAr(teachers.length) + ' معلم');
  const closedCount = Object.keys(DB.closed || {}).filter(k => k.split('_')[0] === String(cid) && DB.closed[k]).length;
  if (closedCount) blockers.push('فيه ' + toAr(closedCount) + ' يوم مغلق');
  return blockers;
}

function handleDeleteClass(cid) {
  try {
    assertCanWrite('admin_manage');
    const c = getCls(cid);
    if (!c) return;
    const blockers = classDeleteBlockers(cid);
    if (blockers.length) {
      state.msg = '!لا يمكن حذف الفصل: ' + blockers.join(' — ');
      renderApp();
      return;
    }
    const typed = prompt(
      'حذف الفصل: ' + c.grade + ' — فصل ' + c.name +
      '\n\nسيُحذف الفصل نهائيًا، ولا يمكن التراجع.\nللتأكيد اكتب اسم الفصل كما هو تمامًا:'
    );
    if (typed === null) return;
    if (typed.trim() !== String(c.name).trim()) {
      state.msg = '!لم يتم الحذف — الاسم المكتوب لا يطابق اسم الفصل';
      renderApp();
      return;
    }
    const auditPatch = buildAuditPatch('الفصول', 'حذف فصل', c.grade + ' — فصل ' + c.name, 'محذوف نهائيًا');
    DB.classes = (DB.classes || []).filter(x => x.id != cid);
    if (state.cid == cid && DB.classes.length) state.cid = DB.classes[0].id;
    state.msg = '✓ تم حذف فصل (' + c.name + ') نهائيًا';
    queuePatchWrite({ ['classes/' + cid]: null, ...auditPatch }, true);
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

function handleAddSubject() {
  try {
    assertCanWrite('admin_manage');
    const name = document.getElementById('new_subj_name').value.trim();
    if (!name) return;
    DB.subj = DB.subj || [];
    if (DB.subj.some(s => s.name === name)) {
      alert('هذه المادة مضافة بالفعل');
      return;
    }
    const newId = DB.subj.reduce((m, s) => Math.max(m, s.id), 0) + 1;
    const subjObj = { id: newId, name };
    DB.subj.push(subjObj);
    const auditPatch = buildAuditPatch('المواد', 'إضافة مادة', '—', name);
    state.msg = 'تمت إضافة مادة: ' + name;
    queuePatchWrite({ [`subj/${newId}`]: subjObj, ...auditPatch }, true);
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

function renderAdminAudit() {
  const allAudit = (DB.audit || []).filter(Boolean).slice().sort((a, b) => Number(b.t) - Number(a.t));
  const batches = (DB.auditArchives || []).filter(Boolean).slice().sort((a, b) => Number(b.from || 0) - Number(a.from || 0));
  const archivedIdSet = new Set();
  batches.forEach(b => (b.ids || []).forEach(x => archivedIdSet.add(String(x))));
  const archivedInAudit = allAudit.filter(a => archivedIdSet.has(auditEntryKey(a))).length;
  const plan = auditArchivePlan();
  const activeBatch = state.auditBatch ? batches.find(b => b.id === state.auditBatch) : null;
  const shown = (activeBatch && Array.isArray(activeBatch.ids))
    ? allAudit.filter(a => activeBatch.ids.indexOf(auditEntryKey(a)) > -1)
    : allAudit;
  const startIdx = (state.auditPage - 1) * state.pageSize;
  const pagedAudit = shown.slice(startIdx, startIdx + state.pageSize);

  return `
    <h1>سجل العمليات (Audit Log)</h1>
    <p class="helper-text">آخر ${toAr(MAX_AUDIT_ENTRIES)} عملية تظهر مباشرة، والأقدم يُجمَّع في دفعة أرشيف واحدة عند كل تشغيل.
    الأرشفة تنظيم للعرض فقط — لا تُحذف ولا تُعدَّل أي عملية، وكل عملية تبقى محفوظة مرة واحدة.</p>
    <div class="kpi-card audit-summary" style="display:flex; gap:18px; flex-wrap:wrap; align-items:center; justify-content:space-between;">
      <div class="audit-stats" style="display:flex; gap:18px; flex-wrap:wrap;">
        <div><div class="field-label">إجمالي العمليات</div><strong style="font-size:20px;">${toAr(allAudit.length)}</strong></div>
        <div><div class="field-label">عمليات مؤرشفة</div><strong style="font-size:20px;">${toAr(archivedInAudit)}</strong></div>
        <div><div class="field-label">عدد الدفعات</div><strong style="font-size:20px;">${toAr(batches.length)}</strong></div>
        <div><div class="field-label">مؤهلة الآن</div><strong style="font-size:20px;">${toAr(plan.fresh.length)}</strong></div>
      </div>
      <div class="audit-actions" style="display:flex; gap:8px; flex-wrap:wrap;">
        <button class="btn btn-primary" onclick="runAuditArchive()" ${plan.fresh.length ? '' : 'disabled'}>🗂️ أرشفة الآن</button>
        ${activeBatch ? `<button class="btn btn-secondary" onclick="state.auditBatch=null; state.auditPage=1; renderApp()">عرض كل العمليات</button>` : ''}
      </div>
    </div>
    <div class="table-card">
      <h2 style="margin-bottom:10px;">دفعات الأرشيف</h2>
      ${batches.length ? `
      <table class="rasd-table">
        <thead>
          <tr>
            <th>الدفعة</th>
            <th>تاريخ الأرشفة</th>
            <th>عدد العمليات</th>
            <th>من</th>
            <th>إلى</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          ${batches.map(b => {
            const hasIds = Array.isArray(b.ids);
            const fromD = b.from ? new Date(Number(b.from)) : null;
            const toD = b.to ? new Date(Number(b.to)) : null;
            return `
              <tr>
                <td style="font-size:13px;">${escapeHtml(String(b.id || '—'))}${hasIds ? '' : ' <span class="badge badge-blue">مدى قديم</span>'}</td>
                <td>${escapeHtml(formatDateAr(b.archivedAt || ''))}</td>
                <td><strong>${toAr(hasIds ? b.ids.length : (b.count || 0))}</strong></td>
                <td style="font-size:14px;">${fromD ? toAr(ymd(fromD)) + ' ' + toAr(getCairoTimeHHMM(fromD)) : '—'}</td>
                <td style="font-size:14px;">${toD ? toAr(ymd(toD)) + ' ' + toAr(getCairoTimeHHMM(toD)) : '—'}</td>
                <td>${hasIds ? `<button class="btn btn-secondary btn-sm" onclick="state.auditBatch='${escapeHtml(String(b.id))}'; state.auditPage=1; renderApp()">عرض</button>` : '<span class="helper-text">لا يحفظ معرّفات</span>'}</td>
              </tr>`;
          }).join('')}
        </tbody>
      </table>` : '<p class="helper-text">لا توجد دفعات أرشيف بعد.</p>'}
    </div>
    ${activeBatch ? `<p class="helper-text">تعرض الآن عمليات الدفعة: <strong>${escapeHtml(String(activeBatch.id))}</strong> (${toAr(shown.length)} عملية)</p>` : ''}
    <div class="table-card">
      <table class="rasd-table">
        <thead>
          <tr>
            <th>الوقت</th>
            <th>المستخدم</th>
            <th>الجدول</th>
            <th>الحقل</th>
            <th>القيمة القديمة</th>
            <th>القيمة الجديدة</th>
          </tr>
        </thead>
        <tbody>
          ${pagedAudit.map(a => {
            const d = new Date(a.t);
            return `
              <tr>
                <td style="font-size:15px;">${toAr(ymd(d))} ${toAr(getCairoTimeHHMM(d))}</td>
                <td><strong>${escapeHtml(a.u)}</strong></td>
                <td>${escapeHtml(a.tb)}</td>
                <td>${escapeHtml(a.f)}</td>
                <td>${escapeHtml(a.o)}</td>
                <td style="color:var(--teal-dark); font-weight:700;">${escapeHtml(a.n)}</td>
              </tr>
            `;
          }).join('')}
        </tbody>
      </table>
      ${renderPaginationControls(shown.length, state.auditPage, state.pageSize, 'auditPage')}
    </div>
  `;
}

// التنبيه الدوري بأخذ النسخة الاحتياطية (المتطلب و١١): كل ٣٠ يوماً
const BACKUP_REMIND_DAYS = 30;
function backupDueInfo() {
  const last = (DB.set && DB.set.lastBackupAt) || '';
  const today = getToday();
  if (!last) return { due: true, last: '', days: null };
  const days = Math.floor((new Date(today + 'T00:00:00+02:00') - new Date(last + 'T00:00:00+02:00')) / 86400000);
  return { due: days >= BACKUP_REMIND_DAYS, last, days };
}

// الترحيل السنوي وأرشفة الأعوام + النسخ الاحتياطي + تهيئة البيانات الصريحة
function renderAdminBackup() {
  const archives = (DB.archives || []).filter(ar => ar && ar.year);
  const bd = backupDueInfo();
  return `
    <div class="kpi-card" style="border-inline-start-color:${bd.due ? 'var(--red)' : 'var(--green)'};">
      <h2 style="margin-top:0;">${bd.due ? '🔔 تنبيه دوري: حان موعد النسخة الاحتياطية' : '✅ النسخة الاحتياطية محدثة'}</h2>
      <p class="helper-text" style="margin:0;">
        ${bd.last
          ? `آخر نسخة احتياطية: <strong>${formatDateAr(bd.last)}</strong> (منذ ${toAr(bd.days)} يوماً). النظام يذكّر بأخذ النسخة كل ${toAr(BACKUP_REMIND_DAYS)} يوماً.`
          : 'لم تُؤخذ نسخة احتياطية بعد على هذا النظام. يُنصح بأخذ نسخة الآن.'}
      </p>
    </div>

    <h1>الترحيل السنوي والأرشفة والنسخ الاحتياطي</h1>
    <p class="helper-text">إدارة دورة حياة البيانات عبر الأعوام الدراسية المتتالية وحفظ النسخ الاحتياطية.</p>

    <div class="kpi-card">
      <h2>١. تصدير واستعادة ملف النسخة الاحتياطية (JSON)</h2>
      <div style="display:flex; gap:12px; flex-wrap:wrap; margin-top:12px;">
        <button class="btn btn-primary" onclick="downloadJSONBackup()">⬇️ تنزيل نسخة احتياطية (JSON)</button>
        <label class="btn btn-secondary" style="cursor:pointer;">
          ⬆️ استعادة من ملف JSON
          <input type="file" accept=".json" style="display:none;" onchange="uploadJSONBackup(event)">
        </label>
      </div>
    </div>

    <div class="hidden-feature kpi-card" style="border-inline-start-color:var(--teal-dark); margin-top:16px;">
      <h2>٢. إغلاق العام الدراسي وترحيل الطلاب لعام جديد</h2>
      <p class="helper-text" style="margin-bottom:12px;">
        يحفظ ملخص العام الحالي (${escapeHtml(DB.set.academicYear || '٢٠٢٦ / ٢٠٢٧')}) في الأرشيف، ويصفر سجل الغياب والدرجات لبدء العام الجديد مع الإبقاء على كافة الطلاب وأكواد أولياء أمورهم.
      </p>
      <div style="display:flex; gap:10px; flex-wrap:wrap; align-items:center;">
        <input id="next_year_label" class="form-control" style="width:220px;" value="٢٠٢٧ / ٢٠٢٨" placeholder="العام الدراسي الجديد">
        <button class="btn btn-secondary" onclick="handlePromoteAcademicYear()">🎓 أرشفة العام وترحيل الطلاب</button>
      </div>
      ${archives.length ? `
        <div style="margin-top:12px; font-size:14px;">
          <strong>الأعوام المؤرشفة سابقاً:</strong>
          ${archives.map(ar => `<span class="badge badge-blue" style="margin-inline-start:6px;">${escapeHtml(ar.year)} (${toAr(ar.studentsCount)} طالب)</span>`).join('')}
        </div>
      ` : ''}
    </div>

    <div class="hidden-feature kpi-card" style="border-inline-start-color: var(--red); margin-top:16px;">
      <h2>٣. إدارة التهيئة وتفريغ البيانات</h2>
      <p class="helper-text" style="margin-bottom:12px;">
        التهيئة بالبيانات التجريبية لا تتم تلقائياً أبداً؛ لا تُنفَّذ إلا بطلب صريح من مسؤول النظام هنا.
      </p>
      <div style="display:flex; gap:12px; flex-wrap:wrap;">
        <button class="btn btn-danger" onclick="startCleanSchoolMode()">🧹 تفريغ البيانات التجريبية والبدء الفعلي</button>
        <button class="btn btn-secondary" onclick="resetCloudSeed()">🔄 تهيئة السحابة ببيانات تجريبية (يدوي)</button>
      </div>
      <div class="${state.msg && state.msg[0] === '!' ? 'error-msg' : 'ok-msg'}" style="margin-top:12px;">${escapeHtml((state.msg || '').replace(/^!/, ''))}</div>
    </div>
  `;
}

function handlePromoteAcademicYear() {
  try {
    assertCanWrite('admin_manage');
    const today = getToday();
    const nextYear = document.getElementById('next_year_label').value.trim();
    if (!nextYear) return;
    if (!confirm(`سيتم أرشفة سجلات العام (${DB.set.academicYear}) وتصفير الغياب والدرجات لبدء العام (${nextYear}) مع الإبقاء على الطلاب وأكوادهم. هل تريد المتابعة؟`)) return;

    DB.archives = DB.archives || [];
    DB.archives.push({
      year: DB.set.academicYear || '٢٠٢٦ / ٢٠٢٧',
      archivedAt: today,
      studentsCount: DB.students.filter(s => s.st === 'نشط').length,
      recordsCount: DB.rec.length
    });

    DB.rec = [];
    DB.periodRec = [];
    DB.excuseReqs = [];
    DB.ass = [];
    DB.closed = {};
    DB.set.academicYear = nextYear;
    DB.set.termStart = today;
    const auditPatch = buildAuditPatch('الترحيل السنوي', 'بدء عام دراسي جديد', '—', nextYear);
    state.msg = `تمت أرشفة العام السابق وبدء العام الدراسي (${nextYear}) بنجاح!`;
    queuePatchWrite({
      archives: DB.archives,
      rec: {},
      periodRec: {},
      excuseReqs: {},
      ass: {},
      closed: {},
      'set/academicYear': nextYear,
      'set/termStart': today,
      ...auditPatch
    }, true);
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

function downloadJSONBackup() {
  const today = getToday();
  const blob = new Blob([JSON.stringify(DB, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `rasd-cloud-backup-${today}.json`;
  a.click();
  const auditPatch = buildAuditPatch('النسخ الاحتياطي', 'تصدير ملف JSON', '—', a.download);
  DB.set.lastBackupAt = today;
  queuePatchWrite({ 'set/lastBackupAt': today, ...auditPatch });
}

function uploadJSONBackup(e) {
  const file = e.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = ev => {
    try {
      assertCanWrite('admin_manage');
      const parsed = JSON.parse(ev.target.result);
      if (!parsed.students || !parsed.rec || !parsed.users) throw new Error('بنية الملف غير صالحة');
      const normalized = normalizeCloudDB(parsed);
      DB = normalized;
      const auditPatch = buildAuditPatch('النسخ الاحتياطي', 'استعادة من ملف JSON', '—', file.name);
      queuePatchWrite({ ...serializeFullDBForCloud(DB), ...auditPatch }, true);
      state.msg = 'تمت استعادة النسخة الاحتياطية ومزامنتها مع السحابة بنجاح!';
      renderApp();
    } catch (err) {
      state.msg = '!ملف النسخة الاحتياطية غير صالح';
      renderApp();
    }
  };
  reader.readAsText(file);
}

async function startCleanSchoolMode() {
  try {
    assertCanWrite('admin_manage');
    if (!confirm('سيتم مسح جميع الطلاب والغيابات والدرجات التجريبية والبدء بمدرسة نظيفة تماماً لإدخال بياناتك الحقيقية. هل أنت متأكد؟')) return;
    const keptUsers = DB.users;
    const keptClasses = DB.classes;
    const keptSubj = DB.subj;
    const schoolName = DB.set.schoolName;
    const academicYear = DB.set.academicYear;

    DB = generateCleanSchoolDatabase(schoolName, academicYear);
    DB.users = keptUsers;
    DB.classes = keptClasses;
    DB.subj = keptSubj;
    queuePatchWrite(serializeFullDBForCloud(DB), true);
    state.msg = 'تم تفريغ البيانات التجريبية بنجاح! يمكنك الآن إضافة المدرسين والطلاب الحقيقيين.';
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

async function resetCloudSeed() {
  try {
    assertCanWrite('admin_manage');
    if (!confirm('هل أنت متأكد من تهيئة قاعدة البيانات السحابية بالبيانات التجريبية؟')) return;
    const keptUsers = DB.users && DB.users.length ? DB.users : null;
    DB = await generateSeedDatabase();
    if (keptUsers) DB.users = keptUsers;
    queuePatchWrite(serializeFullDBForCloud(DB), true);
    state.msg = 'تمت تهيئة السحابة بالبيانات التجريبية بنجاح';
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

// =========================================================================
// 7. بوابة ولي الأمر
// =========================================================================
// بوابة ولي الأمر: عرض فقط (ملف التصميم: ولي الأمر لا يُدخل شيئًا)
function renderParentView() {
  const today = getToday();
  const s = getStu(P.sid);
  const allSubj = calcStudentAllSubjects(s.id);
  const e = getEnr(s.id);
  const a = absCount(s.id);
  const ls = (DB.rec || []).filter(r => r.sid == s.id && r.st !== 'حاضر').sort((x, y) => y.date.localeCompare(x.date)).slice(0, 8);

  return `
    <div style="max-width:820px; margin:auto;">
      <div class="kpi-card" style="background:var(--navy); color:#fff; border:none;">
        <h1 style="color:#fff;">${escapeHtml(s.name)}</h1>
        <p style="color:#cfe0e6;">${escapeHtml(getCls(e.cid).grade)} — فصل ${escapeHtml(toAr(getCls(e.cid).name))} — رقم الجلوس: <strong>${toAr(e.seat)}</strong></p>
      </div>

      <div class="kpi-grid">
        <div class="kpi-card">
          <div class="field-label">أيام الغياب</div>
          <div class="kpi-value">${toAr(a)} من ${toAr(termDays())}</div>
          <div class="helper-text">نسبة الغياب: <strong>٪${fmtDec(absPct(s.id))}</strong>${excusedDays(s.id) ? ` — وللعلم: ${toAr(excusedDays(s.id))} يوماً بعذر مستثناة من النسبة` : ''}</div>
        </div>
        <div class="kpi-card" style="border-inline-start-color: var(--green);">
          <div class="field-label">النسبة العامة (جميع المواد)</div>
          <div class="kpi-value">٪${fmtDec(allSubj.pct)}</div>
          <div class="helper-text">التقدير العام: <strong>${escapeHtml(allSubj.g)}</strong></div>
        </div>
      </div>

      ${alertsForStudent(s.id).length ? `
        <div class="kpi-card" style="border-inline-start-color:var(--red); background:#fff8f7;">
          <h2 style="color:var(--red); margin-top:0;">🔔 إشعار تجاوز حد الغياب</h2>
          <p style="margin:6px 0;">
            نحيط سيادتكم علماً بأن غياب الطالب بلغ <strong>${toAr(alertsForStudent(s.id)[0].abs)}</strong> يوماً
            بنسبة <strong>٪${fmtDec(alertsForStudent(s.id)[0].pct)}</strong>، وهي تتجاوز الحد المقرر
            (<strong>٪${toAr(alertsForStudent(s.id)[0].limit)}</strong>).
          </p>
          <p class="helper-text" style="margin:0;">تاريخ الإشعار: ${formatDateAr(alertsForStudent(s.id)[0].date)} — صادر من إدارة المدرسة تلقائياً عبر نظام «رصد».</p>
        </div>
      ` : ''}

      <h2>كشف الدرجات التفصيلي حسب المادة</h2>
      <div class="table-card">
        <table class="rasd-table">
          <thead><tr><th>المادة الدراسية</th><th>المعدل المرصود (١٠٠)</th><th>التقدير / حالة الرصد</th></tr></thead>
          <tbody>
            ${allSubj.perSubj.map(sub => `
              <tr>
                <td><strong>${escapeHtml(sub.subjName)}</strong></td>
                <td><strong>${fmtDec(sub.tot)}</strong></td>
                <td>${sub.incomplete ? statusBadge(sub.g, 'amber') : escapeHtml(sub.g)}</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>

      <h2 style="margin-top:20px;">آخر الغيابات والتأخر</h2>
      <div class="table-card">
        <table class="rasd-table">
          <thead><tr><th>التاريخ</th><th>الحالة</th><th>السبب</th></tr></thead>
          <tbody>
            ${ls.map(r => `
              <tr>
                <td>${formatDateAr(r.date)}</td>
                <td>${statusBadge(r.st, STATUS_BADGE[r.st])}</td>
                <td>${escapeHtml(r.reason || '—')}</td>
              </tr>
            `).join('') || '<tr><td colspan="3">لا توجد أيام غياب مسجلة للطالب.</td></tr>'}
          </tbody>
        </table>
      </div>

    </div>
  `;
}

// يوم دراسة متوقع في المستقبل: ليس الجمعة (الإجازة الأسبوعية)
function isUpcomingSchoolDay(date) {
  try { return new Date(date + 'T12:00:00+02:00').getDay() !== 5; } catch (e) { return false; }
}

// الملاحظتان ٣ و١٣: التحقق من التاريخ ضمن أيام الدراسة، مع السماح بالاستئذان المسبق حتى ٣٠ يوماً، ومنع تكرار الطلب
async function handleParentSubmitExcuse() {
  try {
    assertCanWrite('parent_excuse');
    const today = getToday();
    const maxExcuseDate = addDays(today, 30);
    const date = document.getElementById('par_exc_date').value;
    const reason = document.getElementById('par_exc_reason').value;
    const note = document.getElementById('par_exc_note').value.trim();
    if (!date) return;

    if (date > maxExcuseDate) {
      state.msg = '!لا يمكن تقديم استئذان لأكثر من ٣٠ يوماً مقدماً — اختر تاريخاً أقرب';
      renderApp();
      return;
    }
    const isStudyDay = (DB.days || []).some(d => d.date === date) ||
      (date > today && isUpcomingSchoolDay(date));
    if (!isStudyDay) {
      state.msg = date > today
        ? '!التاريخ المختار يوم جمعة (إجازة أسبوعية) — اختر يوم دراسة'
        : '!التاريخ المختار ليس ضمن أيام الدراسة المسجلة في الفصل الدراسي';
      renderApp();
      return;
    }
    const alreadySubmitted = (DB.excuseReqs || []).some(r => r.sid == P.sid && r.date === date && r.status !== 'rejected');
    if (alreadySubmitted) {
      state.msg = '!يوجد طلب عذر مُقدَّم بالفعل لهذا اليوم';
      renderApp();
      return;
    }

    DB.excuseReqs = DB.excuseReqs || [];
    // ولي الأمر لا يستطيع زيادة عدّاد seq في السحابة (مقصور على الموظفين)، فالمعرّف من الوقت يمنع أي تصادم
    const reqId = Date.now();
    const isAdvance = date > today;
    const reqObj = { id: reqId, sid: P.sid, date, reason, note, status: 'pending', advance: isAdvance, createdAt: Date.now() };
    DB.excuseReqs.push(reqObj);
    state.msg = isAdvance
      ? 'تم إرسال طلب الاستئذان المسبق إلى وكيل المرحلة بنجاح — سيُعتمد قبل يوم الغياب.'
      : 'تم إرسال طلب العذر إلى وكيل المرحلة بنجاح وسيتم الرد عليه قريباً.';
    // ملاحظة: سجل العمليات (audit) مقصور على الموظفين في قواعد الأمان، فطلب ولي الأمر يُكتب في excuseReqs فقط
    queuePatchWrite({ [`excuseReqs/${reqId}`]: reqObj }, true);
    renderApp();
  } catch (err) {
    state.msg = '!' + err.message;
    renderApp();
  }
}

// =========================================================================
// 8. التهيئة الأولية عند فتح التطبيق
// =========================================================================
// استعادة الجلسة السابقة عند فتح التطبيق بلا إنترنت (بعد تسجيل دخول سابق على نفس الجهاز)
async function tryRestoreSession() {
  if (U || P || !DB || !AUTH_SESSION.uid) return false;
  try {
    const parentSession = await idbLoadParentSession();
    if (parentSession && parentSession.uid === AUTH_SESSION.uid && parentSession.sid) {
      const s = (DB.students || []).find(x => x.id == parentSession.sid);
      if (s) {
        P = { sid: parentSession.sid };
        U = null;
        resetInactivityTimer();
        enterShell();
        state.msg = 'تم فتح بوابة ولي الأمر من نسخة محفوظة على الجهاز';
        renderApp();
        return true;
      }
    }
    const staff = (DB.users || []).find(u => u.authUid && u.authUid === AUTH_SESSION.uid);
    if (staff && staff.active !== false) {
      U = staff;
      P = null;
      if (U.role === 'teacher') state.subjFilter = U.subjId || 1;
      const allowed = allowedClassesForUser();
      if (allowed.length && !allowed.some(c => c.id == state.cid)) state.cid = allowed[0].id;
      currentView = firstView(U.role || 'teacher');
      resetInactivityTimer();
      enterShell();
      return true;
    }
  } catch (e) {}
  return false;
}

window.addEventListener('DOMContentLoaded', async () => {
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('./sw.js').catch(() => {});
  }
  applyParentSeatFromUrl();
  await initCloudDB();
  await tryRestoreSession();
  updateConnectionAndQueueUI();
  if (typeof maybeRunAuditArchiveOnBoot === 'function') maybeRunAuditArchiveOnBoot();
});

// الملاحظة ٢٣: صفحة قديمة مفتوحة تنتقل للنسخة الجديدة تلقائيًا عند تحديث عامل الخدمة
if ('serviceWorker' in navigator) {
  let __reloadingForUpdate = false;
  navigator.serviceWorker.addEventListener('controllerchange', () => {
    if (__reloadingForUpdate) return;
    __reloadingForUpdate = true;
    if (!hasUnsavedChanges || !hasUnsavedChanges()) window.location.reload();
  });
  navigator.serviceWorker.getRegistration().then(reg => { if (reg) reg.update().catch(() => {}); }).catch(() => {});
}
