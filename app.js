// =========================================================================
// نظام «رصد» السحابي المتكامل — الإصدار الكامل بجميع الإضافات الذكية (app.js)
// =========================================================================

// نسخة مُحصّنة: كل قيمة تُدرَج في HTML تمر عبر escapeHtml (db.js) لسد ثغرات XSS
const esc = v => escapeHtml(v);

let U = null;
let P = null;
let currentView = 'home';
let deferredPrompt = null;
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
  page: { stu: 0, daily: 0, audit: 0, arch: 0 },
  imp: null,
  impTxt: ''
};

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
// دوال الحساب والبيانات الأساسية (مع دعم تعدد المواد الدراسية)
// =========================================================================
const getCls = id => DB.classes.find(c => c.id == id) || DB.classes[0];
const getStu = id => DB.students.find(s => s.id == id);
const getEnr = sid => DB.enr.find(e => e.sid == sid);
const getSubj = id => (DB.subj || []).find(s => s.id == id) || { id: 1, name: 'رياضيات' };
const stuName = sid => (getStu(sid) || {}).name || '';

function allowedClassesForUser() {
  if (!U || U.role !== 'teacher') return DB.classes;
  if (Array.isArray(U.classIds) && U.classIds.length > 0) {
    const filtered = DB.classes.filter(c => U.classIds.includes(c.id));
    return filtered.length ? filtered : DB.classes;
  }
  return DB.classes;
}

const roster = cid => DB.enr
  .filter(e => e.cid == cid)
  .sort((a, b) => a.seat - b.seat)
  .map(e => getStu(e.sid))
  .filter(s => s && s.st === 'نشط');

const termDays = () => Math.max(1, DB.days.filter(d => d.date >= DB.set.termStart && d.date <= todayStr()).length);
const absCount = (sid, f = DB.set.termStart, t = todayStr()) =>
  DB.rec.filter(r => r.sid == sid && r.date >= f && r.date <= t && (r.st === 'غائب' || (r.st === 'بعذر' && !DB.set.excExcl))).length;
const lateCount = (sid, f) =>
  DB.rec.filter(r => r.sid == sid && r.date >= f && r.st === 'متأخر').length;
const absPct = sid => (absCount(sid) / termDays()) * 100;
const attScore = sid => Math.max(0, 10 - absCount(sid, addDays(todayStr(), -29)) * DB.rules.abs - lateCount(sid, addDays(todayStr(), -29)) * DB.rules.late);
const getWeight = t => (DB.wts.find(w => w.t == t) || { w: 0 }).w;
const getGradeLabel = x => (DB.grades.find(g => x >= g.min) || { n: 'ضعيف' }).n;

function calcTypePoints(sid, t, subjId = 1) {
  let p;
  if (t.id == 2) {
    p = attScore(sid) / t.max;
  } else {
    const entries = DB.ass.filter(a => a.sid == sid && a.t == t.id && (a.subjId || 1) == subjId);
    if (!entries.length) return null;
    p = entries.reduce((s, a) => s + a.sc / t.max, 0) / entries.length;
  }
  return p * getWeight(t.id);
}

function calcStudentTotal(sid, subjId = 1) {
  let tot = 0, miss = 0;
  DB.types.forEach(t => {
    const p = calcTypePoints(sid, t, subjId);
    if (p == null) miss++;
    else tot += p;
  });
  tot = Math.round(tot * 10) / 10;
  return { tot, miss, g: getGradeLabel(tot) };
}

function calcStudentAllSubjects(sid) {
  const subjects = DB.subj || [{ id: 1, name: 'رياضيات' }];
  const perSubj = subjects.map(sub => ({
    subjId: sub.id,
    subjName: sub.name,
    ...calcStudentTotal(sid, sub.id)
  }));
  const grandTotal = Math.round(perSubj.reduce((s, x) => s + x.tot, 0) * 10) / 10;
  const maxPossible = subjects.length * 100;
  const pct = maxPossible ? Math.round((grandTotal / maxPossible) * 1000) / 10 : 0;
  return { perSubj, grandTotal, maxPossible, pct, g: getGradeLabel(pct) };
}

const avgArr = a => a.length ? a.reduce((x, y) => x + y, 0) / a.length : 0;
const classAvg = (cid, subjId = 1) => {
  const ro = roster(cid);
  return ro.length ? avgArr(ro.map(s => calcStudentTotal(s.id, subjId).tot)) : 0;
};

const frequentAbsentees = () => DB.students
  .filter(s => s.st === 'نشط')
  .map(s => ({ s, p: absPct(s.id), a: absCount(s.id) }))
  .filter(x => x.p > DB.set.limit)
  .sort((a, b) => b.p - a.p);

function detectAtRiskStudents() {
  const active = DB.students.filter(s => s.st === 'نشط');
  return active.map(s => {
    const abP = absPct(s.id);
    const subjId = (U && U.subjId) ? U.subjId : 1;
    const sc = calcStudentTotal(s.id, subjId).tot;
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
  const pRecs = (DB.periodRec || []).filter(r => r.date === todayStr());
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
  const r = DB.rec.filter(r => r.sid == sid && (r.st === 'غائب' || r.st === 'بعذر')).sort((a, b) => b.date.localeCompare(a.date))[0];
  return r ? r.date : null;
};

const todayRec = sid => {
  if (state.period > 0) {
    return (DB.periodRec || []).find(r => r.sid == sid && r.date === todayStr() && r.period == state.period);
  }
  return DB.rec.find(r => r.sid == sid && r.date === todayStr());
};

const isClassClosed = (c, d = todayStr()) => !!DB.closed[c + '_' + d];

function isTimeLockedNow() {
  if (!DB.set || !DB.set.timeLockEnabled) return false;
  const hhmm = cairoHHMM(); // توقيت القاهرة بدل توقيت الجهاز
  return hhmm < (DB.set.lockStart || '07:00') || hhmm > (DB.set.lockEnd || '15:00');
}

function auditLog(tb, f, o, nw) {
  DB.audit.push({
    t: Date.now(),
    u: U ? U.name : 'ولي أمر',
    tb, f, o: String(o), n: String(nw)
  });
  // سقف السجل: يبقى آخر AUDIT_CAP سجلاً في المستند، والأقدم يُنقل إلى أرشيف محدود الحجم
  if (DB.audit.length > AUDIT_CAP) {
    const moved = DB.audit.splice(0, DB.audit.length - AUDIT_CAP);
    DB.auditArchive = (DB.auditArchive || []).concat(moved);
    if (DB.auditArchive.length > AUDIT_CAP * 3) DB.auditArchive = DB.auditArchive.slice(-AUDIT_CAP * 3);
  }
}

// =========================================================================
// دوال واتساب وتصدير Excel (CSV)
// =========================================================================
function buildWhatsAppLinkForStudent(sid) {
  const s = getStu(sid);
  const en = getEnr(sid);
  const par = DB.parents.find(x => x.id == sid);
  const cls = getCls(en.cid);
  const schoolName = DB.set.schoolName || 'المدرسة';
  const lastAbs = lastAbsenceDate(sid);
  const appUrl = window.location.origin + window.location.pathname;

  const msg = `السلام عليكم ولي أمر الطالب/ ${s.name} (فصل ${cls.name})،\n` +
    `تحية طيبة من إدارة *${schoolName}*.\n` +
    `نحيط سيادتكم علماً بأن إجمالي غياب الطالب بلغ (${absCount(sid)}) يوماً بنسبة (${Math.round(absPct(sid))}٪)${lastAbs ? `، وكان آخر غياب بتاريخ (${lastAbs})` : ''}.\n` +
    `يرجى المتابعة عبر بوابة «رصد» لولي الأمر:\n` +
    `• الرابط: ${appUrl}\n` +
    `• رقم الجلوس: ${en.seat}\n` +
    `• كود الدخول: ${par ? par.code : ''}`;

  let phoneClean = (par && par.phone ? par.phone : '').replace(/\D/g, '');
  if (phoneClean.startsWith('01') && phoneClean.length === 11) {
    phoneClean = '2' + phoneClean;
  }
  const baseWa = phoneClean ? `https://wa.me/${phoneClean}` : `https://wa.me/`;
  return `${baseWa}?text=${encodeURIComponent(msg)}`;
}

function downloadCSVFile(filename, rowsArray) {
  const csvContent = '\uFEFF' + rowsArray.map(r =>
    r.map(cell => `"${String(cell === null || cell === undefined ? '' : cell).replace(/"/g, '""')}"`).join(',')
  ).join('\n');

  const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function exportGradesExcelCSV(cid, subjId = 1) {
  const cls = getCls(cid);
  const ro = roster(cid);
  const headers = ['م', 'اسم الطالب', 'رقم الجلوس', ...DB.types.map(t => `${t.name} (${getWeight(t.id)}%)`), 'المجموع الموزون (100)', 'التقدير'];
  const rows = [headers];
  ro.forEach((s, idx) => {
    const c = calcStudentTotal(s.id, subjId);
    rows.push([
      idx + 1,
      s.name,
      getEnr(s.id).seat,
      ...DB.types.map(t => {
        const p = calcTypePoints(s.id, t, subjId);
        return p == null ? '' : (Math.round(p * 10) / 10);
      }),
      c.tot,
      c.g
    ]);
  });
  downloadCSVFile(`كشف_درجات_${getSubj(subjId).name}_فصل_${cls.name.replace('/', '-')}_${todayStr()}.csv`, rows);
  auditLog('تصدير Excel', 'كشف درجات فصل ' + cls.name, '—', 'CSV');
  saveDB();
}

function exportMasterControlCSV(cid) {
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
  downloadCSVFile(`شيت_الكنترول_المجمع_فصل_${cls.name.replace('/', '-')}_${todayStr()}.csv`, rows);
  auditLog('شيت الكنترول', 'تصدير شيت مجمع فصل ' + cls.name, '—', 'CSV');
  saveDB();
}

function exportAttendanceExcelCSV(cid) {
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
  downloadCSVFile(`سجل_غياب_فصل_${cls.name.replace('/', '-')}_${todayStr()}.csv`, rows);
  auditLog('تصدير Excel', 'سجل غياب فصل ' + cls.name, '—', 'CSV');
  saveDB();
}

// =========================================================================
// 1. إدارة شاشة الدخول ذات الطريقين
// =========================================================================
function switchLoginTab(tab) {
  document.getElementById('tab-staff').classList.toggle('active', tab === 'staff');
  document.getElementById('tab-parent').classList.toggle('active', tab === 'parent');
  document.getElementById('staff-login-form').style.display = tab === 'staff' ? 'block' : 'none';
  document.getElementById('parent-login-form').style.display = tab === 'parent' ? 'block' : 'none';
}

// أُزيلت أزرار الدخول السريع: كانت تعرض حسابات تجريبية (بينها مسؤول النظام)
// بكلمات مرور جاهزة، فأي زائر يستطيع الدخول كمدير.
function handleStaffLogin(e) {
  e.preventDefault();
  const login = document.getElementById('staff-username').value.trim();
  const pw = document.getElementById('staff-password').value;
  const errEl = document.getElementById('staff-login-error');

  if (login.length < 4 || login.length > 30 || login.includes(' ')) {
    errEl.textContent = 'اسم الدخول غير صحيح (من ٤ إلى ٣٠ حرفاً بلا مسافات)';
    return;
  }
  if (!DB_LOADED || DB_READ_ONLY) {
    errEl.textContent = 'تعذر الوصول لقاعدة البيانات — تحقق من الاتصال ثم أعد المحاولة';
    return;
  }
  errEl.textContent = 'جارٍ التحقق...';
  Auth.login(login, pw).then(res => {
    if (!res.ok) { errEl.textContent = res.error; return; }
    errEl.textContent = '';
    U = res.user;
    P = null;
    Session.save({ kind: 'staff', uid: U.id, role: U.role, ts: Date.now() });
    if (U.role === 'teacher') state.subjFilter = U.subjId || 1;
    const allowed = allowedClassesForUser();
    if (allowed.length && !allowed.some(c => c.id == state.cid)) state.cid = allowed[0].id;
    currentView = NAV_CONFIG[U.role][0].id;
    state.msg = res.migrated ? 'تم تأمين كلمة مرورك وتشفيرها في قاعدة البيانات' : '';
    state.err = '';
    enterShell();
    if (U.mustChangePw) {
      alert('كلمة المرور الحالية مؤقتة من مسؤول النظام — اختر كلمة مرور جديدة الآن.');
      handleChangeOwnPassword();
    }
  }).catch(() => { errEl.textContent = 'تعذر التحقق من البيانات — أعد المحاولة'; });
}

// رسالة واحدة لكل حالات الفشل + قفل ٦٠ ثانية بعد ٥ محاولات (منع تعداد أرقام الجلوس وتجربة الأكواد)
const PARENT_FAIL_MSG = 'رقم الجلوس أو الكود غير صحيح — راجع شؤون الطلاب بالمدرسة';
function handleParentLogin(e) {
  e.preventDefault();
  const seat = document.getElementById('parent-seat').value.trim();
  const code = document.getElementById('parent-code').value.trim();
  const errEl = document.getElementById('parent-login-error');

  if (!DB_LOADED || DB_READ_ONLY) { errEl.textContent = 'تعذر الوصول لقاعدة البيانات — تحقق من الاتصال'; return; }
  const left = ParentGuard.blocked(seat);
  if (left > 0) { errEl.textContent = 'محاولات كثيرة — انتظر ' + toAr(left) + ' ثانية ثم أعد المحاولة'; return; }

  const en = DB.enr.find(x => String(x.seat) === seat);
  const valid = !!en && DB.ps.some(l => l.sid == en.sid && (DB.parents.find(p => p.id == l.pid) || {}).code === code);
  if (!valid) {
    const lock = ParentGuard.fail(seat);
    errEl.textContent = lock > 0 ? 'محاولات كثيرة — انتظر ' + toAr(lock) + ' ثانية ثم أعد المحاولة' : PARENT_FAIL_MSG;
    return;
  }

  ParentGuard.reset(seat);
  errEl.textContent = '';
  P = { sid: en.sid };
  U = null;
  Session.save({ kind: 'parent', sid: en.sid, ts: Date.now() });
  enterShell();
}

function logout() {
  // لا خروج وفي الذاكرة تغييرات لم تُحفظ — تُفقد عند الإغلاق
  const n = pendingCount();
  if (n > 0) {
    const go = confirm('لديك ' + toAr(n) + ' تغييراً لم يُحفظ بعد. هل تريد إعادة المحاولة قبل الخروج؟');
    if (go) { commitPending(); return; }
  }
  U = null;
  P = null;
  state.msg = '';
  state.err = '';
  Session.clear();
  document.getElementById('app-shell').style.display = 'none';
  document.getElementById('login-screen').style.display = 'flex';
}

// =========================================================================
// 2. التنقل والقائمة الجانبية
// =========================================================================
const NAV_CONFIG = {
  teacher: [
    { id: 'home', label: 'الرئيسية', icon: '🏠' },
    { id: 'daily', label: 'الرصد اليومي والحصص', icon: '✅' },
    { id: 'qrscan', label: 'رصد سريع بالكود / QR', icon: '📷' },
    { id: 'grades', label: 'الدرجات', icon: '📝' },
    { id: 'honors', label: 'الأوائل وشهادات التقدير', icon: '🏆' },
    { id: 'reports', label: 'التقارير والكشوف', icon: '📊' },
    { id: 'tpl', label: 'قوالب المخرجات', icon: '🖨️' }
  ],
  agent: [
    { id: 'home', label: 'الرئيسية والأعذار', icon: '🏠' },
    { id: 'control', label: 'شيت الكنترول المجمع', icon: '📑' },
    { id: 'rep', label: 'تقرير الفصل والمرحلة', icon: '📊' },
    { id: 'rpt', label: 'المتكررون والتدخل المبكر', icon: '⚠️' },
    { id: 'cfg', label: 'الأوزان وقواعد الرصد', icon: '⚖️' }
  ],
  manager: [
    { id: 'home', label: 'لوحة المؤشرات', icon: '📈' },
    { id: 'control', label: 'شيت الكنترول المجمع', icon: '📑' },
    { id: 'honors', label: 'الأوائل وشهادات التقدير', icon: '🏆' },
    { id: 'rep', label: 'تقارير الفصول', icon: '📊' },
    { id: 'rpt', label: 'المتكررون والتدخل المبكر', icon: '⚠️' },
    { id: 'notices', label: 'التعميمات الإدارية', icon: '📢' }
  ],
  admin: [
    { id: 'stu', label: 'الفصول والطلاب', icon: '🎓' },
    { id: 'qrcards', label: 'بطاقات أولياء الأمور QR', icon: '🪪' },
    { id: 'staff', label: 'المعلمون والمستخدمون', icon: '👥' },
    { id: 'arch', label: 'الأرشيف والاستعادة', icon: '🗄️' },
    { id: 'school', label: 'الفصول والمواد والمدرسة', icon: '🏫' },
    { id: 'audit', label: 'سجل العمليات', icon: '🛡️' },
    { id: 'bak', label: 'الترحيل والنسخ الاحتياطي', icon: '☁️' }
  ],
  parent: [
    { id: 'parent', label: 'ملف الطالب والاستئذان', icon: '👨‍👦' }
  ]
};

const ROLE_TITLES = {
  teacher: 'معلم',
  agent: 'وكيل المرحلة',
  manager: 'مدير المدرسة',
  admin: 'مسؤول النظام'
};

function enterShell() {
  document.getElementById('login-screen').style.display = 'none';
  document.getElementById('app-shell').style.display = 'flex';

  const schoolTitleEl = document.getElementById('sidebar-school-title');
  if (schoolTitleEl && DB.set && DB.set.schoolName) {
    schoolTitleEl.textContent = DB.set.schoolName;
  }

  if (P) {
    const par = DB.parents.find(x => x.id == P.sid);
    document.getElementById('current-user-name').textContent = par ? par.name : 'ولي الأمر';
    document.getElementById('current-user-role').textContent = 'منفذ اطلاع ولي الأمر';
  } else {
    document.getElementById('current-user-name').textContent = U.name;
    const subjLabel = U.role === 'teacher' ? ' — ' + getSubj(U.subjId).name : '';
    document.getElementById('current-user-role').textContent = ROLE_TITLES[U.role] + subjLabel;
  }

  renderApp();
}

// فتح/غلق القائمة الجانبية على الشاشات الصغيرة
function toggleSidebar() {
  const sb = document.querySelector('.sidebar');
  if (sb) sb.classList.toggle('open');
}

// قائمة الشريط العلوي: تنقل + خروج + تغيير كلمة المرور (تعمل باللمس وبلوحة المفاتيح)
function toggleHeaderMenu(ev) {
  if (ev) ev.stopPropagation();
  const el = document.getElementById('hdr-menu');
  const btn = document.getElementById('hdr-menu-btn');
  if (!el) return;
  const open = el.style.display !== 'none';
  if (open) { closeHeaderMenu(); return; }
  const role = P ? 'parent' : (U ? U.role : null);
  const items = NAV_CONFIG[role] || [];
  el.innerHTML = items.map(i => `
      <button class="hdr-item ${currentView === i.id ? 'active' : ''}" role="menuitem"
        onclick="closeHeaderMenu(); goView('${i.id}')">${i.icon} ${esc(i.label)}</button>
    `).join('') + `
      <div class="hdr-sep"></div>
      <button class="hdr-item" role="menuitem" onclick="closeHeaderMenu(); pullLatestFromCloud()">🔄 تحديث من السحابة</button>
      ${U ? `<button class="hdr-item" role="menuitem" onclick="closeHeaderMenu(); handleChangeOwnPassword()">🔑 تغيير كلمة المرور</button>` : ''}
      <button class="hdr-item danger" role="menuitem" onclick="closeHeaderMenu(); logout()">🚪 تسجيل الخروج</button>
    `;
  el.style.display = 'block';
  if (btn) btn.setAttribute('aria-expanded', 'true');
  const first = el.querySelector('button');
  if (first) first.focus();
}

function closeHeaderMenu() {
  const el = document.getElementById('hdr-menu');
  const btn = document.getElementById('hdr-menu-btn');
  if (el) el.style.display = 'none';
  if (btn) btn.setAttribute('aria-expanded', 'false');
}

document.addEventListener('click', e => {
  const wrap = document.querySelector('.header-menu-wrap');
  if (wrap && !wrap.contains(e.target)) closeHeaderMenu();
});
document.addEventListener('keydown', e => {
  if (e.key === 'Escape') { closeHeaderMenu(); const sb = document.querySelector('.sidebar'); if (sb) sb.classList.remove('open'); }
});

function goView(v, cid = null) {
  const sb = document.querySelector('.sidebar');
  if (sb) sb.classList.remove('open');
  currentView = v;
  if (cid) state.cid = Number(cid);
  state.msg = '';
  state.err = '';
  state.searchQuery = '';
  state.focusedRowIdx = 0;
  renderApp();
}

function renderApp() {
  const role = P ? 'parent' : U.role;
  const items = NAV_CONFIG[role] || [];
  if (!items.some(i => i.id === currentView)) currentView = items[0].id;

  document.getElementById('sidebar-menu').innerHTML = items.map(item => `
    <div class="nav-item ${currentView === item.id ? 'active' : ''}" onclick="goView('${item.id}')">
      <span>${item.icon}</span>
      <span>${item.label}</span>
    </div>
  `).join('') + `
    <div class="nav-item" style="margin-top:14px; border-top:1px solid rgba(255,255,255,0.1); padding-top:12px;" onclick="pullLatestFromCloud()">
      <span>🔄</span>
      <span>تحديث من السحابة</span>
    </div>
  `;

  const activeItem = items.find(i => i.id === currentView);
  document.getElementById('breadcrumb').textContent = `رصد › ${activeItem ? activeItem.label : ''}`;

  const viewEl = document.getElementById('main-view');
  if (P) {
    viewEl.innerHTML = renderParentView();
    renderSyncBanner();
    return;
  }

  const viewsMap = {
    teacher: { home: renderTeacherHome, daily: renderTeacherDaily, qrscan: renderTeacherQRScanner, grades: renderTeacherGrades, honors: renderHonorsAndCertificates, reports: renderTeacherReports, tpl: renderTeacherTemplates },
    agent: { home: renderAgentHome, control: renderMasterControlSheet, rep: renderBranchReport, rpt: renderRepeatedAbsences, cfg: renderWeightsConfig },
    manager: { home: renderManagerDashboard, control: renderMasterControlSheet, honors: renderHonorsAndCertificates, rep: renderBranchReport, rpt: renderRepeatedAbsences, notices: renderManagerNotices },
    admin: { stu: renderAdminStudents, qrcards: renderAdminQRCards, staff: renderAdminStaff, school: renderAdminSchoolSettings, audit: renderAdminAudit, bak: renderAdminBackup, arch: renderAdminArchive }
  };

  viewEl.innerHTML = viewsMap[U.role][currentView]();
  renderSyncBanner();
}

const classSelectorHTML = (restrictToTeacher = false) => {
  const list = restrictToTeacher ? allowedClassesForUser() : DB.classes;
  if (!list.length) return '<span class="error-msg">لا توجد فصول مسجلة</span>';
  if (!list.some(c => c.id == state.cid)) state.cid = list[0].id;
  return `
    <select class="form-control" style="width:auto; min-height:44px;" onchange="state.cid=Number(this.value); state.msg=''; state.focusedRowIdx=0; renderApp()">
      ${list.map(c => `<option value="${c.id}" ${c.id == state.cid ? 'selected' : ''}>فصل ${esc(toAr(c.name))}</option>`).join('')}
    </select>
  `;
};

function renderActiveNoticesBanner() {
  const notices = (DB.notices || []).filter(n => !U || !(n.ackBy || []).includes(U.id));
  if (!notices.length) return '';
  const n = notices[notices.length - 1];
  return `
    <div class="notice-banner no-print">
      <div>
        <div style="font-size:13px; font-weight:800; color:var(--teal-dark);">📢 تعميم إداري من ${esc(n.by)} (${formatDateAr(n.date)})</div>
        <div style="font-size:17px; font-weight:800; color:var(--navy);">${esc(n.title)}</div>
        <div style="font-size:15px; color:var(--text-main);">${esc(n.body)}</div>
      </div>
      <button class="btn btn-primary btn-sm" onclick="handleAcknowledgeNotice(${n.id})">✓ تم الاطلاع</button>
    </div>
  `;
}

function handleAcknowledgeNotice(nid) {
  const n = (DB.notices || []).find(x => x.id == nid);
  if (n && U) {
    n.ackBy = n.ackBy || [];
    if (!n.ackBy.includes(U.id)) n.ackBy.push(U.id);
    saveDB();
    renderApp();
  }
}

const statusBadge = (txt, cls) => `<span class="badge badge-${cls}">${esc(txt)}</span>`;
const STATUS_LIST = ['حاضر', 'غائب', 'متأخر', 'بعذر'];
const STATUS_CLASS = { 'حاضر': 'present', 'غائب': 'absent', 'متأخر': 'late', 'بعذر': 'excused' };
const STATUS_BADGE = { 'حاضر': 'green', 'غائب': 'red', 'متأخر': 'amber', 'بعذر': 'blue' };
const REASONS_LIST = ['مرض', 'عذر طبي', 'ظروف أسرية', 'أخرى'];

// =========================================================================
// 3. شاشات المعلم (شاملة الحصص + الماسح السريع + شهادات التقدير + تعدد المواد)
// =========================================================================
function renderTeacherHome() {
  const myClasses = allowedClassesForUser();
  const pend = myClasses.find(c => !isClassClosed(c.id));
  const ro = roster(state.cid);
  const mySubjId = U.subjId || 1;
  const miss = ro.filter(s => !DB.ass.some(a => a.sid == s.id && (a.subjId || 1) == mySubjId && a.t == 1 && a.wk == 4)).length;
  const atRisk = detectAtRiskStudents().slice(0, 4);

  return `
    ${renderActiveNoticesBanner()}
    <div>
      <h1>فصول اليوم — مادة ${esc(getSubj(mySubjId).name)}</h1>
      <p class="helper-text">${formatDateAr(todayStr())} — ما الذي عليّ الآن؟</p>
    </div>

    <div class="kpi-grid">
      <div class="kpi-card" style="border-inline-start-color: var(--turquoise);">
        <div class="field-label">الآن — الفصل المنتظر للرصد</div>
        ${pend ? `
          <div class="kpi-value">فصل ${esc(toAr(pend.name))}</div>
          <div class="error-msg" style="margin-bottom:10px;">لم يُرصد حضور هذا الفصل بعد</div>
          <button class="btn btn-primary" style="width:100%;" onclick="goView('daily', ${pend.id})">ابدأ الرصد — ${toAr(roster(pend.id).length)} طالباً</button>
        ` : `<div class="kpi-value" style="font-size:24px;">✓ اكتمل رصد الفصول</div>`}
      </div>

      <div class="kpi-card">
        <div class="field-label">مهام درجات ناقصة (${esc(getSubj(mySubjId).name)})</div>
        <p style="margin:8px 0;">التقييم الأسبوعي (٤) — فصل ${esc(toAr(getCls(state.cid).name))}: <strong style="color:var(--red);">${toAr(miss)} درجة ناقصة</strong></p>
        <button class="btn btn-secondary" style="width:100%;" onclick="goView('grades')">إدخال الدرجات الآن</button>
      </div>

      <div class="kpi-card" style="border-inline-start-color: var(--amber);">
        <div class="field-label">🧠 مؤشر التدخل التربوي المبكر</div>
        <div style="margin-top:8px;">
          ${atRisk.map(x => `<div style="font-size:14.5px; margin-bottom:4px;"><strong>${esc(x.s.name)}</strong> — <span style="color:var(--red);">${x.reasons.join(' + ')}</span></div>`).join('') || '<div class="helper-text">جميع الطلاب في المستوى الآمن</div>'}
        </div>
      </div>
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
            const closed = isClassClosed(c.id);
            return `
              <tr>
                <td><strong>فصل ${esc(toAr(c.name))}</strong></td>
                <td>${toAr(roster(c.id).length)} طالباً</td>
                <td>${closed ? statusBadge('مُغلق ومُعتمد', 'green') : statusBadge('بانتظار الرصد', 'amber')}</td>
                <td><button class="btn btn-secondary btn-sm" onclick="goView('daily', ${c.id})">${closed ? 'عرض السجل' : 'رصد الحضور'}</button></td>
              </tr>
            `;
          }).join('')}
        </tbody>
      </table>
    </div>
  `;
}

function renderTeacherDaily() {
  const cid = state.cid;
  const fullRoster = roster(cid);
  const timeLocked = isTimeLockedNow();
  const closed = (state.period === 0 && isClassClosed(cid)) || timeLocked;
  const q = state.searchQuery.trim();

  const filteredRoster = q
    ? fullRoster.filter(s => s.name.includes(q) || String(getEnr(s.id).seat).includes(q))
    : fullRoster;

  const cnt = { 'حاضر': 0, 'غائب': 0, 'متأخر': 0, 'بعذر': 0 };
  let done = 0;
  fullRoster.forEach(s => {
    const r = todayRec(s.id);
    if (r || (state.period === 0 && isClassClosed(cid))) {
      done++;
      cnt[r ? r.st : 'حاضر']++;
    }
  });

  return `
    ${renderActiveNoticesBanner()}
    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
      <div>
        <h1>الرصد اليومي والحصص الدراسية</h1>
        <p class="helper-text">اختر «اليوم الكامل» أو رقم «الحصة الدراسية» لرصد التسرب بين الحصص.</p>
      </div>
      <div style="display:flex; gap:10px; align-items:center; flex-wrap:wrap;">
        ${classSelectorHTML(true)}
        <select class="form-control" style="width:auto; min-height:44px; border-color:var(--turquoise);" onchange="state.period=Number(this.value); state.msg=''; renderApp()">
          <option value="0" ${state.period === 0 ? 'selected' : ''}>📅 رصد اليوم الكامل (الرسمي)</option>
          ${[1, 2, 3, 4, 5, 6, 7].map(p => `<option value="${p}" ${state.period === p ? 'selected' : ''}>🕒 الحصة الدراسية (${toAr(p)})</option>`).join('')}
        </select>
        <input type="text" class="form-control" style="width:200px; min-height:44px; font-size:16px;"
          placeholder="🔍 بحث بالاسم أو الجلوس..."
          value="${esc(state.searchQuery)}"
          oninput="state.searchQuery=this.value; state.focusedRowIdx=0; renderApp()">
      </div>
    </div>

    ${timeLocked ? `
      <div style="background:#fbeae8; border:1px solid var(--red); padding:12px; border-radius:8px; margin-top:10px; color:var(--red); font-weight:700;">
        ⏰ القفل الزمني مُفعّل من الإدارة: يُسمح بالرصد فقط بين الساعة (${DB.set.lockStart}) والساعة (${DB.set.lockEnd}).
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
      <div style="font-size:14px; font-weight:700; color:var(--teal-dark);">
        ${state.period > 0 ? `🕒 وضع رصد الحصة (${toAr(state.period)}) — يكشف التسرب تلقائياً` : (isClassClosed(cid) ? '🔒 أُغلق رصد اليوم — لا يمكن التعديل' : '💾 حفظ تلقائي سحابي بعد كل لمسة')}
      </div>
    </div>

    <div class="${esc(state.msg && state.msg[0] === '!' ? 'error-msg' : 'ok-msg')}">${esc((state.msg || '').replace(/^!/, ''))}</div>

    <div class="table-card">
      <table class="rasd-table">
        <thead>
          <tr>
            <th style="width:32%;">اسم الطالب</th>
            <th style="width:12%;">رقم الجلوس</th>
            <th style="width:36%;">حالة الحضور — لمسة واحدة</th>
            <th style="width:20%;">سبب الغياب</th>
          </tr>
        </thead>
        <tbody>
          ${filteredRoster.length ? (() => { const pg = pageSlice('daily', filteredRoster); state._dailyPg = pg; return pg.rows; })().map((s, idx) => {
            const r = todayRec(s.id);
            const v = r ? r.st : (state.period === 0 && isClassClosed(cid) ? 'حاضر' : null);
            const isFocused = !closed && idx === state.focusedRowIdx;
            return `
              <tr class="${v ? '' : 'row-pending'} ${isFocused ? 'row-focused' : ''}" onclick="state.focusedRowIdx=${idx}">
                <td><strong>${esc(s.name)}</strong></td>
                <td>${toAr(getEnr(s.id).seat)}</td>
                <td>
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
                <td>
                  ${r && (r.st === 'غائب' || r.st === 'بعذر') ? `
                    <select class="form-control" style="min-height:42px; font-size:15px;" ${closed ? 'disabled' : ''}
                      onchange="handleSetReason(${s.id}, this.value)">
                      <option value="">— اختر السبب ${r.st === 'بعذر' ? '(إلزامي)*' : ''} —</option>
                      ${REASONS_LIST.map(rs => `<option value="${rs}" ${esc(r.reason === rs ? 'selected' : '')}>${rs}</option>`).join('')}
                    </select>
                  ` : '<span class="helper-text">—</span>'}
                </td>
              </tr>
            `;
          }).join('') : '<tr><td colspan="4">لا يوجد طلاب مسجلون في هذا الفصل بعد.</td></tr>'}
        </tbody>
      </table>
      ${pagerHTML('daily', state._dailyPg)}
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

function setStudentStatusLogic(sid, v) {
  if (state.period > 0) {
    DB.periodRec = DB.periodRec || [];
    const existing = DB.periodRec.find(r => r.sid == sid && r.date === todayStr() && r.period == state.period);
    if (existing) {
      existing.st = v;
    } else {
      DB.periodRec.push({ id: ++DB.seq, sid: Number(sid), uid: U.id, date: todayStr(), period: state.period, st: v, reason: '' });
    }
    auditLog('الحضور بالحصة', `${stuName(sid)} (حصة ${state.period})`, '—', v);
    return;
  }

  const r = todayRec(sid);
  state.und.push({ sid, prev: r ? { ...r } : null });
  if (r) {
    auditLog('الحضور', stuName(sid), r.st, v);
    r.st = v;
    if (v === 'حاضر' || v === 'متأخر') r.reason = '';
  } else {
    auditLog('الحضور', stuName(sid), '—', v);
    DB.rec.push({ id: ++DB.seq, sid: Number(sid), uid: U.id, date: todayStr(), st: v, reason: '', note: '' });
  }
}

function handleSetStatus(sid, v, rowIdx) {
  if (isTimeLockedNow()) return;
  if (state.period === 0 && isClassClosed(state.cid)) return;
  state.msg = '';
  state.focusedRowIdx = rowIdx;
  setStudentStatusLogic(sid, v);
  saveDB();
  renderApp();
}

function handleSetReason(sid, val) {
  const r = todayRec(sid);
  if (r) {
    auditLog('الحضور', 'سبب غياب ' + stuName(sid), r.reason || '—', val);
    r.reason = val;
    saveDB();
    renderApp();
  }
}

function handleMarkAllPresent() {
  roster(state.cid).forEach(s => {
    if (!todayRec(s.id)) setStudentStatusLogic(s.id, 'حاضر');
  });
  state.msg = 'تم تعليم الباقي حاضراً وحفظه في السحابة';
  saveDB();
  renderApp();
}

function handleUndoAttendance() {
  const u = state.und.pop();
  if (!u) return;
  const idx = DB.rec.findIndex(r => r.sid == u.sid && r.date === todayStr());
  if (idx > -1) DB.rec.splice(idx, 1);
  if (u.prev) DB.rec.push(u.prev);
  auditLog('الحضور', stuName(u.sid), '—', 'تراجع عن خطوة');
  saveDB();
  renderApp();
}

function handleCloseAttendance() {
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
  DB.closed[state.cid + '_' + todayStr()] = true;
  auditLog('إغلاق الرصد', 'فصل ' + getCls(state.cid).name, 'مفتوح', 'مغلق');
  state.msg = 'تم إغلاق رصد اليوم وتثبيته في السحابة';
  saveDB(true);
  renderApp();
}

// شاشة الرصد السريع بالباركود / رقم الجلوس (الطابور أو البوابة)
function renderTeacherQRScanner() {
  const recentToday = DB.rec.filter(r => r.date === todayStr()).slice(-10).reverse();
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
      <div class="${esc(state.msg && state.msg[0] === '!' ? 'error-msg' : 'ok-msg')}" style="margin-top:12px; font-size:17px;">
        ${esc((state.msg || '').replace(/^!/, ''))}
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
                <td><strong>${stuName(r.sid)}</strong></td>
                <td>فصل ${esc(en ? toAr(getCls(en.cid).name) : '—')}</td>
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

function handleQuickScanSubmit(e) {
  e.preventDefault();
  if (isTimeLockedNow()) {
    state.msg = '!القفل الزمني مُفعّل حالياً';
    renderApp();
    return;
  }
  const raw = document.getElementById('qr-scan-input').value.trim();
  const stVal = document.getElementById('qr-scan-status').value;
  let seat = raw;
  const match = raw.match(/seat=(\d{4})/);
  if (match) seat = match[1];

  const en = DB.enr.find(x => String(x.seat) === seat);
  if (!en) {
    state.msg = '!رقم الجلوس غير مسجل في المدرسة: ' + seat;
    renderApp();
    return;
  }
  const s = getStu(en.sid);
  const existing = DB.rec.find(r => r.sid == s.id && r.date === todayStr());
  if (existing) {
    existing.st = stVal;
  } else {
    DB.rec.push({ id: ++DB.seq, sid: s.id, uid: U.id, date: todayStr(), st: stVal, reason: '', note: 'رصد سريع' });
  }
  auditLog('رصد سريع QR', s.name, '—', stVal);
  state.msg = `✓ تم تسجيل (${s.name} — فصل ${toAr(getCls(en.cid).name)}) كـ [${stVal}]`;
  saveDB();
  renderApp();
  setTimeout(() => {
    const inp = document.getElementById('qr-scan-input');
    if (inp) inp.focus();
  }, 50);
}

document.addEventListener('keydown', e => {
  if (!U || U.role !== 'teacher' || currentView !== 'daily') return;
  if (['INPUT', 'SELECT', 'TEXTAREA'].includes(document.activeElement.tagName)) return;
  if (isTimeLockedNow() || (state.period === 0 && isClassClosed(state.cid))) return;

  const q = state.searchQuery.trim();
  const list = q ? roster(state.cid).filter(s => s.name.includes(q) || String(getEnr(s.id).seat).includes(q)) : roster(state.cid);
  if (!list.length) return;

  if (e.key === 'ArrowDown') {
    e.preventDefault();
    state.focusedRowIdx = (state.focusedRowIdx + 1) % list.length;
    renderApp();
  } else if (e.key === 'ArrowUp') {
    e.preventDefault();
    state.focusedRowIdx = (state.focusedRowIdx - 1 + list.length) % list.length;
    renderApp();
  } else if (['1', '2', '3', '4'].includes(e.key)) {
    e.preventDefault();
    const stObj = list[state.focusedRowIdx];
    if (stObj) {
      handleSetStatus(stObj.id, STATUS_LIST[Number(e.key) - 1], Math.min(state.focusedRowIdx + 1, list.length - 1));
    }
  } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'z') {
    e.preventDefault();
    handleUndoAttendance();
  }
});

// شاشة رصد الدرجات (مرتبطة بالمادة الدراسية للمعلم)
function renderTeacherGrades() {
  const ro = roster(state.cid);
  const mySubjId = U.subjId || 1;
  const t = DB.types.find(x => x.id == state.tid) || DB.types[0];
  const wk = t.id == 1 ? state.wk : 1;

  return `
    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
      <div>
        <h1>رصد الدرجات — مادة ${esc(getSubj(mySubjId).name)}</h1>
        <p class="helper-text">الدرجات محفوظة بشكل مستقل لمادة (${esc(getSubj(mySubjId).name)}) وتُجمّع تلقائياً في شيت الكنترول.</p>
      </div>
      <div style="display:flex; gap:10px; align-items:center;">
        ${classSelectorHTML(true)}
        ${t.id == 1 ? `
          <select class="form-control" style="width:auto; min-height:44px;" onchange="state.wk=Number(this.value); renderApp()">
            ${[1, 2, 3, 4].map(w => `<option value="${w}" ${w == wk ? 'selected' : ''}>الأسبوع ${toAr(w)}</option>`).join('')}
          </select>
        ` : ''}
      </div>
    </div>

    <div class="tabs-bar">
      ${DB.types.map(x => `
        <button class="tab-pill ${x.id == t.id ? 'active' : ''}" onclick="state.tid=${x.id}; state.err=''; renderApp()">
          ${esc(x.name)} (٪${toAr(getWeight(x.id))})
        </button>
      `).join('')}
    </div>

    <div class="error-msg">${esc(state.err || '')}</div>

    <div class="table-card">
      <table class="rasd-table">
        <thead>
          <tr>
            <th>اسم الطالب</th>
            <th>رقم الجلوس</th>
            <th>الدرجة</th>
            <th>العظمى</th>
            <th>المجموع الموزون (١٠٠)</th>
            <th>التقدير</th>
          </tr>
        </thead>
        <tbody>
          ${ro.length ? ro.map(s => {
            const a = DB.ass.find(x => x.sid == s.id && (x.subjId || 1) == mySubjId && x.t == t.id && x.wk == wk);
            const c = calcStudentTotal(s.id, mySubjId);
            const inp = t.id == 2
              ? `<strong>${toAr(attScore(s.id))}</strong> <span class="helper-text">(مشتقة من الغياب)</span>`
              : `<input type="number" step="1" min="0" max="${t.max}" class="form-control" style="width:105px; min-height:42px;"
                  value="${a ? a.sc : ''}" placeholder="ناقص"
                  onchange="handleSaveScore(${s.id}, this.value)">`;
            return `
              <tr class="${t.id != 2 && !a ? 'row-pending' : ''}">
                <td><strong>${esc(s.name)}</strong></td>
                <td>${toAr(getEnr(s.id).seat)}</td>
                <td>${inp}</td>
                <td>${toAr(t.max)}</td>
                <td><strong>${fmtDec(c.tot)}</strong></td>
                <td>${c.g} ${c.miss ? statusBadge('ناقص', 'amber') : statusBadge('مكتمل', 'green')}</td>
              </tr>
            `;
          }).join('') : '<tr><td colspan="6">لا يوجد طلاب في هذا الفصل بعد.</td></tr>'}
        </tbody>
      </table>
    </div>
  `;
}

function handleSaveScore(sid, val) {
  const mySubjId = U.subjId || 1;
  const t = DB.types.find(x => x.id == state.tid);
  const wk = t.id == 1 ? state.wk : 1;
  const idx = DB.ass.findIndex(a => a.sid == sid && (a.subjId || 1) == mySubjId && a.t == t.id && a.wk == wk);
  state.err = '';

  if (val === '') return;
  const x = Number(val);
  if (!Number.isInteger(x) || x < 0) {
    state.err = 'الدرجة يجب أن تكون عدداً صحيحاً من صفر إلى ' + toAr(t.max);
    renderApp();
    return;
  }
  if (x > t.max) {
    state.err = 'الدرجة أكبر من العظمى (' + toAr(t.max) + ') للطالب: ' + stuName(sid);
    renderApp();
    return;
  }

  if (idx > -1) {
    auditLog('الدرجات', `${stuName(sid)} (${getSubj(mySubjId).name})`, DB.ass[idx].sc, x);
    DB.ass[idx].sc = x;
  } else {
    auditLog('الدرجات', `${stuName(sid)} (${getSubj(mySubjId).name})`, '—', x);
    DB.ass.push({ sid: Number(sid), subjId: mySubjId, t: t.id, wk, sc: x, date: todayStr() });
  }
  saveDB();
  renderApp();
}

// =========================================================================
// شاشة الطلاب الأوائل والمواظبين + طباعة شهادات التقدير الفورية
// =========================================================================
function renderHonorsAndCertificates() {
  const ro = roster(state.cid);
  const subjId = (U && U.role === 'teacher') ? (U.subjId || 1) : null;
  const ranked = ro.map(s => {
    const scoreObj = subjId ? calcStudentTotal(s.id, subjId) : { tot: calcStudentAllSubjects(s.id).pct, g: calcStudentAllSubjects(s.id).g };
    const abs = absCount(s.id);
    return { s, tot: scoreObj.tot, g: scoreObj.g, abs };
  }).sort((a, b) => b.tot - a.tot || a.abs - b.abs);

  const topStudents = ranked.slice(0, 5);
  const selectedStu = state.certSid ? getStu(state.certSid) : (topStudents[0] ? topStudents[0].s : null);
  // التقدير المطبوع في الشهادة يُقرأ من الحساب الفعلي للطالب (كان «ممتاز» ثابتة للجميع)
  const certRank = selectedStu ? ranked.find(r => r.s.id === selectedStu.id) : null;
  const certGrade = certRank ? certRank.g : '—';
  const schoolName = DB.set.schoolName || 'مدرسة النور الإعدادية';
  const cls = getCls(state.cid);

  return `
    <div class="no-print" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
      <div>
        <h1>🏆 لوحة المتفوقين وشهادات التقدير الفورية</h1>
        <p class="helper-text">ترتيب أوائل الفصل تلقائياً مع إمكانية طباعة شهادة تقدير رسمية بضغطة زر.</p>
      </div>
      <div style="display:flex; gap:10px; align-items:center;">
        ${classSelectorHTML(U && U.role === 'teacher')}
        <button class="btn btn-primary" onclick="window.print()">🖨️ طباعة الشهادة المعروضة</button>
      </div>
    </div>

    <div class="table-card no-print">
      <table class="rasd-table">
        <thead>
          <tr>
            <th>المركز</th>
            <th>اسم الطالب</th>
            <th>رقم الجلوس</th>
            <th>${subjId ? `درجة ${esc(getSubj(subjId).name)} (١٠٠)` : 'النسبة العامة (١٠٠٪)'}</th>
            <th>أيام الغياب</th>
            <th>التقدير</th>
            <th>شهادة التقدير</th>
          </tr>
        </thead>
        <tbody>
          ${topStudents.map((item, idx) => `
            <tr>
              <td>${statusBadge('المركز ' + toAr(idx + 1), 'gold')}</td>
              <td><strong>${esc(item.s.name)}</strong></td>
              <td>${toAr(getEnr(item.s.id).seat)}</td>
              <td><strong>${fmtDec(item.tot)}</strong></td>
              <td>${item.abs === 0 ? statusBadge('مواظبة ١٠٠٪', 'green') : toAr(item.abs) + ' يوم'}</td>
              <td>${item.g}</td>
              <td>
                <button class="btn btn-gold btn-sm" onclick="state.certSid=${item.s.id}; renderApp()">📜 معاينة الشهادة</button>
              </td>
            </tr>
          `).join('') || '<tr><td colspan="7">لا يوجد طلاب في هذا الفصل بعد.</td></tr>'}
        </tbody>
      </table>
    </div>

    ${selectedStu ? `
      <div class="certificate-box">
        <div class="cert-header">${schoolName} — العام الدراسي ${esc(DB.set.academicYear || '٢٠٢٦ / ٢٠٢٧')}</div>
        <div class="cert-title">شهادة تفوق ومواظبة</div>
        <p style="font-size:18px; color:var(--text-muted);">تتقدم إدارة المدرسة وأسرة الإشراف بخالص التهنئة والتقدير إلى الطالب / الطالبة:</p>
        <div class="cert-student">${esc(selectedStu.name)}</div>
        <div class="cert-body">
          المقيد بـ <strong>${esc(cls.grade)} — فصل (${esc(toAr(cls.name))})</strong>،<br>
          وذلك لحصوله على تقدير <strong>(${esc(certGrade)})</strong> بمجموع (${certRank ? fmtDec(certRank.tot) : '—'}) والتزامه بالانضباط والمواظبة،<br>
          متمنين له دوام التوفيق والنجاح.
        </div>
        <div class="sig-row" style="margin-top:36px;">
          <span>معلم المادة: ${esc(U && U.role === 'teacher' ? U.name : '....................')}</span>
          <span>وكيل المرحلة: ....................</span>
          <span>يُعتمد، مدير المدرسة: ....................</span>
        </div>
      </div>
    ` : ''}
  `;
}

// =========================================================================
// 4. التقارير والكشوف الرسمية وقوالب الطباعة
// =========================================================================
// ============ ترقيم القوائم الطويلة (بدل رسم ٨٠٠+ صف مرة واحدة) ============
const PAGE_SIZE = { stu: 25, daily: 40, audit: 50, arch: 25 };
function pageSlice(kind, arr) {
  const size = PAGE_SIZE[kind] || 25;
  const pages = Math.max(1, Math.ceil(arr.length / size));
  const p = Math.min(state.page[kind] || 0, pages - 1);
  state.page[kind] = p;
  return { rows: arr.slice(p * size, p * size + size), pages, p, total: arr.length };
}
function pagerHTML(kind, info) {
  if (!info || info.pages <= 1) return '';
  const btn = (label, target, disabled) =>
    `<button class="btn btn-secondary btn-sm" ${disabled ? 'disabled' : ''} onclick="state.page.${kind}=${target}; renderApp()">${label}</button>`;
  return `
    <div class="pager no-print">
      ${btn('‹ السابق', Math.max(0, info.p - 1), info.p === 0)}
      <span class="pager-info">صفحة ${toAr(info.p + 1)} من ${toAr(info.pages)} — ${toAr(info.total)} سجلاً</span>
      ${btn('التالي ›', Math.min(info.pages - 1, info.p + 1), info.p >= info.pages - 1)}
    </div>
  `;
}

const chunkArray = (arr, size) => {
  const out = [];
  for (let i = 0; i < arr.length; i += size) out.push(arr.slice(i, i + size));
  return out;
};

function buildSheetHeader(c, tp, title, subjId = 1) {
  const subjName = getSubj(subjId).name;
  const teacherName = U ? U.name : 'معلم المادة';
  return `
    <h3>${esc(tp.head)}</h3>
    <h3>${title}</h3>
    <p style="text-align:center; font-size:14px; margin:6px 0;">
      الفصل: <strong>${esc(toAr(c.name))}</strong> — ${esc(c.grade)} | المادة: <strong>${subjName}</strong> |
      المعلم: <strong>${teacherName}</strong> | العام الدراسي: <strong>${esc(DB.set.academicYear || '٢٠٢٦ / ٢٠٢٧')}</strong> |
      تاريخ الإصدار: <strong>${formatDateAr(todayStr())}</strong>
    </p>
  `;
}

function buildGradesSheetHTML(cid, tp, subjId = 1) {
  let ro = roster(cid);
  if (!ro.length) return '<div class="kpi-card">لا يوجد طلاب في هذا الفصل لعرض الكشف.</div>';
  if (tp.rows > 0) ro = ro.slice(0, tp.rows);
  const allTotals = ro.map(s => calcStudentTotal(s.id, subjId).tot);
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
              ${DB.types.map(t => `<th>${esc(t.name)} (${toAr(getWeight(t.id))})</th>`).join('')}
              <th>المجموع (١٠٠)</th>
              <th>التقدير</th>
            </tr>
          </thead>
          <tbody>
            ${pageRows.map(s => {
              const c = calcStudentTotal(s.id, subjId);
              counter++;
              return `
                <tr>
                  <td>${toAr(counter)}</td>
                  <td><strong>${esc(s.name)}</strong></td>
                  <td>${toAr(getEnr(s.id).seat)}</td>
                  ${DB.types.map(t => {
                    const p = calcTypePoints(s.id, t, subjId);
                    return `<td>${p == null ? '—' : fmtDec(p)}</td>`;
                  }).join('')}
                  <td><strong>${fmtDec(c.tot)}</strong></td>
                  <td>${c.g}</td>
                </tr>
              `;
            }).join('')}
          </tbody>
        </table>
      </div>
      ${pi === pages.length - 1 ? `
        <p style="margin-top:12px; font-weight:700; font-size:14px;">
          عدد الطلاب: ${toAr(ro.length)} — أعلى درجة: ${fmtDec(Math.max(...allTotals))} —
          أدنى درجة: ${fmtDec(Math.min(...allTotals))} — متوسط الفصل: ${fmtDec(avgArr(allTotals))}
        </p>
        <div class="sig-row">
          ${tp.foot.split('|').map(sig => `<span>${sig}: ........................</span>`).join('')}
        </div>
      ` : `<p class="helper-text">صفحة ${toAr(pi + 1)} من ${toAr(pages.length)}</p>`}
      <p class="helper-text" style="margin-top:8px;">القالب: ${esc(tp.name)} — النسخة ${toAr(tp.ver)}</p>
    </div>
  `).join('');
}

function buildAttendanceSheetHTML(cid, tp) {
  const ro = roster(cid);
  if (!ro.length) return '<div class="kpi-card">لا يوجد طلاب في هذا الفصل لعرض السجل.</div>';
  const d0 = new Date(todayStr() + 'T12:00:00');
  const sat = addDays(todayStr(), -((d0.getDay() + 1) % 7));
  const weeks = [];
  for (let w = tp.weeks - 1; w >= 0; w--) {
    const start = addDays(sat, -7 * w);
    weeks.push([0, 1, 2, 3, 4, 5].map(i => addDays(start, i)));
  }
  const ds = weeks.flat();
  const studyDaysCount = ds.filter(d => d <= todayStr() && DB.days.some(x => x.date === d)).length;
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
                  <td><strong>${esc(s.name)}</strong></td>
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
          ${tp.foot.split('|').map(sig => `<span>${sig}: ........................</span>`).join('')}
        </div>
      ` : ''}
      <p class="helper-text">القالب: ${esc(tp.name)} — النسخة ${toAr(tp.ver)} — صفحة ${toAr(pi + 1)}</p>
    </div>
  `).join('');
}

function renderTeacherReports() {
  const ty = state.rp === 'a' ? 'a' : 'g';
  const mySubjId = U.subjId || 1;
  const tps = DB.tpl.filter(t => t.type === ty);
  const tp = tps.find(t => t.id == state.tp[ty]) || tps[0];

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
        ${tps.map(t => `<option value="${t.id}" ${t.id == tp.id ? 'selected' : ''}>${esc(t.name)} (نسخة ${toAr(t.ver)})</option>`).join('')}
      </select>
    </div>

    <div class="ok-msg no-print">${esc(state.msg || '')}</div>
    ${ty === 'g' ? buildGradesSheetHTML(state.cid, tp, mySubjId) : buildAttendanceSheetHTML(state.cid, tp)}
  `;
}

function handleIssueReport() {
  const ty = state.rp === 'a' ? 'a' : 'g';
  const tp = DB.tpl.find(t => t.id == state.tp[ty]) || DB.tpl.find(t => t.type === ty);
  DB.issued.push({ cid: state.cid, ty, tpl: tp.name, ver: tp.ver, date: todayStr(), by: U.name });
  auditLog('الكشوف', 'إصدار ' + (ty === 'g' ? 'كشف درجات' : 'سجل غياب') + ' فصل ' + getCls(state.cid).name, '—', tp.name + ' / نسخة ' + tp.ver);
  state.msg = 'سُجّل الإصدار في المخزن D4: ' + tp.name + ' — نسخة ' + toAr(tp.ver);
  saveDB();
  renderApp();
}

function renderTeacherTemplates() {
  const ty = state.tty || 'g';
  const tps = DB.tpl.filter(t => t.type === ty);
  const tp = tps.find(t => t.id == state.tid2) || tps[0];

  return `
    <h1>قوالب المخرجات (متطلب و١٥)</h1>
    <p class="helper-text">القالب بيانات لا كود: عدّل الأسابيع والصفوف والترويسة والتذييل. كل حفظ يرفع رقم النسخة تلقائياً.</p>

    <div class="tabs-bar">
      <button class="tab-pill ${ty === 'g' ? 'active' : ''}" onclick="state.tty='g'; state.tid2=0; state.msg=''; renderApp()">قوالب كشف الدرجات</button>
      <button class="tab-pill ${ty === 'a' ? 'active' : ''}" onclick="state.tty='a'; state.tid2=0; state.msg=''; renderApp()">قوالب سجل الغياب</button>
    </div>

    <div class="kpi-card">
      <div class="form-group">
        <label>اختر القالب للتعديل:</label>
        <select class="form-control" onchange="state.tid2=Number(this.value); state.msg=''; renderApp()">
          ${tps.map(t => `<option value="${t.id}" ${t.id == tp.id ? 'selected' : ''}>${esc(t.name)} — نسخة ${toAr(t.ver)}</option>`).join('')}
        </select>
      </div>

      <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap:12px;">
        <div class="form-group">
          <label>اسم القالب</label>
          <input id="t_name" class="form-control" value="${esc(tp.name)}">
        </div>
        <div class="form-group">
          <label>عدد الأسابيع (١–٦)</label>
          <input id="t_weeks" type="number" class="form-control" value="${tp.weeks}">
        </div>
        <div class="form-group">
          <label>عدد الصفوف (٠ = كل طلاب الفصل)</label>
          <input id="t_rows" type="number" class="form-control" value="${tp.rows}">
        </div>
        <div class="form-group">
          <label>صفوف الصفحة (١٠–٤٠)</label>
          <input id="t_pr" type="number" class="form-control" value="${tp.pr}">
        </div>
      </div>

      <div class="form-group">
        <label>الترويسة أعلى الورقة</label>
        <input id="t_head" class="form-control" value="${esc(tp.head)}">
      </div>
      <div class="form-group">
        <label>التذييل والتواقيع (افصل بينها بـ |)</label>
        <input id="t_foot" class="form-control" value="${esc(tp.foot)}">
      </div>

      <div class="${esc(state.msg && state.msg[0] === '!' ? 'error-msg' : 'ok-msg')}">${esc((state.msg || '').replace(/^!/, ''))}</div>
      <button class="btn btn-primary" onclick="handleSaveTemplate(${tp.id})">حفظ كنسخة جديدة (رفع رقم النسخة)</button>
    </div>
  `;
}

function handleSaveTemplate(id) {
  const o = DB.tpl.find(t => t.id == id);
  const name = document.getElementById('t_name').value.trim();
  const weeks = Number(document.getElementById('t_weeks').value);
  const rows = Number(document.getElementById('t_rows').value);
  const pr = Number(document.getElementById('t_pr').value);
  const head = document.getElementById('t_head').value.trim();
  const foot = document.getElementById('t_foot').value.trim();

  if (!name) { state.msg = '!اسم القالب مطلوب'; renderApp(); return; }
  if (!(weeks >= 1 && weeks <= 6)) { state.msg = '!عدد الأسابيع من ١ إلى ٦'; renderApp(); return; }
  if (!(rows >= 0 && rows <= 60)) { state.msg = '!عدد الصفوف من ٠ إلى ٦٠'; renderApp(); return; }
  if (!(pr >= 10 && pr <= 40)) { state.msg = '!صفوف الصفحة من ١٠ إلى ٤٠'; renderApp(); return; }

  const nt = { ...o, id: ++DB.seq, name, weeks, rows, pr, head, foot, ver: o.ver + 1 };
  DB.tpl.push(nt);
  state.tid2 = nt.id;
  auditLog('قالب مخرجات', nt.name, 'نسخة ' + o.ver, 'نسخة ' + nt.ver);
  state.msg = 'تم حفظ القالب كنسخة جديدة رقم (' + toAr(nt.ver) + ')';
  saveDB();
  renderApp();
}

// =========================================================================
// 5. شاشات الوكيل والمدير (شيت الكنترول المجمع + الأعذار + التسرب + التعميمات)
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
      <h3>${esc(DB.set.schoolName || 'مدرسة النور الإعدادية')} — شيت الرصد المجمع (الكنترول)</h3>
      <p style="text-align:center; font-size:14px; margin:6px 0;">
        الفصل: <strong>${esc(toAr(getCls(state.cid).name))}</strong> — ${esc(getCls(state.cid).grade)} | العام الدراسي: <strong>${esc(DB.set.academicYear || '٢٠٢٦ / ٢٠٢٧')}</strong>
      </p>
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr>
              <th>الترتيب</th>
              <th>اسم الطالب</th>
              <th>رقم الجلوس</th>
              ${subjects.map(sub => `<th>${esc(sub.name)} (١٠٠)</th>`).join('')}
              <th>المجموع الكلي (${toAr(subjects.length * 100)})</th>
              <th>النسبة المئوية</th>
              <th>التقدير العام</th>
            </tr>
          </thead>
          <tbody>
            ${ranked.map((item, idx) => `
              <tr>
                <td><strong>${toAr(idx + 1)}</strong></td>
                <td><strong>${esc(item.s.name)}</strong></td>
                <td>${toAr(getEnr(item.s.id).seat)}</td>
                ${item.all.perSubj.map(p => `<td>${fmtDec(p.tot)}</td>`).join('')}
                <td><strong>${fmtDec(item.all.grandTotal)}</strong></td>
                <td><strong>٪${fmtDec(item.all.pct)}</strong></td>
                <td>${item.all.g}</td>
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
  const pm = avgArr(DB.classes.map(c => classAvg(c.id)));
  return `
    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px;">
      <div>
        <h1>تقرير الفصل والمرحلة</h1>
        <p class="helper-text">مقارنة الفصول بلا حساب يدوي. متوسط المرحلة: <strong>${fmtDec(pm)}</strong></p>
      </div>
      ${U.role === 'manager' ? `<button class="btn btn-primary" onclick="handleManagerApprove()">اعتماد التقرير الرسمي</button>` : ''}
    </div>
    <div class="ok-msg">${esc(state.msg || '')}</div>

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
          ${DB.classes.map(c => {
            const ro = roster(c.id);
            const ab = ro.reduce((s, x) => s + absCount(x.id), 0);
            const att = ro.length ? 100 - (ab / (ro.length * termDays())) * 100 : 100;
            const av = classAvg(c.id);
            const rep = ro.filter(x => absPct(x.id) > DB.set.limit).length;
            const cd = DB.days.filter(d => d.date >= DB.set.termStart && isClassClosed(c.id, d.date)).length;
            const comp = (cd / termDays()) * 100;
            const diff = av - pm;
            return `
              <tr>
                <td><strong>فصل ${esc(toAr(c.name))}</strong></td>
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

function handleManagerApprove() {
  DB.issued.push({ ty: 'm', tpl: 'تقرير الفصول', ver: 1, date: todayStr(), by: U.name });
  auditLog('التقارير', 'اعتماد التقرير الرسمي', '—', formatDateAr(todayStr()));
  state.msg = 'تم اعتماد التقرير الرسمي للمدرسة وتوثيقه في السحابة';
  saveDB();
  renderApp();
}

function renderRepeatedAbsences() {
  const list = frequentAbsentees();
  const atRisk = detectAtRiskStudents();
  const dropouts = detectPeriodDropouts();

  return `
    <h1>المتابعة الوقائية والانضباطية</h1>
    <p class="helper-text">تشمل قائمة المتجاوزين لنسبة الغياب (<strong>${toAr(DB.set.limit)}٪</strong>)، ومؤشر التدخل المبكر لتعثر الطلاب، وتنبيهات التسرب من الحصص.</p>

    ${dropouts.length ? `
      <div class="kpi-card" style="border-inline-start-color:var(--red); background:#fff8f7;">
        <h2 style="color:var(--red);">🚨 تنبيه تسرب من الحصص اليوم</h2>
        ${dropouts.map(d => `
          <div style="margin-top:6px;">
            • الطالب <strong>${esc(d.s.name)}</strong> (فصل ${esc(toAr(getCls(getEnr(d.s.id).cid).name))}): حضر الحصة (${toAr(d.presentPeriod)}) وتغيّب في الحصة (${toAr(d.absentPeriod)}).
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
            <th>التواصل مع ولي الأمر</th>
          </tr>
        </thead>
        <tbody>
          ${list.map(x => `
            <tr>
              <td><strong>${esc(x.s.name)}</strong></td>
              <td>فصل ${esc(toAr(getCls(getEnr(x.s.id).cid).name))}</td>
              <td>${toAr(x.a)}</td>
              <td style="color:var(--red); font-weight:700;">٪${fmtDec(x.p)}</td>
              <td>${lastAbsenceDate(x.s.id) ? formatDateAr(lastAbsenceDate(x.s.id)) : '—'}</td>
              <td>
                <a href="${buildWhatsAppLinkForStudent(x.s.id)}" target="_blank" rel="noopener" class="btn btn-whatsapp btn-sm">
                  💬 إشعار واتساب لولي الأمر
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
              <td><strong>${esc(x.s.name)}</strong></td>
              <td>فصل ${esc(toAr(getCls(getEnr(x.s.id).cid).name))}</td>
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

function renderAgentHome() {
  const list = frequentAbsentees();
  const lateClasses = DB.classes.filter(c => !isClassClosed(c.id));
  const pendingExcuses = (DB.excuseReqs || []).filter(r => r.status === 'pending');

  return `
    ${renderActiveNoticesBanner()}
    <h1>متابعة المرحلة وطلبات الأعذار (الوكيل)</h1>
    <div class="kpi-grid">
      <div class="kpi-card" style="border-inline-start-color: var(--red);">
        <div class="field-label">طلاب فوق حد التنبيه</div>
        <div class="kpi-value">${toAr(list.length)}</div>
      </div>
      <div class="kpi-card" style="border-inline-start-color: var(--amber);">
        <div class="field-label">فصول لم يُغلق رصدها اليوم</div>
        <div class="kpi-value">${toAr(lateClasses.length)}</div>
        <div class="helper-text">${esc(lateClasses.map(c => 'فصل ' + toAr(c.name)).join('، ') || 'جميع الفصول مرصودة')}</div>
      </div>
      <div class="kpi-card" style="border-inline-start-color: var(--turquoise);">
        <div class="field-label">طلبات أعذار أولياء الأمور</div>
        <div class="kpi-value">${toAr(pendingExcuses.length)}</div>
        <div class="helper-text">بانتظار الاعتماد</div>
      </div>
    </div>

    <div class="kpi-card">
      <h2>📩 طلبات أعذار الغياب والاستئذان الواردة من أولياء الأمور</h2>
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
                  <td><strong>${stuName(req.sid)}</strong></td>
                  <td>فصل ${esc(en ? toAr(getCls(en.cid).name) : '—')}</td>
                  <td>${formatDateAr(req.date)}</td>
                  <td><strong>${esc(req.reason)}</strong> ${esc(req.note ? '— ' + req.note : '')}</td>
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

    ${renderRepeatedAbsences()}
  `;
}

function handleDecideExcuse(reqId, decision) {
  const req = (DB.excuseReqs || []).find(r => r.id == reqId);
  if (!req) return;
  req.status = decision;
  if (decision === 'approved') {
    const rec = DB.rec.find(r => r.sid == req.sid && r.date === req.date);
    if (rec) {
      rec.st = 'بعذر';
      rec.reason = req.reason;
    } else {
      DB.rec.push({ id: ++DB.seq, sid: req.sid, uid: U.id, date: req.date, st: 'بعذر', reason: req.reason, note: req.note || '' });
    }
    auditLog('اعتماد عذر', stuName(req.sid) + ' — ' + req.date, 'معلق', 'مقبول (بعذر)');
  } else {
    auditLog('رفض عذر', stuName(req.sid) + ' — ' + req.date, 'معلق', 'مرفوض');
  }
  saveDB(true);
  renderApp();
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
                  <td><strong>${esc(t.name)}</strong></td>
                  <td><input type="number" class="form-control" style="width:90px; min-height:40px;" value="${state.w[i].max}" onchange="state.w[${i}].max=Number(this.value); renderApp()"></td>
                  <td><input type="number" class="form-control" style="width:90px; min-height:40px;" value="${state.w[i].w}" onchange="state.w[${i}].w=Number(this.value); state.msg=''; renderApp()"></td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
        <p class="${sum === 100 ? 'ok-msg' : 'error-msg'}" style="margin-top:10px;">
          مجموع الأوزان: ٪${toAr(sum)} ${sum === 100 ? '— مطابق، يمكن الاعتماد' : '— يجب أن يساوي ٪١٠٠ قبل الاعتماد'}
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
                  <td><strong>${esc(x.n)}</strong></td>
                  <td><input type="number" class="form-control" style="width:90px; min-height:40px;" value="${x.min}" ${i === state.g.length - 1 ? 'disabled' : ''} onchange="state.g[${i}].min=Number(this.value); renderApp()"></td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
        ${gradesValid ? '' : '<p class="error-msg">تداخل بين تقديرين — عدّل الحدود</p>'}
      </div>
    </div>

    <div class="ok-msg">${esc(state.msg || '')}</div>
    <button class="btn btn-primary" style="margin-top:10px;" ${sum === 100 && gradesValid ? '' : 'disabled'} onclick="handleApproveWeights()">اعتماد الأوزان والتقديرات</button>

    <div class="kpi-card" style="margin-top:18px;">
      <h2>قواعد المواظبة والقفل الزمني للرصد</h2>
      <div style="display:flex; gap:16px; flex-wrap:wrap; align-items:center; margin-top:10px;">
        <label>خصم الغياب: <input type="number" class="form-control" style="width:80px; display:inline-block;" value="${DB.rules.abs}" onchange="auditLog('قواعد المواظبة','خصم الغياب',DB.rules.abs,this.value); DB.rules.abs=Number(this.value); saveDB()"></label>
        <label>خصم التأخر: <input type="number" class="form-control" style="width:80px; display:inline-block;" value="${DB.rules.late}" onchange="auditLog('قواعد المواظبة','خصم التأخر',DB.rules.late,this.value); DB.rules.late=Number(this.value); saveDB()"></label>
        <label>حد التنبيه ٪: <input type="number" class="form-control" style="width:80px; display:inline-block;" value="${DB.set.limit}" onchange="auditLog('الإعدادات','حد التنبيه',DB.set.limit,this.value); DB.set.limit=Number(this.value); saveDB()"></label>
        <label style="display:flex; align-items:center; gap:8px; cursor:pointer;">
          <input type="checkbox" style="width:20px; height:20px;" ${DB.set.excExcl ? 'checked' : ''} onchange="auditLog('الإعدادات','استثناء الغياب بعذر',DB.set.excExcl,this.checked); DB.set.excExcl=this.checked; saveDB(); renderApp()">
          استثناء الغياب بعذر من العدّ
        </label>
      </div>

      <div style="border-top:1px dashed var(--border); margin-top:14px; padding-top:14px; display:flex; gap:14px; flex-wrap:wrap; align-items:center;">
        <label style="display:flex; align-items:center; gap:8px; cursor:pointer;">
          <input type="checkbox" style="width:20px; height:20px;" ${DB.set.timeLockEnabled ? 'checked' : ''} onchange="DB.set.timeLockEnabled=this.checked; auditLog('القفل الزمني','تفعيل القفل',!this.checked,this.checked); saveDB(); renderApp()">
          <strong>تفعيل القفل الزمني للرصد اليومي</strong>
        </label>
        <label>من الساعة: <input type="time" class="form-control" style="width:130px; display:inline-block;" value="${DB.set.lockStart || '07:00'}" onchange="DB.set.lockStart=this.value; saveDB()"></label>
        <label>إلى الساعة: <input type="time" class="form-control" style="width:130px; display:inline-block;" value="${DB.set.lockEnd || '15:00'}" onchange="DB.set.lockEnd=this.value; saveDB()"></label>
      </div>
    </div>
  `;
}

function handleApproveWeights() {
  if (state.w.some(x => !(x.max > 0))) {
    state.msg = '!الدرجة العظمى يجب أن تكون أكبر من صفر';
    renderApp();
    return;
  }
  state.w.forEach(x => {
    const o = DB.wts.find(w => w.t == x.t);
    const t = DB.types.find(y => y.id == x.t);
    if (o.w != x.w) auditLog('وزن التقييم', t.name, o.w, x.w);
    if (t.max != x.max) auditLog('الدرجة العظمى', t.name, t.max, x.max);
    o.w = x.w;
    t.max = x.max;
  });
  state.g.forEach((x, i) => {
    if (DB.grades[i].min != x.min) auditLog('جدول التقديرات', x.n, DB.grades[i].min, x.min);
  });
  DB.grades = state.g.map(x => ({ ...x }));
  state.w = null;
  state.g = null;
  state.msg = 'تم اعتماد الأوزان والتقديرات وتسجيل التعديلات في السحابة';
  saveDB();
  renderApp();
}

function renderManagerNotices() {
  const notices = (DB.notices || []).slice().reverse();
  const staffCount = DB.users.filter(u => u.role === 'teacher' || u.role === 'agent').length;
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
      <div class="ok-msg">${esc(state.msg || '')}</div>
      <button class="btn btn-primary" onclick="handlePublishNotice()">نشر التعميم لجميع المعلمين</button>
    </div>

    <div class="table-card" style="margin-top:18px;">
      <table class="rasd-table">
        <thead><tr><th>التاريخ</th><th>العنوان</th><th>التفاصيل</th><th>تأكيد الاطلاع</th></tr></thead>
        <tbody>
          ${notices.map(n => `
            <tr>
              <td>${formatDateAr(n.date)}</td>
              <td><strong>${esc(n.title)}</strong></td>
              <td>${esc(n.body)}</td>
              <td>${statusBadge(`${toAr((n.ackBy || []).length)} / ${toAr(staffCount)} اطلعوا`, 'blue')}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
  `;
}

function handlePublishNotice() {
  const title = document.getElementById('not_title').value.trim();
  const body = document.getElementById('not_body').value.trim();
  if (!title || !body) return;
  DB.notices = DB.notices || [];
  DB.notices.push({ id: ++DB.seq, title, body, by: U.name, date: todayStr(), ackBy: [] });
  auditLog('التعميمات', 'نشر تعميم', '—', title);
  state.msg = 'تم نشر التعميم الإداري بنجاح';
  saveDB(true);
  renderApp();
}

function renderManagerDashboard() {
  const cs = DB.classes;
  const rc = DB.rec.filter(r => r.date === todayStr());
  const closedClasses = cs.filter(c => isClassClosed(c.id));
  const stN = closedClasses.reduce((s, c) => s + roster(c.id).length, 0);
  const ab = rc.filter(r => r.st === 'غائب' || r.st === 'بعذر').length;
  const allActive = DB.students.filter(s => s.st === 'نشط');

  const bars = cs.map(c => {
    const ro = roster(c.id);
    const v = ro.length ? ro.reduce((s, x) => s + absCount(x.id), 0) / (ro.length * termDays()) * 100 : 0;
    return { l: 'فصل ' + toAr(c.name), v };
  });
  const maxBar = Math.max(...bars.map(b => b.v), 1);

  const mon = [];
  for (let i = 5; i >= 0; i--) {
    const d = new Date(todayStr() + 'T12:00:00');
    d.setDate(1);
    d.setMonth(d.getMonth() - i);
    const ym = ymd(d).slice(0, 7);
    const sd = DB.days.filter(x => x.date.startsWith(ym)).length;
    if (sd && allActive.length) {
      const a = DB.rec.filter(r => r.date.startsWith(ym) && (r.st === 'غائب' || r.st === 'بعذر')).length;
      mon.push({ l: MONTHS_AR[d.getMonth()], v: a / (allActive.length * sd) * 100 });
    }
  }
  const maxLine = Math.max(...mon.map(m => m.v), 1);

  return `
    <h1>مؤشرات ${esc(DB.set.schoolName || 'المدرسة')}</h1>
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
        <div class="error-msg">${esc(cs.filter(c => !isClassClosed(c.id)).map(c => 'فصل ' + toAr(c.name) + ' لم يُرصد').join('، '))}</div>
      </div>
      <div class="kpi-card" style="border-inline-start-color: var(--red);">
        <div class="field-label">طلاب فوق حد التنبيه</div>
        <div class="kpi-value">${toAr(frequentAbsentees().length)}</div>
      </div>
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
              <text x="${x + 25}" y="172" text-anchor="middle" font-size="13" font-weight="bold" fill="#12283A">${b.l}</text>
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
                <text x="${p[0]}" y="172" text-anchor="middle" font-size="12" fill="#12283A">${mon[i].l}</text>
              `).join('');
          })() : '<text x="160" y="95" text-anchor="middle" font-size="14" fill="#526775">لا توجد سجلات كافية للرسم بعد</text>'}
        </svg>
      </div>
    </div>
  `;
}

// =========================================================================
// 6. شاشات مسؤول النظام (الطلاب + QR + المعلمون + المدرسة + التدقيق + الترحيل والأرشفة)
// =========================================================================
function renderAdminStudents() {
  const ro = roster(state.cid);
  const im = state.imp;

  return `
    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px;">
      <div>
        <h1>بيانات الطلاب والفصول</h1>
        <p class="helper-text">الصلاحية إدارية فقط: رقم الجلوس فريد داخل المدرسة وهو مفتاح دخول ولي الأمر.</p>
      </div>
      <div style="display:flex; gap:10px; align-items:center;">
        ${classSelectorHTML(false)}
        <strong>${toAr(ro.length)} طالباً</strong>
        <button class="btn btn-secondary btn-sm" onclick="goView('qrcards')">🪪 طباعة بطاقات QR للفصل</button>
      </div>
    </div>

    <div class="table-card">
      <table class="rasd-table">
        <thead>
          <tr>
            <th>اسم الطالب</th>
            <th>رقم الجلوس</th>
            <th>تاريخ الميلاد</th>
            <th>هاتف ولي الأمر</th>
            <th>كود الدخول</th>
            <th>إجراءات</th>
          </tr>
        </thead>
        <tbody>
          ${ro.length ? (() => { const pg = pageSlice('stu', ro); state._stuPg = pg; return pg.rows; })().map(s => {
            const p = DB.parents.find(x => x.id == s.id);
            return `
              <tr>
                <td><strong>${esc(s.name)}</strong></td>
                <td>${toAr(getEnr(s.id).seat)}</td>
                <td>${esc(toAr(s.dob))}</td>
                <td>
                  <input type="text" class="form-control" style="width:140px; min-height:36px; font-size:15px;"
                    value="${esc(p && p.phone ? p.phone : '')}" placeholder="010..."
                    onchange="handleUpdateParentPhone(${s.id}, this.value)">
                </td>
                <td>${p ? statusBadge(toAr(p.code), 'blue') : '—'}</td>
                <td style="display:flex; gap:6px; flex-wrap:wrap;">
                  <a href="${buildWhatsAppLinkForStudent(s.id)}" target="_blank" rel="noopener" class="btn btn-whatsapp btn-sm">💬 إرسال الكود</a>
                  <button class="btn btn-secondary btn-sm" onclick="handleMoveStudent(${s.id}, 'move')">↔️ نقل</button>
                  <button class="btn btn-secondary btn-sm" onclick="handleMoveStudent(${s.id}, 'promote')">⬆️ ترقية</button>
                  <button class="btn btn-secondary btn-sm" onclick="handleArchiveStudent(${s.id})">أرشفة</button>
                </td>
              </tr>
            `;
          }).join('') : '<tr><td colspan="6">لا يوجد طلاب في هذا الفصل بعد. أضف طلاباً من النماذج أدناه.</td></tr>'}
        </tbody>
      </table>
      ${pagerHTML('stu', state._stuPg)}
    </div>

    <div class="kpi-card" style="margin-top:20px; border-inline-start-color: var(--amber);">
      <h2>إعادة فتح رصد يوم مغلق</h2>
      <p class="helper-text" style="margin-bottom:10px;">إجراء إداري مسجّل في سجل العمليات: يفتح اليوم لتصحيح الأخطاء فقط. يُطلب سبب إلزامي.</p>
      <div style="display:flex; gap:10px; flex-wrap:wrap; align-items:end;">
        <div class="form-group" style="margin-bottom:0;">
          <label>الفصل</label>
          <select id="ro_cls" class="form-control" style="min-width:150px;">
            ${DB.classes.map(c => `<option value="${c.id}">فصل ${esc(toAr(c.name))}</option>`).join('')}
          </select>
        </div>
        <div class="form-group" style="margin-bottom:0;">
          <label>التاريخ</label>
          <input id="ro_date" type="date" class="form-control" value="${todayStr()}" max="${todayStr()}">
        </div>
        <div class="form-group" style="margin-bottom:0; flex:1; min-width:200px;">
          <label>سبب إعادة الفتح (إلزامي)</label>
          <input id="ro_reason" class="form-control" placeholder="مثال: تصحيح خطأ في رصد فصل ١/٢">
        </div>
        <button class="btn btn-secondary" onclick="handleReopenAttendance()">🔓 إعادة الفتح</button>
      </div>
    </div>

    <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap:16px; margin-top:20px;">
      <div class="kpi-card">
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
          <input id="a_dob" type="date" class="form-control" max="${todayStr()}" value="2012-05-15">
        </div>
        <div class="${esc(state.msg && state.msg[0] === '!' ? 'error-msg' : 'ok-msg')}">${esc((state.msg || '').replace(/^!/, ''))}</div>
        <button class="btn btn-primary" onclick="handleAddStudent()">حفظ الطالب وإصدار الكود</button>
      </div>

      <div class="kpi-card">
        <h2>استيراد قائمة فصل (فحص قبل الحفظ)</h2>
        <p class="helper-text" style="margin-bottom:8px;">سطر لكل طالب: <code>الاسم، رقم الجلوس، الهاتف (اختياري)</code></p>
        <textarea id="imp" class="form-control" style="min-height:110px; font-size:15px;">${esc(state.impTxt || 'سلمى حسن علي,7001,01012345678\nكريم وائل نبيل,7002,01112345678')}</textarea>
        <div style="display:flex; gap:10px; margin-top:10px;">
          <button class="btn btn-secondary" onclick="handleCheckImport()">فحص القائمة</button>
          ${im ? `<button class="btn btn-primary" ${im.ok.length ? '' : 'disabled'} onclick="handleConfirmImport()">تأكيد حفظ المقبول (${toAr(im.ok.length)})</button>` : ''}
        </div>
        ${im ? `
          <div style="margin-top:10px;">
            <div class="ok-msg">سيُضاف: ${toAr(im.ok.length)} — سيُرفض: ${toAr(im.bad.length)}</div>
            ${im.bad.map(b => `<div class="error-msg">• ${b[0]} — (${b[1]})</div>`).join('')}
          </div>
        ` : ''}
      </div>
    </div>
  `;
}

// إعادة فتح يوم رصد مغلق: مسؤول النظام فقط، مع سبب إلزامي في سجل العمليات
function handleReopenAttendance() {
  if (!U || U.role !== 'admin') { state.msg = '!إعادة الفتح من صلاحية مسؤول النظام'; renderApp(); return; }
  const cid = Number(document.getElementById('ro_cls').value);
  const date = document.getElementById('ro_date').value;
  const reason = document.getElementById('ro_reason').value.trim();
  if (!date) { state.msg = '!اختر التاريخ'; renderApp(); return; }
  if (reason.length < 5) { state.msg = '!سبب إعادة الفتح إلزامي (٥ أحرف على الأقل)'; renderApp(); return; }
  const key = cid + '_' + date;
  if (!DB.closed[key]) { state.msg = '!هذا اليوم غير مغلق أصلاً'; renderApp(); return; }
  delete DB.closed[key];
  auditLog('إعادة فتح رصد', 'فصل ' + getCls(cid).name + ' — ' + formatDateAr(date), 'مغلق', 'مفتوح — السبب: ' + reason);
  state.msg = 'تم إعادة فتح رصد ' + formatDateAr(date) + ' لفصل ' + getCls(cid).name;
  saveDB(true);
  renderApp();
}

function handleUpdateParentPhone(sid, phoneVal) {
  const p = DB.parents.find(x => x.id == sid);
  if (p) {
    p.phone = phoneVal.trim();
    saveDB();
  }
}

function addStudentRecord(nm, seat, dob, phone = '') {
  const id = ++DB.seq;
  // كود عشوائي ٦ أرقام بدل متسلسل يمكن تخمينه من كود طالب آخر
  let code = '';
  do { code = String(100000 + (window.crypto.getRandomValues(new Uint32Array(1))[0] % 900000)); }
  while (DB.parents.some(p => p.code === code));
  DB.students.push({ id, name: nm, dob, st: 'نشط' });
  DB.enr.push({ sid: id, cid: state.cid, seat: Number(seat) });
  DB.parents.push({ id, name: 'ولي أمر ' + nm.split(' ').pop(), phone: phone.trim(), code });
  DB.ps.push({ pid: id, sid: id, main: true });
  auditLog('الطلاب', nm, '—', 'رقم الجلوس ' + seat + ' (كود: ' + code + ')');
}

function handleAddStudent() {
  const nm = document.getElementById('a_nm').value.trim();
  const seat = document.getElementById('a_seat').value.trim();
  const phone = document.getElementById('a_phone').value.trim();
  const dob = document.getElementById('a_dob').value;
  state.msg = '';

  if (nm.length < 3 || nm.length > 60) { state.msg = '!اسم الطالب من ٣ إلى ٦٠ حرفاً'; renderApp(); return; }
  if (!/^\d{4}$/.test(seat)) { state.msg = '!رقم الجلوس يجب أن يكون أربعة أرقام'; renderApp(); return; }
  if (DB.enr.some(e => String(e.seat) === seat)) { state.msg = '!رقم الجلوس مستخدم بالفعل — اختر رقماً آخر'; renderApp(); return; }
  if (!dob || dob > todayStr()) { state.msg = '!تاريخ ميلاد صحيح لا يتجاوز اليوم'; renderApp(); return; }

  addStudentRecord(nm, seat, dob, phone);
  state.msg = 'تم حفظ الطالب وإصدار كود ولي الأمر في السحابة';
  saveDB();
  renderApp();
}

// نقل طالب إلى فصل آخر (يُستخدم للنقل والترقية الفردية)
function handleMoveStudent(sid, kind) {
  const s = getStu(sid);
  const en = getEnr(sid);
  if (!s || !en) return;
  const options = DB.classes.filter(c => c.id != en.cid);
  if (!options.length) { state.msg = '!لا يوجد فصل آخر متاح'; renderApp(); return; }
  const list = options.map(c => c.id + ' = ' + c.name + ' (' + c.grade + ')').join('\n');
  const ans = prompt((kind === 'promote' ? 'ترقية ' : 'نقل ') + s.name + ' إلى أي فصل؟\n' + list, String(options[0].id));
  if (!ans) return;
  const target = DB.classes.find(c => String(c.id) === String(ans).trim());
  if (!target) { state.msg = '!رقم الفصل غير صحيح'; renderApp(); return; }
  const oldCls = getCls(en.cid);
  en.cid = target.id;
  auditLog(kind === 'promote' ? 'ترقية طالب' : 'نقل طالب', s.name, 'فصل ' + oldCls.name, 'فصل ' + target.name);
  state.msg = 'تم ' + (kind === 'promote' ? 'ترقية' : 'نقل') + ' ' + s.name + ' إلى فصل ' + target.name;
  saveDB(true);
  renderApp();
}

function handleArchiveStudent(sid) {
  const s = getStu(sid);
  if (!s) return;
  s.st = 'مؤرشف';
  auditLog('الطلاب', s.name, 'نشط', 'مؤرشف');
  state.msg = 'تمت أرشفة الطالب: ' + s.name;
  saveDB();
  renderApp();
}

function handleCheckImport() {
  state.impTxt = document.getElementById('imp').value;
  const ok = [], bad = [], seen = {};
  state.impTxt.split('\n').map(l => l.trim()).filter(Boolean).forEach(l => {
    const p = l.split(/[,،\t]/).map(x => x.trim());
    const nm = p[0], seat = p[1] || '', phone = p[2] || '';
    if (nm.length < 3 || nm.length > 60) { bad.push([l, 'اسم غير صالح']); return; }
    if (!/^\d{4}$/.test(seat)) { bad.push([l, 'رقم جلوس غير صالح']); return; }
    if (DB.enr.some(e => String(e.seat) === seat) || seen[seat]) { bad.push([l, 'رقم الجلوس مكرر']); return; }
    seen[seat] = true;
    ok.push([nm, seat, phone]);
  });
  state.imp = { ok, bad };
  renderApp();
}

function handleConfirmImport() {
  state.imp.ok.forEach(x => addStudentRecord(x[0], x[1], '2012-01-01', x[2]));
  state.imp = null;
  state.impTxt = '';
  state.msg = 'تم استيراد الطلاب المقبولين وحفظهم في السحابة';
  saveDB();
  renderApp();
}

// الأرشيف: الطلاب المؤرشفون + استعادة فردية، وأعوام مؤرشفة
function renderAdminArchive() {
  const archived = (DB.students || []).filter(s => s.st === 'مؤرشف');
  const years = DB.archives || [];
  return `
    <div>
      <h1>الأرشيف والاستعادة</h1>
      <p class="helper-text">الطلاب المؤرشفون يختفون من الفصول والشاشات، وهنا يمكن استعادتهم أو مراجعة أعوام سابقة.</p>
    </div>

    <div class="kpi-card">
      <h2>الطلاب المؤرشفون (${toAr(archived.length)})</h2>
      <div class="table-card">
        <table class="rasd-table">
          <thead><tr><th>اسم الطالب</th><th>الفصل السابق</th><th>رقم الجلوس</th><th>إجراء</th></tr></thead>
          <tbody>
            ${archived.length ? (() => { const pg = pageSlice('arch', archived); state._archPg = pg; return pg.rows; })().map(s => {
              const en = (DB.enr || []).find(e => e.sid == s.id);
              return `
                <tr>
                  <td><strong>${esc(s.name)}</strong></td>
                  <td>${en ? 'فصل ' + esc(toAr(getCls(en.cid).name)) : '—'}</td>
                  <td>${en ? esc(toAr(en.seat)) : '—'}</td>
                  <td><button class="btn btn-primary btn-sm" onclick="handleRestoreStudent(${s.id})">↩️ استعادة</button></td>
                </tr>
              `;
            }).join('') : '<tr><td colspan="4">لا يوجد طلاب مؤرشفون.</td></tr>'}
          </tbody>
        </table>
        ${pagerHTML('arch', state._archPg)}
      </div>
    </div>

    <div class="kpi-card" style="margin-top:16px;">
      <h2>الأعوام الدراسية المؤرشفة (${toAr(years.length)})</h2>
      <div class="table-card">
        <table class="rasd-table">
          <thead><tr><th>العام</th><th>تاريخ الأرشفة</th><th>عدد الطلاب</th><th>عدد سجلات الغياب</th></tr></thead>
          <tbody>
            ${years.length ? years.slice().reverse().map(a => `
              <tr>
                <td><strong>${esc(a.year)}</strong></td>
                <td>${a.archivedAt ? formatDateAr(a.archivedAt) : '—'}</td>
                <td>${esc(toAr(a.studentsCount))}</td>
                <td>${esc(toAr(a.recordsCount))}</td>
              </tr>
            `).join('') : '<tr><td colspan="4">لا توجد أعوام مؤرشفة.</td></tr>'}
          </tbody>
        </table>
      </div>
      <p class="helper-text" style="margin-top:10px;">ملخص الأعوام يُحفظ داخل المستند؛ استعادة عام كامل تتم من ملف النسخة الاحتياطية JSON.</p>
    </div>
  `;
}

function handleRestoreStudent(sid) {
  const s = getStu(sid);
  if (!s) return;
  if (U.role !== 'admin') return;
  s.st = 'نشط';
  auditLog('الطلاب', s.name, 'مؤرشف', 'نشط');
  state.msg = 'تمت استعادة الطالب: ' + s.name;
  saveDB(true);
  renderApp();
}

function renderAdminQRCards() {
  const ro = roster(state.cid);
  const cls = getCls(state.cid);
  const schoolName = DB.set.schoolName || 'مدرسة النور الإعدادية';
  const baseUrl = window.location.origin + window.location.pathname;

  return `
    <div class="no-print" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;">
      <div>
        <h1>بطاقات دخول أولياء الأمور (QR Code)</h1>
        <p class="helper-text">اطبع البطاقات ووزّعها على الطلاب في بداية العام ليسهل على ولي الأمر مسح الكود ومتابعة ابنه فوراً.</p>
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
          const par = DB.parents.find(x => x.id == s.id);
          const code = par ? par.code : '—';
          // لا يُدرَج الكود في الرابط: رقم الجلوس فقط وبصيغة hash لا تُرسل للسيرفر
          const directLink = `${baseUrl}#seat=${en.seat}`;
          const qrImgUrl = `https://api.qrserver.com/v1/create-qr-code/?size=110x110&data=${encodeURIComponent(directLink)}`;
          return `
            <div class="qr-card-item">
              <div class="qr-card-info">
                <div class="qr-card-school">${schoolName} — بوابة «رصد» لولي الأمر</div>
                <div style="font-size:16px; font-weight:800; color:var(--navy);">${esc(s.name)}</div>
                <div style="font-size:13px; color:var(--text-muted);">${esc(cls.grade)} — فصل ${esc(toAr(cls.name))}</div>
                <div class="qr-card-code-box">
                  رقم الجلوس: <strong>${toAr(en.seat)}</strong> &nbsp;|&nbsp; الكود: <strong style="color:var(--teal-dark);">${toAr(code)}</strong>
                </div>
              </div>
              <div style="text-align:center;">
                <img src="${qrImgUrl}" alt="QR" width="92" height="92" style="width:92px; height:92px; border:1px solid var(--border); border-radius:6px; padding:2px; background:#fff;">
                <div style="font-size:10px; color:var(--text-muted);">امسح للدخول</div>
              </div>
            </div>
          `;
        }).join('')}
      </div>
    ` : '<div class="kpi-card" style="margin-top:16px;">لا يوجد طلاب مسجلون في هذا الفصل بعد.</div>'}
  `;
}

function renderAdminStaff() {
  return `
    <div>
      <h1>إدارة المعلمين والمستخدمين</h1>
      <p class="helper-text">إنشاء حسابات حقيقية للمدرسين والوكيل والمدير، وتحديد المادة والفصول المسندة لكل معلم.</p>
      ${Auth.plaintextCount() ? `
        <div class="error-msg" style="margin-top:10px;">
          ⚠️ يوجد ${toAr(Auth.plaintextCount())} حساباً ما زالت كلمة مروره صريحة في قاعدة البيانات (وضع قديم).
          <button class="btn btn-secondary btn-sm" style="margin-inline-start:8px;" onclick="handleMigratePasswords()">🔐 تشفير كلمات المرور الآن</button>
        </div>
      ` : ''}
      <div class="ok-msg" style="margin-top:10px;">${esc(state.msg || '')}</div>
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
          ${DB.users.map(u => {
            const isActive = u.active !== false;
            const assignedClasses = u.role === 'teacher'
              ? (Array.isArray(u.classIds) && u.classIds.length
                  ? u.classIds.map(cid => toAr((getCls(cid) || {}).name || '')).filter(Boolean).join('، ')
                  : 'جميع الفصول')
              : '—';
            const subjStr = u.role === 'teacher' ? `(${esc(getSubj(u.subjId).name)}) — ` : '';
            return `
              <tr>
                <td><strong>${esc(u.name)}</strong></td>
                <td dir="ltr" style="text-align:right; font-family:monospace;">${esc(u.login)}</td>
                <td>${ROLE_TITLES[u.role] || u.role}</td>
                <td style="font-size:15px;">${subjStr}${assignedClasses}</td>
                <td>${isActive ? statusBadge('نشط', 'green') : statusBadge('موقوف', 'red')}</td>
                <td style="display:flex; gap:6px; flex-wrap:wrap;">
                  <button class="btn btn-secondary btn-sm" onclick="handleResetUserPassword(${u.id})">🔑 تغيير كلمة المرور</button>
                  ${u.id !== U.id ? `
                    <button class="btn ${isActive ? 'btn-danger' : 'btn-primary'} btn-sm" onclick="handleToggleUserActive(${u.id})">
                      ${isActive ? 'إيقاف' : 'تفعيل'}
                    </button>
                  ` : ''}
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
          <label>اسم الدخول (بالإنجليزية بدون مسافات) <span class="required-star">*</span></label>
          <input id="u_login" class="form-control" dir="ltr" placeholder="mohamed.mahmoud">
        </div>
        <div class="form-group">
          <label>كلمة المرور (٦ أحرف فأكثر) <span class="required-star">*</span></label>
          <input id="u_pw" type="password" class="form-control" autocomplete="new-password" placeholder="٨ أحرف على الأقل">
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
              ${(DB.subj || []).map(s => `<option value="${s.id}">${esc(s.name)}</option>`).join('')}
            </select>
          </div>
          <div class="form-group" style="margin-bottom:0;">
            <label>الفصول المسندة للمعلم:</label>
            <div style="display:flex; gap:12px; flex-wrap:wrap; margin-top:8px;">
              ${DB.classes.map(c => `
                <label style="display:inline-flex; align-items:center; gap:6px; cursor:pointer; font-size:15px;">
                  <input type="checkbox" class="u-cls-chk" value="${c.id}" checked style="width:18px; height:18px;">
                  فصل ${esc(toAr(c.name))}
                </label>
              `).join('')}
            </div>
          </div>
        </div>
      </div>

      <div class="${esc(state.msg && state.msg[0] === '!' ? 'error-msg' : 'ok-msg')}">${esc((state.msg || '').replace(/^!/, ''))}</div>
      <button class="btn btn-primary" onclick="handleCreateStaffUser()">حفظ الحساب الجديد في السحابة</button>
    </div>
  `;
}

async function handleCreateStaffUser() {
  const name = document.getElementById('u_name').value.trim();
  const login = document.getElementById('u_login').value.trim();
  const pw = document.getElementById('u_pw').value.trim();
  const role = document.getElementById('u_role').value;
  state.msg = '';

  if (name.length < 3) { state.msg = '!يرجى كتابة الاسم الكامل للموظف'; renderApp(); return; }
  if (login.length < 4 || login.length > 30 || login.includes(' ')) { state.msg = '!اسم الدخول يجب أن يكون من ٤ إلى ٣٠ حرفاً بدون مسافات'; renderApp(); return; }
  if (DB.users.some(u => u.login.toLowerCase() === login.toLowerCase())) { state.msg = '!اسم الدخول مستخدم بالفعل — اختر اسماً آخر'; renderApp(); return; }
  if (pw.length < 8) { state.msg = '!كلمة المرور يجب أن تكون ٨ أحرف على الأقل'; renderApp(); return; }

  const newUser = {
    id: ++DB.seq,
    name,
    login,
    role,
    active: true
  };

  if (role === 'teacher') {
    newUser.subjId = Number(document.getElementById('u_subj').value);
    const checked = Array.from(document.querySelectorAll('.u-cls-chk:checked')).map(el => Number(el.value));
    newUser.classIds = checked.length ? checked : DB.classes.map(c => c.id);
  }

  // تُخزَّن بصمة PBKDF2 فقط — لا كلمة مرور صريحة في قاعدة البيانات
  Object.assign(newUser, await makeCredential(pw));
  DB.users.push(newUser);
  auditLog('المستخدمون', 'إضافة ' + ROLE_TITLES[role], '—', name + ' (' + login + ')');
  state.msg = 'تم إنشاء حساب (' + name + ') بنجاح وحفظه في السحابة';
  saveDB(true);
  renderApp();
}

// تغيير كلمة المرور للحساب الحالي (تُخزَّن بصمة فقط)
async function handleChangeOwnPassword() {
  if (!U) return;
  const p1 = prompt('كلمة المرور الجديدة (' + U.name + ') — ٨ أحرف على الأقل:');
  if (!p1) return;
  if (p1.length < 8) { alert('كلمة المرور يجب أن تكون ٨ أحرف على الأقل'); return; }
  const p2 = prompt('أعد كتابة كلمة المرور الجديدة للتأكيد:');
  if (p1 !== p2) { alert('الكلمتان غير متطابقتين'); return; }
  const res = await Auth.setPassword(U.id, p1);
  if (!res.ok) { alert(res.error); return; }
  U.mustChangePw = false;
  auditLog('المستخدمون', 'تغيير كلمة المرور', U.login, 'بواسطة صاحب الحساب');
  saveDB(true);
  alert('تم تحديث كلمة المرور');
  renderApp();
}

// إعادة تعيين كلمة المرور: تُولَّد مؤقتاً وتُعرض مرة واحدة للمسؤول ثم تُخزَّن بصمتها فقط
async function handleResetUserPassword(uid) {
  const u = DB.users.find(x => x.id == uid);
  if (!u) return;
  if (U.role !== 'admin') { state.msg = '!إعادة التعيين من صلاحية مسؤول النظام'; renderApp(); return; }
  const tmp = Auth.tempPassword();
  const res = await Auth.setPassword(u.id, tmp);
  if (!res.ok) { state.msg = '!' + res.error; renderApp(); return; }
  u.mustChangePw = true;
  auditLog('المستخدمون', 'إعادة تعيين كلمة مرور', u.login, 'كلمة مرور مؤقتة');
  state.msg = 'كلمة المرور المؤقتة للمستخدم (' + u.name + '): ' + tmp + ' — انسخها الآن، لن تُعرض مرة أخرى.';
  saveDB(true);
  renderApp();
}

// ترحيل كلمات المرور الصريحة القديمة إلى بصمات (إجراء صريح من المسؤول)
async function handleMigratePasswords() {
  if (U.role !== 'admin') return;
  const n = Auth.plaintextCount();
  if (!n) { state.msg = 'لا توجد كلمات مرور صريحة متبقية'; renderApp(); return; }
  if (!confirm('سيتم تحويل ' + toAr(n) + ' كلمة مرور صريحة إلى بصمات مشفّرة وحذف النص الصريح من قاعدة البيانات. المستخدمون يدخلون بكلماتهم الحالية كما هي. هل تريد المتابعة؟')) return;
  const list = await Auth.migrateAllPlaintext();
  auditLog('الأمان', 'ترحيل كلمات المرور', n + ' حساب', 'بصمات PBKDF2');
  state.msg = 'تم تشفير كلمات مرور ' + toAr(list.length) + ' حساباً وحذف النص الصريح';
  saveDB(true);
  renderApp();
}

function handleToggleUserActive(uid) {
  const u = DB.users.find(x => x.id == uid);
  if (!u) return;
  const nextState = u.active === false ? true : false;
  u.active = nextState;
  auditLog('المستخدمون', u.name, nextState ? 'موقوف' : 'نشط', nextState ? 'نشط' : 'موقوف');
  state.msg = `تم ${nextState ? 'تفعيل' : 'إيقاف'} حساب: ${u.name}`;
  saveDB(true);
  renderApp();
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
          <input id="sch_name" class="form-control" value="${esc(DB.set.schoolName || 'مدرسة النور الإعدادية')}">
        </div>
        <div class="form-group">
          <label>العام الدراسي</label>
          <input id="sch_year" class="form-control" value="${esc(DB.set.academicYear || '٢٠٢٦ / ٢٠٢٧')}">
        </div>
      </div>
      <button class="btn btn-primary" onclick="handleSaveSchoolIdentity()">حفظ بيانات المدرسة</button>
      <div class="ok-msg">${esc(state.msg || '')}</div>
    </div>

    <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap:16px; margin-top:16px;">
      <div class="kpi-card">
        <h2>الفصول الدراسية (${toAr(DB.classes.length)})</h2>
        <div class="table-card">
          <table class="rasd-table">
            <thead><tr><th>الفصل</th><th>الصف الدراسي</th><th>الطلاب</th></tr></thead>
            <tbody>
              ${DB.classes.map(c => `
                <tr>
                  <td><strong>فصل ${esc(toAr(c.name))}</strong></td>
                  <td>${esc(c.grade)}</td>
                  <td>${toAr(roster(c.id).length)}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
        <div style="display:flex; gap:8px; margin-top:12px; flex-wrap:wrap;">
          <input id="new_cls_name" class="form-control" style="width:120px;" placeholder="مثال: 1/1">
          <input id="new_cls_grade" class="form-control" style="flex:1; min-width:160px;" value="الصف الأول الإعدادي">
          <button class="btn btn-secondary" onclick="handleAddClass()">+ إضافة فصل</button>
        </div>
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
                  <td><strong>${esc(s.name)}</strong></td>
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
  const name = document.getElementById('sch_name').value.trim();
  const year = document.getElementById('sch_year').value.trim();
  if (!name) return;
  auditLog('إعدادات المدرسة', 'اسم المدرسة', DB.set.schoolName, name);
  DB.set.schoolName = name;
  DB.set.academicYear = year;
  DB.tpl.forEach(t => {
    t.head = name + ' — ' + (t.type === 'g' ? 'إدارة غياب الطلاب ودرجاتهم «رصد»' : 'سجل رصد الغياب');
  });
  const schoolTitleEl = document.getElementById('sidebar-school-title');
  if (schoolTitleEl) schoolTitleEl.textContent = name;
  state.msg = 'تم تحديث اسم المدرسة وترويسات التقارير في السحابة';
  saveDB(true);
  renderApp();
}

function handleAddClass() {
  const name = document.getElementById('new_cls_name').value.trim();
  const grade = document.getElementById('new_cls_grade').value.trim();
  if (!name) return;
  if (DB.classes.some(c => c.name === name)) {
    alert('هذا الفصل موجود بالفعل');
    return;
  }
  const newId = DB.classes.reduce((m, c) => Math.max(m, c.id), 0) + 1;
  DB.classes.push({ id: newId, name, grade: grade || 'الصف الإعدادي', coord: '' });
  auditLog('الفصول', 'إضافة فصل', '—', name);
  state.msg = 'تمت إضافة فصل: ' + name;
  saveDB(true);
  renderApp();
}

function handleAddSubject() {
  const name = document.getElementById('new_subj_name').value.trim();
  if (!name) return;
  DB.subj = DB.subj || [];
  if (DB.subj.some(s => s.name === name)) {
    alert('هذه المادة مضافة بالفعل');
    return;
  }
  const newId = DB.subj.reduce((m, s) => Math.max(m, s.id), 0) + 1;
  DB.subj.push({ id: newId, name });
  auditLog('المواد', 'إضافة مادة', '—', name);
  state.msg = 'تمت إضافة مادة: ' + name;
  saveDB(true);
  renderApp();
}

function renderAdminAudit() {
  return `
    <h1>سجل العمليات (Audit Log — متطلب و١١)</h1>
    <p class="helper-text">كل تعديل مسجل بالقيمة القديمة والجديدة واسم المعدِّل والوقت (آخر ٨٠ عملية).</p>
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
          ${(() => { const pg = pageSlice('audit', DB.audit.slice().reverse()); state._auditPg = pg; return pg.rows; })().map(a => {
            const d = new Date(a.t);
            return `
              <tr>
                <td style="font-size:15px;">${toAr(ymd(d))} ${toAr(d.toTimeString().slice(0, 5))}</td>
                <td><strong>${esc(a.u)}</strong></td>
                <td>${esc(a.tb)}</td>
                <td>${esc(a.f)}</td>
                <td>${esc(a.o)}</td>
                <td style="color:var(--teal-dark); font-weight:700;">${esc(a.n)}</td>
              </tr>
            `;
          }).join('')}
        </tbody>
      </table>
      ${pagerHTML('audit', state._auditPg)}
      <p class="helper-text" style="margin-top:8px;">
        إجمالي السجل: ${esc(toAr(DB.audit.length))} عملية — الأرشيف المضغوط: ${esc(toAr((DB.auditArchive || []).length))} عملية (يحفظ التطبيق آخر ${esc(toAr(AUDIT_CAP))} فقط في المستند).
      </p>
    </div>
  `;
}

// الترحيل السنوي وأرشفة الأعوام + النسخ الاحتياطي
function renderAdminBackup() {
  const archives = DB.archives || [];
  return `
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

    <div class="kpi-card" style="border-inline-start-color:var(--teal-dark); margin-top:16px;">
      <h2>٢. إغلاق العام الدراسي وترحيل الطلاب لعام جديد</h2>
      <p class="helper-text" style="margin-bottom:12px;">
        يحفظ ملخص العام الحالي (${esc(DB.set.academicYear || '٢٠٢٦ / ٢٠٢٧')}) في الأرشيف، ويصفر سجل الغياب والدرجات لبدء العام الجديد مع الإبقاء على كافة الطلاب وأكواد أولياء أمورهم.
      </p>
      <div style="display:flex; gap:10px; flex-wrap:wrap; align-items:center;">
        <input id="next_year_label" class="form-control" style="width:220px;" value="٢٠٢٧ / ٢٠٢٨" placeholder="العام الدراسي الجديد">
        <button class="btn btn-secondary" onclick="handlePromoteAcademicYear()">🎓 أرشفة العام وترحيل الطلاب</button>
      </div>
      ${archives.length ? `
        <div style="margin-top:12px; font-size:14px;">
          <strong>الأعوام المؤرشفة سابقاً:</strong>
          ${archives.map(ar => `<span class="badge badge-blue" style="margin-inline-start:6px;">${ar.year} (${toAr(ar.studentsCount)} طالب)</span>`).join('')}
        </div>
      ` : ''}
    </div>

    <div class="kpi-card" style="border-inline-start-color: var(--red); margin-top:16px;">
      <h2>٣. بدء التشغيل الفعلي (تفريغ الطلاب والغياب التجريبي)</h2>
      <p class="helper-text" style="margin-bottom:12px;">
        عند الانتهاء من التجربة والاستعداد لإدخال بيانات مدرستك الحقيقية، اضغط أدناه لمسح الطلاب التجريبيين والبدء بقاعدة بيانات نظيفة.
      </p>
      <div style="display:flex; gap:12px; flex-wrap:wrap;">
        <button class="btn btn-danger" onclick="startCleanSchoolMode()">🧹 تفريغ البيانات التجريبية والبدء الفعلي</button>
        <button class="btn btn-secondary" onclick="resetCloudSeed()">🔄 استعادة البيانات التجريبية الأصلية (للعرض)</button>
      </div>
      <div class="${esc(state.msg && state.msg[0] === '!' ? 'error-msg' : 'ok-msg')}" style="margin-top:12px;">${esc((state.msg || '').replace(/^!/, ''))}</div>
    </div>
  `;
}

function handlePromoteAcademicYear() {
  const nextYear = document.getElementById('next_year_label').value.trim();
  if (!nextYear) return;
  if (!confirm(`سيتم أرشفة سجلات العام (${DB.set.academicYear}) وتصفير الغياب والدرجات لبدء العام (${nextYear}) مع الإبقاء على الطلاب وأكوادهم. هل تريد المتابعة؟`)) return;

  DB.archives = DB.archives || [];
  DB.archives.push({
    year: DB.set.academicYear || '٢٠٢٦ / ٢٠٢٧',
    archivedAt: todayStr(),
    studentsCount: DB.students.filter(s => s.st === 'نشط').length,
    recordsCount: DB.rec.length
  });

  DB.rec = [];
  DB.periodRec = [];
  DB.excuseReqs = [];
  DB.ass = [];
  DB.closed = {};
  DB.set.academicYear = nextYear;
  DB.set.termStart = todayStr();
  auditLog('الترحيل السنوي', 'بدء عام دراسي جديد', '—', nextYear);
  state.msg = `تمت أرشفة العام السابق وبدء العام الدراسي (${nextYear}) بنجاح!`;
  saveDB(true);
  renderApp();
}

function downloadJSONBackup() {
  const blob = new Blob([JSON.stringify(DB, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `rasd-cloud-backup-${todayStr()}.json`;
  a.click();
  auditLog('النسخ الاحتياطي', 'تصدير ملف JSON', '—', a.download);
  saveDB();
}

function uploadJSONBackup(e) {
  const file = e.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = ev => {
    try {
      const parsed = JSON.parse(ev.target.result);
      if (!parsed.students || !parsed.rec || !parsed.users) throw new Error();
      // ملف قديم قد يحمل كلمات مرور صريحة: تُحذف ولا تُرفع للسحابة
      (parsed.users || []).forEach(u => { if (u.pw !== undefined) { delete u.pw; u.pwHash = null; u.pwSalt = null; } });
      DB = normalizeCloud(parsed);
      DB_SHADOW = null;
      auditLog('النسخ الاحتياطي', 'استعادة من ملف JSON', '—', file.name);
      saveDB(true);
      state.msg = 'تمت استعادة النسخة الاحتياطية ومزامنتها مع السحابة بنجاح!';
      renderApp();
    } catch (err) {
      state.msg = '!ملف النسخة الاحتياطية غير صالح';
      renderApp();
    }
  };
  reader.readAsText(file);
}

// التهيئة صريحة دائماً: لا يكتب التطبيق بيانات تجريبية تلقائياً عند التحميل
async function startCleanSchoolMode() {
  if (U.role !== 'admin') return;
  if (!confirm('سيتم مسح جميع الطلاب والغيابات والدرجات التجريبية والبدء بمدرسة نظيفة تماماً لإدخال بياناتك الحقيقية. هل أنت متأكد؟')) return;
  const res = await seedCloudExplicit('clean', U.id);
  state.msg = res.ok ? 'تم تفريغ البيانات التجريبية بنجاح! يمكنك الآن إضافة المدرسين والطلاب الحقيقيين.' : '!فشل الحفظ: ' + (res.error || '');
  renderApp();
}

async function resetCloudSeed() {
  if (U.role !== 'admin') return;
  if (!confirm('هل أنت متأكد من إعادة ضبط قاعدة البيانات السحابية بالبيانات التجريبية الأصلية؟')) return;
  const res = await seedCloudExplicit('demo', U.id);
  state.msg = res.ok ? 'تمت إعادة تهيئة السحابة بالبيانات التجريبية الأصلية' : '!فشل الحفظ: ' + (res.error || '');
  renderApp();
}

// =========================================================================
// 7. بوابة ولي الأمر (اطلاع على الدرجات والغياب + تقديم عذر غياب إلكتروني)
// =========================================================================
function renderParentView() {
  const s = getStu(P.sid);
  const allSubj = calcStudentAllSubjects(s.id);
  const e = getEnr(s.id);
  const a = absCount(s.id);
  const ls = DB.rec.filter(r => r.sid == s.id && r.st !== 'حاضر').sort((x, y) => y.date.localeCompare(x.date)).slice(0, 8);
  const myReqs = (DB.excuseReqs || []).filter(r => r.sid == s.id).slice().reverse();

  return `
    <div style="max-width:820px; margin:auto;">
      <div class="kpi-card" style="background:var(--navy); color:#fff; border:none;">
        <h1 style="color:#fff;">${esc(s.name)}</h1>
        <p style="color:#cfe0e6;">${esc(getCls(e.cid).grade)} — فصل ${esc(toAr(getCls(e.cid).name))} — رقم الجلوس: <strong>${toAr(e.seat)}</strong></p>
      </div>

      <div class="kpi-grid">
        <div class="kpi-card">
          <div class="field-label">أيام الغياب</div>
          <div class="kpi-value">${toAr(a)} من ${toAr(termDays())}</div>
          <div class="helper-text">نسبة الغياب: <strong>٪${fmtDec(absPct(s.id))}</strong></div>
        </div>
        <div class="kpi-card" style="border-inline-start-color: var(--green);">
          <div class="field-label">النسبة العامة (جميع المواد)</div>
          <div class="kpi-value">٪${fmtDec(allSubj.pct)}</div>
          <div class="helper-text">التقدير العام: <strong>${allSubj.g}</strong></div>
        </div>
      </div>

      <h2>كشف الدرجات التفصيلي حسب المادة</h2>
      <div class="table-card">
        <table class="rasd-table">
          <thead><tr><th>المادة الدراسية</th><th>المجموع الموزون (١٠٠)</th><th>التقدير</th></tr></thead>
          <tbody>
            ${allSubj.perSubj.map(sub => `
              <tr>
                <td><strong>${esc(sub.subjName)}</strong></td>
                <td><strong>${fmtDec(sub.tot)}</strong></td>
                <td>${sub.g}</td>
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
                <td>${esc(r.reason || '—')}</td>
              </tr>
            `).join('') || '<tr><td colspan="3">لا توجد أيام غياب مسجلة للطالب.</td></tr>'}
          </tbody>
        </table>
      </div>

      <div class="kpi-card" style="margin-top:20px; border-inline-start-color:var(--turquoise);">
        <h2>📩 تقديم عذر غياب / طلب استئذان لإدارة المدرسة</h2>
        <p class="helper-text" style="margin-bottom:10px;">يصل الطلب مباشرة إلى وكيل المرحلة لاعتماده وتحويل الغياب إلى «بعذر».</p>
        <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap:12px;">
          <div class="form-group">
            <label>تاريخ الغياب / الاستئذان</label>
            <input id="par_exc_date" type="date" class="form-control" value="${todayStr()}">
          </div>
          <div class="form-group">
            <label>السبب</label>
            <select id="par_exc_reason" class="form-control">
              <option value="عذر طبي">عذر طبي</option>
              <option value="مرض">مرض</option>
              <option value="ظروف أسرية">ظروف أسرية</option>
              <option value="أخرى">أخرى</option>
            </select>
          </div>
          <div class="form-group">
            <label>ملاحظة توضيحية (اختياري)</label>
            <input id="par_exc_note" class="form-control" placeholder="مثال: زيارة طبيب الأسنان">
          </div>
        </div>
        <div class="ok-msg">${esc(state.msg || '')}</div>
        <button class="btn btn-primary" onclick="handleParentSubmitExcuse()">إرسال العذر إلى الوكيل</button>

        ${myReqs.length ? `
          <div style="margin-top:14px;">
            <strong>حالة طلباتك السابقة:</strong>
            ${myReqs.map(r => `
              <div style="font-size:14.5px; margin-top:4px;">
                • ${formatDateAr(r.date)} (${esc(r.reason)}):
                ${r.status === 'pending' ? statusBadge('قيد المراجعة', 'amber') : (r.status === 'approved' ? statusBadge('تم القبول ✓', 'green') : statusBadge('مرفوض', 'red'))}
              </div>
            `).join('')}
          </div>
        ` : ''}
      </div>
    </div>
  `;
}

function handleParentSubmitExcuse() {
  const date = document.getElementById('par_exc_date').value;
  const reason = document.getElementById('par_exc_reason').value;
  const note = document.getElementById('par_exc_note').value.trim();
  if (!date) return;

  DB.excuseReqs = DB.excuseReqs || [];
  DB.excuseReqs.push({
    id: ++DB.seq,
    sid: P.sid,
    date,
    reason,
    note,
    status: 'pending'
  });
  auditLog('طلب عذر ولي أمر', stuName(P.sid) + ' — ' + date, '—', reason);
  state.msg = 'تم إرسال العذر إلى وكيل المرحلة بنجاح!';
  saveDB(true);
  renderApp();
}

// مهلة الجلسة: خروج تلقائي بعد ٣٠ دقيقة بلا نشاط (التغييرات المعلّقة تبقى في الطابور)
const SESSION_IDLE_MS = 30 * 60 * 1000;
let lastActivityAt = Date.now();
['click', 'keydown', 'touchstart', 'mousemove'].forEach(ev =>
  document.addEventListener(ev, () => { lastActivityAt = Date.now(); }, { passive: true })
);
setInterval(() => {
  if (!U && !P) return;
  if (Date.now() - lastActivityAt < SESSION_IDLE_MS) return;
  Session.clear();
  U = null;
  P = null;
  state.msg = '';
  state.err = '';
  const shell = document.getElementById('app-shell');
  const login = document.getElementById('login-screen');
  if (shell) shell.style.display = 'none';
  if (login) login.style.display = 'flex';
  const errEl = document.getElementById('staff-login-error');
  if (errEl) errEl.textContent = 'انتهت الجلسة بسبب عدم النشاط — سجّل الدخول مرة أخرى';
}, 60000);

window.addEventListener('DOMContentLoaded', () => {
  initCloudDB();
});

// يُنادى بعد كل تحميل من السحابة: استعادة الجلسة (sessionStorage) وإعادة الرسم
function onDatabaseReady() {
  const s = Session.load();
  if (s && !U && !P && DB_LOADED) {
    if (s.kind === 'staff') {
      const u = (DB.users || []).find(x => x.id == s.uid);
      if (u && u.active !== false) {
        U = u;
        if (U.role === 'teacher') state.subjFilter = U.subjId || 1;
        currentView = (NAV_CONFIG[U.role] || [{ id: 'home' }])[0].id;
        enterShell();
        return;
      }
    } else if (s.kind === 'parent' && (DB.enr || []).some(e => e.sid == s.sid)) {
      P = { sid: s.sid };
      enterShell();
      return;
    }
    Session.clear();
  }
  if (U || P) renderApp();
}

// شريط حالة الحفظ: يظهر دائماً عند وجود تغييرات لم تُحفظ بعد
function renderSyncBanner() {
  const el = document.getElementById('sync-banner');
  if (!el) return;
  const n = pendingCount();
  const show = n > 0 || SYNC_STATE === 'conflict' || SYNC_STATE === 'offline';
  el.style.display = show ? 'flex' : 'none';
  if (!show) return;
  el.className = 'sync-banner no-print ' + (SYNC_STATE === 'conflict' ? 'conflict' : 'pending');
  el.innerHTML = `
    <div>
      <strong>${SYNC_STATE === 'conflict' ? '⛔ تعارض في الحفظ' : '⚠️ لم يُحفظ بعد'}</strong>
      <span>${esc(SYNC_NOTE || '')} — التغييرات المعلّقة: ${toAr(n)}</span>
    </div>
    <div style="display:flex; gap:8px; flex-wrap:wrap;">
      <button class="btn btn-primary btn-sm" onclick="commitPending()">إعادة المحاولة الآن</button>
      ${SYNC_STATE === 'conflict' ? `<button class="btn btn-secondary btn-sm" onclick="discardPendingAndReload()">تحديث من السحابة (تجاهل تغييراتي)</button>` : ''}
    </div>
  `;
             }
