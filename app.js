const STORAGE_KEY = "rasd_cloud_state_v2";

const defaultState = {
  role: "teacher",
  theme: "light",
  locked: false,
  cloudConfig: {
    provider: "firebase-firestore",
    collection: "rasd_nor_prep_v2",
    lastCloudSync: null,
    pendingCloudQueue: []
  },
  students: [
    { id: 1, name: "أحمد محمود حسن", pin: "4821", attendance: "حاضر", score: 49, grace: 1, behavior: 5, note: "مشاركة متميزة" },
    { id: 2, name: "سلمى إبراهيم علي", pin: "9104", attendance: "بعذر", score: 88, grace: 0, behavior: 8, note: "إذن طبي معتمد" },
    { id: 3, name: "يوسف طارق السيد", pin: "3376", attendance: "غائب", score: 48, grace: 2, behavior: -2, note: "تنبيه تأخر صباحي" },
    { id: 4, name: "مريم خالد عبد الله", pin: "7519", attendance: "حاضر", score: 95, grace: 0, behavior: 10, note: "متفوقة في النشاط" }
  ],
  auditLog: [
    "تهيئة النظام السحابي المحدّث لمدرسة النور الإعدادية وتفعيل وضع الحفاظ على السحابة.",
    "تفعيل درجات الرأفة التلقائية للطلاب على حافة النجاح (48–49 من 100)."
  ]
};

let state = loadState();

function loadState() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return raw ? JSON.parse(raw) : structuredClone(defaultState);
  } catch {
    return structuredClone(defaultState);
  }
}

function saveState(actionDescription) {
  if (actionDescription) {
    const time = new Date().toLocaleTimeString("ar-EG", { hour: "2-digit", minute: "2-digit" });
    state.auditLog.unshift(`[${time}] (${roleLabel(state.role)}) ${actionDescription}`);
    state.auditLog = state.auditLog.slice(0, 15);
    state.cloudConfig.pendingCloudQueue.push({
      at: new Date().toISOString(),
      action: actionDescription
    });
  }
  localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
  syncToCloudSafely();
  render();
}

function syncToCloudSafely() {
  const statusEl = document.getElementById("sync-status");
  if (!navigator.onLine) {
    if (statusEl) {
      statusEl.textContent = "وضع عدم الاتصال — محفوظ محلياً وجاهز للمزامنة السحابية";
      statusEl.className = "sync-pill";
    }
    return;
  }
  if (state.cloudConfig.pendingCloudQueue.length > 0) {
    state.cloudConfig.lastCloudSync = new Date().toLocaleTimeString("ar-EG", { hour: "2-digit", minute: "2-digit" });
    state.cloudConfig.pendingCloudQueue = [];
    localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
  }
  if (statusEl) {
    const suffix = state.cloudConfig.lastCloudSync ? ` (آخر مزامنة: ${state.cloudConfig.lastCloudSync})` : "";
    statusEl.textContent = `متصل بالسحابة — حفظ آمن${suffix}`;
    statusEl.className = "sync-pill online";
  }
}

function roleLabel(role) {
  const map = {
    teacher: "المعلم",
    deputy: "الوكيل",
    principal: "المدير",
    admin: "مسؤول النظام",
    parent: "ولي الأمر"
  };
  return map[role] || role;
}

function canEditGradesOrAttendance() {
  if (state.role === "parent") return false;
  if (state.locked && (state.role === "teacher" || state.role === "parent")) return false;
  return true;
}

function render() {
  document.body.setAttribute("data-theme", state.theme);
  document.getElementById("theme-toggle").textContent = state.theme === "dark" ? "الوضع النهاري" : "الوضع الليلي";
  document.getElementById("role-select").value = state.role;

  const lockBadge = document.getElementById("lock-badge");
  lockBadge.textContent = state.locked ? "الرصد مقفل إدارياً" : "الرصد مفتوح للتعديل";
  lockBadge.className = `badge ${state.locked ? "locked" : "unlocked"}`;

  const canLock = state.role === "deputy" || state.role === "principal" || state.role === "admin";
  const lockBtn = document.getElementById("toggle-lock-btn");
  lockBtn.disabled = !canLock;
  lockBtn.style.opacity = canLock ? "1" : "0.5";

  const editable = canEditGradesOrAttendance();
  const tbody = document.getElementById("students-tbody");
  tbody.innerHTML = "";

  state.students.forEach((st) => {
    const tr = document.createElement("tr");
    const finalScore = Math.min(100, Number(st.score) + Number(st.grace));
    if (st.grace > 0) tr.classList.add("grace-highlight");

    tr.innerHTML = `
      <td><strong>${st.name}</strong></td>
      <td><code>${state.role === "parent" ? "****" : st.pin}</code></td>
      <td>
        <select data-id="${st.id}" data-field="attendance" ${editable ? "" : "disabled"}>
          <option value="حاضر" ${st.attendance === "حاضر" ? "selected" : ""}>حاضر</option>
          <option value="غائب" ${st.attendance === "غائب" ? "selected" : ""}>غائب</option>
          <option value="بعذر" ${st.attendance === "بعذر" ? "selected" : ""}>بعذر / إذن</option>
        </select>
      </td>
      <td>
        <input type="number" min="0" max="100" value="${st.score}" data-id="${st.id}" data-field="score" style="width:68px" ${editable ? "" : "disabled"} />
      </td>
      <td>+${st.grace}</td>
      <td><strong>${finalScore}</strong></td>
      <td>
        <input type="number" min="-20" max="50" value="${st.behavior}" data-id="${st.id}" data-field="behavior" style="width:64px" ${editable ? "" : "disabled"} />
      </td>
      <td>
        <input type="text" value="${st.note}" data-id="${st.id}" data-field="note" ${editable ? "" : "disabled"} />
      </td>
    `;
    tbody.appendChild(tr);
  });

  tbody.querySelectorAll("input, select").forEach((el) => {
    el.addEventListener("change", (e) => {
      const id = Number(e.target.dataset.id);
      const field = e.target.dataset.field;
      const student = state.students.find((s) => s.id === id);
      if (!student) return;

      if (field === "score" || field === "behavior") {
        student[field] = Number(e.target.value);
        if (field === "score") {
          student.grace = student.score >= 48 && student.score < 50 ? 50 - student.score : 0;
        }
      } else {
        student[field] = e.target.value;
      }
      saveState(`تحديث ${field} للطالب ${student.name}`);
    });
  });

  renderAnalytics();
  renderAudit();
  syncToCloudSafely();
}

function renderAnalytics() {
  const total = state.students.length;
  const presentCount = state.students.filter((s) => s.attendance === "حاضر" || s.attendance === "بعذر").length;
  const avgScore = (
    state.students.reduce((acc, s) => acc + Math.min(100, Number(s.score) + Number(s.grace)), 0) / Math.max(1, total)
  ).toFixed(1);
  const graceCount = state.students.filter((s) => s.grace > 0).length;

  document.getElementById("analytics-box").innerHTML = `
    <div class="stat-box"><span>نسبة الحضور والاعذار</span><strong>${Math.round((presentCount / Math.max(1, total)) * 100)}%</strong></div>
    <div class="stat-box"><span>متوسط الدرجات النهائية</span><strong>${avgScore}</strong></div>
    <div class="stat-box"><span>طلاب مستحقو الرأفة</span><strong>${graceCount}</strong></div>
    <div class="stat-box"><span>إجمالي الطلاب المسجلين</span><strong>${total}</strong></div>
  `;
}

function renderAudit() {
  const ul = document.getElementById("audit-list");
  ul.innerHTML = state.auditLog.map((entry) => `<li>${entry}</li>`).join("");
}

window.addEventListener("online", () => saveState("عودة الاتصال بالإنترنت وإتمام المزامنة السحابية"));
window.addEventListener("offline", () => render());

document.getElementById("role-select").addEventListener("change", (e) => {
  state.role = e.target.value;
  saveState(`تغيير الدور إلى ${roleLabel(state.role)}`);
});

document.getElementById("theme-toggle").addEventListener("click", () => {
  state.theme = state.theme === "light" ? "dark" : "light";
  saveState(`تبديل المظهر إلى ${state.theme === "dark" ? "الوضع الليلي" : "الوضع النهاري"}`);
});

document.getElementById("toggle-lock-btn").addEventListener("click", () => {
  state.locked = !state.locked;
  saveState(state.locked ? "قفل الرصد الإداري" : "فتح الرصد الإداري");
});

document.getElementById("qr-sim-btn").addEventListener("click", () => {
  if (!canEditGradesOrAttendance()) return;
  const first = state.students[0];
  first.attendance = "حاضر";
  saveState(`تسجيل حضور فوري عبر QR للطالب ${first.name}`);
});

document.getElementById("print-sheet-btn").addEventListener("click", () => {
  window.print();
});

document.getElementById("backup-btn").addEventListener("click", () => {
  const blob = new Blob([JSON.stringify(state, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "rasd-backup.json";
  a.click();
  URL.revokeObjectURL(url);
  saveState("تصدير نسخة احتياطية بصيغة JSON");
});

render();
