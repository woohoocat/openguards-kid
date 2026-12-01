// OpenGuard Kids: TIME RULES page. Reuses window.OGK from app.js (loaded first, deferred).
// Server text is only ever inserted with textContent (never innerHTML).
(function () {
  "use strict";

  var DAYS = 7;
  var SLOTS = 48;
  var MAX_MINUTES = 1440;
  var ALLOWED_WARNINGS = [10, 5, 1];

  var form = document.querySelector('form[data-action="rules-time"]');
  if (!form) {
    return;
  }
  var OGK = window.OGK;
  var messageEl = form.querySelector('[data-role="message"]');
  var statusEl = form.querySelector('[data-role="status"]');
  var versionEl = document.querySelector('[data-role="version"]');
  var dirty = false;
  var saving = false;

  function show(el, text) {
    if (!el) {
      return;
    }
    el.textContent = text;
    el.hidden = text === "";
  }

  function clearMessages() {
    show(messageEl, "");
    show(statusEl, "");
  }

  function setBusy(busy) {
    var buttons = form.querySelectorAll("button");
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].disabled = busy;
    }
  }

  // ---- slot grid: grid[day][index] -> checkbox -------------------------------------------

  var grid = [];
  (function buildGrid() {
    for (var d = 0; d < DAYS; d++) {
      var column = [];
      for (var i = 0; i < SLOTS; i++) {
        column.push(null);
      }
      grid.push(column);
    }
    var boxes = form.querySelectorAll('input[name="slot"]');
    for (var b = 0; b < boxes.length; b++) {
      var parts = String(boxes[b].value).split("-");
      var day = parseInt(parts[0], 10);
      var index = parseInt(parts[1], 10);
      if (day >= 0 && day < DAYS && index >= 0 && index < SLOTS) {
        grid[day][index] = boxes[b];
      }
    }
  })();

  function gridIsComplete() {
    for (var d = 0; d < DAYS; d++) {
      for (var i = 0; i < SLOTS; i++) {
        if (grid[d][i] === null) {
          return false;
        }
      }
    }
    return true;
  }

  // ---- validation and request body --------------------------------------------------------

  function parseMinutes(raw, label) {
    var text = String(raw).trim();
    if (!/^\d+$/.test(text) || Number(text) > MAX_MINUTES) {
      return { error: label + ": hãy nhập số nguyên từ 0 đến " + MAX_MINUTES + " phút." };
    }
    return { value: Number(text) };
  }

  function parseCount(raw) {
    var text = String(raw === null ? "" : raw).trim();
    return /^\d+$/.test(text) ? Number(text) : null;
  }

  function parseWarnings(raw) {
    var text = String(raw === null ? "" : raw).trim();
    if (text === "") {
      return [];
    }
    var parts = text.split(",");
    var result = [];
    for (var i = 0; i < parts.length; i++) {
      var item = parts[i].trim();
      if (!/^\d+$/.test(item) || ALLOWED_WARNINGS.indexOf(Number(item)) === -1) {
        return null;
      }
      result.push(Number(item));
    }
    return result;
  }

  // Returns { time: {...} } or { error: "..." }.
  function collectTime() {
    if (!gridIsComplete()) {
      return { error: "Lịch không đầy đủ. Hãy tải lại trang và thử lại." };
    }
    var weekday = parseMinutes(form.elements.quota_weekday.value, "Hạn mức ngày thường");
    if (weekday.error) {
      return weekday;
    }
    var weekend = parseMinutes(form.elements.quota_weekend.value, "Hạn mức cuối tuần");
    if (weekend.error) {
      return weekend;
    }

    var budgets = {};
    var inputs = form.querySelectorAll('input[name^="budget_"]');
    for (var i = 0; i < inputs.length; i++) {
      var raw = String(inputs[i].value).trim();
      if (raw === "") {
        continue; // empty = unlimited: the key stays absent
      }
      var parsed = parseMinutes(raw, "Ngân sách " + (inputs[i].getAttribute("data-label") || ""));
      if (parsed.error) {
        return parsed;
      }
      budgets[inputs[i].name.slice("budget_".length)] = parsed.value;
    }

    var warn = parseWarnings(form.getAttribute("data-warn-before-min"));
    var grace = parseCount(form.getAttribute("data-grace-sec"));
    var idle = parseCount(form.getAttribute("data-idle-timeout-sec"));
    if (warn === null || grace === null || idle === null) {
      return { error: "Không đọc được cấu hình hiện tại. Hãy tải lại trang và thử lại." };
    }

    var schedule = [];
    for (var d = 0; d < DAYS; d++) {
      var line = "";
      for (var s = 0; s < SLOTS; s++) {
        line += grid[d][s].checked ? "1" : "0";
      }
      schedule.push(line);
    }

    return {
      time: {
        daily_quota_min: { weekday: weekday.value, weekend: weekend.value },
        schedule: schedule,
        group_budget_min: budgets,
        warn_before_min: warn,
        grace_sec: grace,
        idle_timeout_sec: idle
      }
    };
  }

  // ---- saving -----------------------------------------------------------------------------

  function errorText(err) {
    if (err && err.code === "invalid_policy") {
      return "Quy tắc không hợp lệ. Hãy kiểm tra lại số phút và lịch rồi thử lại.";
    }
    if (err && err.status === 401) {
      return "Phiên đăng nhập đã hết hạn. Hãy đăng nhập lại.";
    }
    return OGK.describeError(err);
  }

  async function onSubmit(event) {
    event.preventDefault();
    if (saving) {
      return;
    }
    clearMessages();
    if (!OGK || typeof OGK.api !== "function") {
      show(messageEl, "Trang chưa tải xong. Hãy tải lại trang.");
      return;
    }
    var collected = collectTime();
    if (collected.error) {
      show(messageEl, collected.error);
      return;
    }

    saving = true;
    setBusy(true);
    try {
      var childId = form.getAttribute("data-child-id") || "";
      var policy = await OGK.api("PUT", "/children/" + encodeURIComponent(childId) + "/policy", {
        body: { time: collected.time },
        csrf: true
      });
      dirty = false;
      var version = policy && typeof policy.version === "number" ? policy.version : null;
      if (version !== null) {
        form.setAttribute("data-version", String(version));
        if (versionEl) {
          versionEl.textContent = String(version);
        }
        show(statusEl, "Đã lưu phiên bản " + version + ". Máy của trẻ sẽ cập nhật trong khoảng 60 giây.");
      } else {
        show(statusEl, "Đã lưu quy tắc. Máy của trẻ sẽ cập nhật trong khoảng 60 giây.");
      }
    } catch (err) {
      show(messageEl, errorText(err));
    } finally {
      saving = false;
      setBusy(false);
    }
  }

  // ---- quick actions ----------------------------------------------------------------------

  function targetDays(value) {
    if (value === "all") {
      return [0, 1, 2, 3, 4, 5, 6];
    }
    if (value === "weekdays") {
      return [0, 1, 2, 3, 4];
    }
    if (value === "weekend") {
      return [5, 6];
    }
    var day = parseInt(value, 10);
    return day >= 0 && day < DAYS ? [day] : [];
  }

  function selectedText(select) {
    var option = select.options[select.selectedIndex];
    return option ? option.text : "";
  }

  function markDirty() {
    dirty = true;
    show(statusEl, "");
  }

  function applyRange(allowed) {
    var from = parseInt(form.elements.quick_from.value, 10);
    var to = parseInt(form.elements.quick_to.value, 10);
    var days = targetDays(form.elements.quick_target.value);
    if (!(from >= 0 && to <= SLOTS && from < to) || days.length === 0) {
      show(messageEl, "Giờ kết thúc phải sau giờ bắt đầu.");
      return;
    }
    for (var d = 0; d < days.length; d++) {
      for (var i = from; i < to; i++) {
        grid[days[d]][i].checked = allowed;
      }
    }
    markDirty();
    show(
      statusEl,
      (allowed ? "Đã cho phép" : "Đã chặn") + " từ " + selectedText(form.elements.quick_from) +
        " đến " + selectedText(form.elements.quick_to) + " (" +
        selectedText(form.elements.quick_target) + "). Bấm “Lưu quy tắc” để áp dụng."
    );
  }

  function copyMonday() {
    for (var d = 1; d < DAYS; d++) {
      for (var i = 0; i < SLOTS; i++) {
        grid[d][i].checked = grid[0][i].checked;
      }
    }
    markDirty();
    show(statusEl, "Đã chép lịch Thứ Hai sang mọi ngày. Bấm “Lưu quy tắc” để áp dụng.");
  }

  function onClick(event) {
    var button = event.target.closest ? event.target.closest("[data-quick]") : null;
    if (!button || !form.contains(button)) {
      return;
    }
    clearMessages();
    var kind = button.getAttribute("data-quick");
    if (kind === "allow") {
      applyRange(true);
    } else if (kind === "block") {
      applyRange(false);
    } else if (kind === "copy-monday") {
      copyMonday();
    }
  }

  // ---- unsaved changes --------------------------------------------------------------------

  function isRuleField(el) {
    var name = el && el.name ? String(el.name) : "";
    return name === "slot" || name.indexOf("quota_") === 0 || name.indexOf("budget_") === 0;
  }

  function onFieldChange(event) {
    if (isRuleField(event.target)) {
      markDirty();
    }
  }

  form.addEventListener("submit", onSubmit);
  form.addEventListener("click", onClick);
  form.addEventListener("input", onFieldChange);
  form.addEventListener("change", onFieldChange);

  window.addEventListener("beforeunload", function (event) {
    if (!dirty) {
      return;
    }
    event.preventDefault();
    event.returnValue = "";
  });
})();