// OpenGuard Kids: apps and web rules page. Uses window.OGK from app.js.
// Server text is only ever inserted with textContent / setAttribute (never innerHTML).
(function () {
  "use strict";

  var OGK = window.OGK;
  var root = document.querySelector('[data-role="web-rules"]');
  if (!OGK || !root) {
    return;
  }

  var CATEGORY_PREFIX = "category_action_";
  var SHORT_HASH_LEN = 8;
  var SHA256_RE = /^[0-9a-f]{64}$/;
  var EXE_RE = /^[a-z0-9][a-z0-9 ._()+\-]{0,98}\.exe$/;
  var HOST_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

  var MSG = {
    invalid_policy: "Quy tắc không hợp lệ. Hãy kiểm tra tên tệp, mã SHA-256, tên miền và danh sách luôn cho phép, rồi thử lại.",
    saved_tail: "Thiết bị của trẻ sẽ cập nhật trong khoảng 60 giây.",
    bad_exe: "Tên tệp phải viết thường, không có đường dẫn và kết thúc bằng .exe (ví dụ: game.exe).",
    bad_sha: "Mã SHA-256 phải gồm đúng 64 ký tự 0-9 và a-f.",
    bad_domain: "Tên miền không hợp lệ. Nhập dạng example.com: chữ thường, không có http://, đường dẫn hay dấu chấm cuối.",
    bad_host: "Tên máy chủ không hợp lệ: ",
    dup_app: "Quy tắc ứng dụng này đã có (cùng tên tệp và cùng mã SHA-256).",
    dup_domain: "Tên miền này đã có trong danh sách.",
    dup_host: "Tên máy chủ bị lặp trong danh sách luôn cho phép: ",
    no_policy_web: "Không đọc được cấu hình web hiện tại. Hãy tải lại trang.",
    unsaved: "Bạn có thay đổi chưa lưu."
  };

  var childId = root.getAttribute("data-child-id");
  var version = parseInt(root.getAttribute("data-version"), 10);
  var dirty = false;
  var saving = false;

  var appBody = root.querySelector('[data-role="app-rows"]');
  var domainBody = root.querySelector('[data-role="domain-rows"]');
  var modeSelect = root.querySelector('[name="apps_mode"]');
  var warning = root.querySelector('[data-role="allowlist-warning"]');
  var saveMsg = root.querySelector('[data-role="save-message"]');
  var saveButton = root.querySelector('[data-action="save-web-rules"]');
  var reloadButton = root.querySelector('[data-action="reload-page"]');

  function field(name) {
    return root.querySelector('[name="' + name + '"]');
  }

  function setMessage(el, text, ok) {
    OGK.showMessage(el, text);
    if (el) {
      el.classList.toggle("msg-ok", Boolean(ok) && text !== "");
    }
  }

  function markDirty() {
    dirty = true;
  }

  function newId() {
    var b = new Uint8Array(16);
    window.crypto.getRandomValues(b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    var h = Array.prototype.map.call(b, function (x) {
      return (x < 16 ? "0" : "") + x.toString(16);
    }).join("");
    return h.slice(0, 8) + "-" + h.slice(8, 12) + "-" + h.slice(12, 16) + "-" +
      h.slice(16, 20) + "-" + h.slice(20);
  }

  function optionLabel(select, value) {
    for (var i = 0; i < select.options.length; i++) {
      if (select.options[i].value === value) {
        return select.options[i].text;
      }
    }
    return value;
  }

  function cell(text) {
    var td = document.createElement("td");
    td.textContent = text;
    return td;
  }

  function deleteCell(label) {
    var td = document.createElement("td");
    var button = document.createElement("button");
    button.type = "button";
    button.className = "btn btn-quiet";
    button.setAttribute("data-action", "delete-row");
    button.setAttribute("aria-label", "Xóa quy tắc " + label);
    button.textContent = "Xóa";
    td.appendChild(button);
    return td;
  }

  function updateEmpty() {
    var apps = appBody.querySelectorAll('tr[data-kind="app"]').length;
    var domains = domainBody.querySelectorAll('tr[data-kind="domain"]').length;
    appBody.querySelector('[data-role="app-empty"]').hidden = apps > 0;
    domainBody.querySelector('[data-role="domain-empty"]').hidden = domains > 0;
  }

  function appRow(rule) {
    var form = root.querySelector('form[data-action="add-app"]');
    var tr = document.createElement("tr");
    tr.setAttribute("data-kind", "app");
    tr.setAttribute("data-rule-id", rule.rule_id);
    tr.setAttribute("data-name", rule.name);
    tr.setAttribute("data-sha256", rule.sha256 || "");
    tr.setAttribute("data-category", rule.category);
    tr.setAttribute("data-action", rule.action);
    tr.setAttribute("data-source", rule.source);
    tr.appendChild(cell(rule.name));
    var hashCell = document.createElement("td");
    if (rule.sha256) {
      var code = document.createElement("code");
      code.title = rule.sha256;
      code.textContent = rule.sha256.slice(0, SHORT_HASH_LEN) + "…";
      hashCell.appendChild(code);
    } else {
      var dash = document.createElement("span");
      dash.className = "muted";
      dash.textContent = "—";
      hashCell.appendChild(dash);
    }
    tr.appendChild(hashCell);
    tr.appendChild(cell(optionLabel(form.elements.app_category, rule.category)));
    tr.appendChild(cell(optionLabel(form.elements.app_action, rule.action)));
    tr.appendChild(deleteCell(rule.name));
    return tr;
  }

  function domainRow(rule) {
    var form = root.querySelector('form[data-action="add-domain"]');
    var tr = document.createElement("tr");
    tr.setAttribute("data-kind", "domain");
    tr.setAttribute("data-domain", rule.domain);
    tr.setAttribute("data-category", rule.category);
    tr.setAttribute("data-action", rule.action);
    tr.setAttribute("data-subdomains", rule.subdomains ? "true" : "false");
    tr.setAttribute("data-source", "parent");
    tr.appendChild(cell(rule.domain));
    tr.appendChild(cell(optionLabel(form.elements.domain_category, rule.category)));
    tr.appendChild(cell(optionLabel(form.elements.domain_action, rule.action)));
    tr.appendChild(cell(rule.subdomains ? "Có" : "Không"));
    tr.appendChild(deleteCell(rule.domain));
    return tr;
  }

  function readAppRules() {
    var rows = appBody.querySelectorAll('tr[data-kind="app"]');
    var out = [];
    for (var i = 0; i < rows.length; i++) {
      var tr = rows[i];
      var sha = tr.getAttribute("data-sha256") || "";
      out.push({
        rule_id: tr.getAttribute("data-rule-id"),
        name: tr.getAttribute("data-name"),
        sha256: sha === "" ? null : sha,
        category: tr.getAttribute("data-category"),
        action: tr.getAttribute("data-action"),
        source: tr.getAttribute("data-source") || "parent"
      });
    }
    return out;
  }

  function readDomainRules() {
    var rows = domainBody.querySelectorAll('tr[data-kind="domain"]');
    var out = [];
    for (var i = 0; i < rows.length; i++) {
      var tr = rows[i];
      out.push({
        domain: tr.getAttribute("data-domain"),
        category: tr.getAttribute("data-category"),
        action: tr.getAttribute("data-action"),
        subdomains: tr.getAttribute("data-subdomains") === "true",
        source: "parent"
      });
    }
    return out;
  }

  function readCategoryActions() {
    var selects = root.querySelectorAll('select[name^="' + CATEGORY_PREFIX + '"]');
    var out = {};
    for (var i = 0; i < selects.length; i++) {
      out[selects[i].name.slice(CATEGORY_PREFIX.length)] = selects[i].value;
    }
    return out;
  }

  function readAlwaysAllow() {
    var lines = String(field("always_allow").value).split(/\r?\n/);
    var out = [];
    for (var i = 0; i < lines.length; i++) {
      var host = lines[i].trim().toLowerCase();
      if (host !== "") {
        out.push(host);
      }
    }
    return out;
  }

  function appKey(rule) {
    return rule.name + "|" + (rule.sha256 || "");
  }

  // Returns a Vietnamese error text, or "" when the state is valid.
  function validate(state) {
    var i;
    var seen = {};
    for (i = 0; i < state.apps.length; i++) {
      var rule = state.apps[i];
      if (!EXE_RE.test(rule.name)) {
        return MSG.bad_exe + " (" + rule.name + ")";
      }
      if (rule.sha256 !== null && !SHA256_RE.test(rule.sha256)) {
        return MSG.bad_sha;
      }
      if (seen[appKey(rule)] || seen["id:" + rule.rule_id]) {
        return MSG.dup_app + " (" + rule.name + ")";
      }
      seen[appKey(rule)] = true;
      seen["id:" + rule.rule_id] = true;
    }
    seen = {};
    for (i = 0; i < state.domains.length; i++) {
      var d = state.domains[i].domain;
      if (!HOST_RE.test(d)) {
        return MSG.bad_domain + " (" + d + ")";
      }
      if (seen[d]) {
        return MSG.dup_domain + " (" + d + ")";
      }
      seen[d] = true;
    }
    seen = {};
    for (i = 0; i < state.always_allow.length; i++) {
      var host = state.always_allow[i];
      if (!HOST_RE.test(host)) {
        return MSG.bad_host + host;
      }
      if (seen[host]) {
        return MSG.dup_host + host;
      }
      seen[host] = true;
    }
    return "";
  }

  function collect() {
    return {
      mode: modeSelect.value,
      apps: readAppRules(),
      category_actions: readCategoryActions(),
      domains: readDomainRules(),
      safesearch: field("safesearch").checked,
      always_allow: readAlwaysAllow()
    };
  }

  function onAddApp(event) {
    event.preventDefault();
    var form = event.currentTarget;
    var msg = form.querySelector('[data-role="add-app-message"]');
    var sha = String(form.elements.app_sha256.value).trim().toLowerCase();
    var rule = {
      rule_id: newId(),
      name: String(form.elements.app_name.value).trim().toLowerCase(),
      sha256: sha === "" ? null : sha,
      category: form.elements.app_category.value,
      action: form.elements.app_action.value,
      source: "parent"
    };
    if (!EXE_RE.test(rule.name)) {
      setMessage(msg, MSG.bad_exe);
      return;
    }
    if (rule.sha256 !== null && !SHA256_RE.test(rule.sha256)) {
      setMessage(msg, MSG.bad_sha);
      return;
    }
    var existing = readAppRules();
    for (var i = 0; i < existing.length; i++) {
      if (appKey(existing[i]) === appKey(rule)) {
        setMessage(msg, MSG.dup_app);
        return;
      }
    }
    setMessage(msg, "");
    appBody.appendChild(appRow(rule));
    form.elements.app_name.value = "";
    form.elements.app_sha256.value = "";
    updateEmpty();
    markDirty();
  }

  function onAddDomain(event) {
    event.preventDefault();
    var form = event.currentTarget;
    var msg = form.querySelector('[data-role="add-domain-message"]');
    var rule = {
      domain: String(form.elements.domain_name.value).trim().toLowerCase(),
      category: form.elements.domain_category.value,
      action: form.elements.domain_action.value,
      subdomains: form.elements.domain_subdomains.checked
    };
    if (!HOST_RE.test(rule.domain)) {
      setMessage(msg, MSG.bad_domain);
      return;
    }
    var existing = readDomainRules();
    for (var i = 0; i < existing.length; i++) {
      if (existing[i].domain === rule.domain) {
        setMessage(msg, MSG.dup_domain);
        return;
      }
    }
    setMessage(msg, "");
    domainBody.appendChild(domainRow(rule));
    form.elements.domain_name.value = "";
    updateEmpty();
    markDirty();
  }

  function onDelete(event) {
    var button = event.target.closest('[data-action="delete-row"]');
    if (!button || !root.contains(button)) {
      return;
    }
    var tr = button.closest("tr");
    if (tr && tr.parentNode) {
      tr.parentNode.removeChild(tr);
      updateEmpty();
      markDirty();
    }
  }

  function showSaveMessage(text, ok) {
    setMessage(saveMsg, text, ok);
    if (text !== "" && saveMsg.scrollIntoView) {
      saveMsg.scrollIntoView({ block: "nearest" });
    }
  }

  async function onSave() {
    if (saving) {
      return;
    }
    saving = true;
    saveButton.disabled = true;
    reloadButton.hidden = true;
    showSaveMessage("", false);
    try {
      var state = collect();
      var problem = validate(state);
      if (problem !== "") {
        showSaveMessage(problem, false);
        return;
      }
      var path = "/children/" + encodeURIComponent(childId) + "/policy";
      var latest = await OGK.api("GET", path);
      if (!latest || latest.version !== version) {
        var current = latest && typeof latest.version === "number" ? latest.version : "?";
        showSaveMessage(
          "Chính sách đã được thay đổi ở nơi khác (phiên bản hiện tại: " + current +
            ", trang này: " + version + "). Chưa lưu gì. Hãy tải lại trang rồi làm lại.",
          false
        );
        reloadButton.hidden = false;
        return;
      }
      if (!latest.web || !Array.isArray(latest.web.doh_block)) {
        showSaveMessage(MSG.no_policy_web, false);
        reloadButton.hidden = false;
        return;
      }
      var body = {
        apps: { mode: state.mode, rules: state.apps },
        web: {
          category_actions: state.category_actions,
          domains: state.domains,
          safesearch: state.safesearch,
          doh_block: latest.web.doh_block
        },
        always_allow: state.always_allow
      };
      var saved = await OGK.api("PUT", path, { body: body, csrf: true });
      if (saved && typeof saved.version === "number") {
        version = saved.version;
        root.setAttribute("data-version", String(version));
      }
      dirty = false;
      showSaveMessage("Đã lưu (phiên bản " + version + "). " + MSG.saved_tail, true);
    } catch (err) {
      if (err && err.code === "invalid_policy") {
        showSaveMessage(MSG.invalid_policy, false);
      } else {
        showSaveMessage(OGK.describeError(err), false);
      }
    } finally {
      saving = false;
      saveButton.disabled = false;
    }
  }

  function syncWarning() {
    warning.hidden = modeSelect.value !== "allowlist";
  }

  root.addEventListener("click", onDelete);
  root.addEventListener("change", function (event) {
    if (event.target === modeSelect) {
      syncWarning();
    }
    if (event.target.hasAttribute && event.target.hasAttribute("data-track")) {
      markDirty();
    }
  });
  root.addEventListener("input", function (event) {
    if (event.target.hasAttribute && event.target.hasAttribute("data-track")) {
      markDirty();
    }
  });
  root.querySelector('form[data-action="add-app"]').addEventListener("submit", onAddApp);
  root.querySelector('form[data-action="add-domain"]').addEventListener("submit", onAddDomain);
  saveButton.addEventListener("click", onSave);
  reloadButton.addEventListener("click", function () {
    dirty = false;
    window.location.reload();
  });
  window.addEventListener("beforeunload", function (event) {
    if (!dirty) {
      return;
    }
    event.preventDefault();
    event.returnValue = MSG.unsaved;
  });

  syncWarning();
  updateEmpty();
})();