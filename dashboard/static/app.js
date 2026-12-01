// OpenGuard Kids dashboard: JSON API helper plus login, register and logout.
// Server text is only ever inserted with textContent (never innerHTML).
(function () {
  "use strict";

  var API_PREFIX = "/api/v1";
  var MIN_PASSWORD_LEN = 10;

  var MESSAGES = {
    weak_password: "Mật khẩu quá yếu: cần ít nhất 10 ký tự.",
    email_taken: "Email này đã được đăng ký.",
    account_locked: "Tài khoản đang bị khóa tạm thời do đăng nhập sai nhiều lần. Hãy thử lại sau 15 phút.",
    rate_limited: "Bạn thao tác quá nhanh. Hãy đợi một lát rồi thử lại.",
    invalid_credentials: "Email hoặc mật khẩu không đúng.",
    csrf_failed: "Phiên làm việc không còn hợp lệ. Hãy tải lại trang và đăng nhập lại.",
    network_error: "Không kết nối được máy chủ. Hãy kiểm tra mạng và thử lại.",
    unknown: "Đã xảy ra lỗi. Hãy thử lại."
  };

  function ApiFailure(status, code, message) {
    this.name = "ApiFailure";
    this.status = status;
    this.code = code;
    this.message = message;
  }
  ApiFailure.prototype = Object.create(Error.prototype);
  ApiFailure.prototype.constructor = ApiFailure;

  // Vietnamese text for known codes, else the server's message, else a generic one.
  function describeError(err) {
    if (err instanceof ApiFailure) {
      if (err.code && Object.prototype.hasOwnProperty.call(MESSAGES, err.code)) {
        return MESSAGES[err.code];
      }
      if (err.message) {
        return err.message;
      }
    }
    return MESSAGES.unknown;
  }

  // Single entry point for the JSON API. Same-origin only.
  // options: { body: object, csrf: boolean } ; csrf adds X-CSRF-Token from GET /auth/me.
  async function api(method, path, options) {
    var opts = options || {};
    var headers = { Accept: "application/json" };
    var init = { method: method, headers: headers, credentials: "same-origin", cache: "no-store" };

    if (opts.csrf) {
      headers["X-CSRF-Token"] = await fetchCsrfToken();
    }
    if (opts.body !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(opts.body);
    }

    var response;
    try {
      response = await fetch(API_PREFIX + path, init);
    } catch (e) {
      throw new ApiFailure(0, "network_error", MESSAGES.network_error);
    }

    var data = null;
    if (response.status !== 204) {
      var text = await response.text();
      if (text) {
        try {
          data = JSON.parse(text);
        } catch (e) {
          data = null;
        }
      }
    }

    if (!response.ok) {
      var err = data && data.error ? data.error : {};
      throw new ApiFailure(
        response.status,
        typeof err.code === "string" ? err.code : null,
        typeof err.message === "string" ? err.message : ""
      );
    }
    return data;
  }

  async function fetchCsrfToken() {
    var me = await api("GET", "/auth/me");
    if (!me || typeof me.csrf_token !== "string") {
      throw new ApiFailure(0, "unknown", "");
    }
    return me.csrf_token;
  }

  function showMessage(el, text) {
    if (!el) {
      return;
    }
    el.textContent = text;
    el.hidden = text === "";
  }

  function setBusy(form, busy) {
    var buttons = form.querySelectorAll("button");
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].disabled = busy;
    }
  }

  function readCredentials(form) {
    return {
      email: String(form.elements.email.value).trim(),
      password: String(form.elements.password.value)
    };
  }

  function logIn(creds) {
    return api("POST", "/auth/login", { body: creds });
  }

  async function onLogin(event) {
    event.preventDefault();
    var form = event.currentTarget;
    var msg = form.querySelector('[data-role="message"]');
    var creds = readCredentials(form);
    if (!creds.email || !creds.password) {
      showMessage(msg, "Hãy nhập email và mật khẩu.");
      return;
    }
    showMessage(msg, "");
    setBusy(form, true);
    try {
      await logIn(creds);
      window.location.assign("/");
    } catch (err) {
      showMessage(msg, describeError(err));
      setBusy(form, false);
    }
  }

  async function onRegister(event) {
    event.preventDefault();
    var form = event.currentTarget;
    var msg = form.querySelector('[data-role="message"]');
    var creds = readCredentials(form);
    if (!creds.email) {
      showMessage(msg, "Hãy nhập email.");
      return;
    }
    if (creds.password.length < MIN_PASSWORD_LEN) {
      showMessage(msg, MESSAGES.weak_password);
      return;
    }
    showMessage(msg, "");
    setBusy(form, true);
    try {
      await api("POST", "/auth/register", { body: creds });
      await logIn(creds);
      window.location.assign("/");
    } catch (err) {
      showMessage(msg, describeError(err));
      setBusy(form, false);
    }
  }

  async function onLogout(event) {
    var button = event.currentTarget;
    var msg = document.querySelector('[data-role="page-message"]');
    button.disabled = true;
    try {
      await api("POST", "/auth/logout", { csrf: true });
      window.location.assign("/login");
    } catch (err) {
      showMessage(msg, describeError(err));
      button.disabled = false;
    }
  }

  function bind(selector, type, handler) {
    var nodes = document.querySelectorAll(selector);
    for (var i = 0; i < nodes.length; i++) {
      nodes[i].addEventListener(type, handler);
    }
  }

  bind('form[data-action="login"]', "submit", onLogin);
  bind('form[data-action="register"]', "submit", onRegister);
  bind('[data-action="logout"]', "click", onLogout);

  // Shared helper for later dashboard scripts.
  window.OGK = Object.freeze({ api: api, describeError: describeError, showMessage: showMessage });
})();