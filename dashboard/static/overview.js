// OpenGuard Kids overview: add child, device commands, revoke and pairing codes.
// All handlers are delegated from document, so they keep working after HTMX swaps.
// Server text is only ever inserted with textContent (never innerHTML).
(function () {
  "use strict";

  var OGK = window.OGK;
  if (!OGK) {
    return;
  }

  var ADD_TIME_MINUTES = 15;
  var MAX_NAME_LEN = 64;

  var SENT = {
    lock_now: "Đã gửi lệnh khóa ngay tới ",
    unlock: "Đã gửi lệnh mở khóa tới ",
    add_time: "Đã gửi lệnh thêm " + ADD_TIME_MINUTES + " phút tới "
  };

  var TEXT = {
    nameRequired: "Hãy nhập tên của trẻ.",
    nameTooLong: "Tên của trẻ tối đa 64 ký tự.",
    consentRequired: "Hãy xác nhận đồng ý trước khi tạo mã ghép nối.",
    revokeConfirm: function (name) {
      return "Thu hồi thiết bị “" + name + "”? Máy này sẽ ngừng được quản lý cho đến khi ghép nối lại.";
    },
    revoked: "Đã thu hồi thiết bị.",
    pairHint: "Nhập mã này vào ứng dụng trên máy của trẻ. Mã chỉ dùng được một lần.",
    pairExpiry: "Mã hết hạn lúc "
  };

  function cardOf(node) {
    return node.closest("[data-child-id]");
  }

  function notify(el, text, ok) {
    OGK.showMessage(el, text);
    if (el) {
      el.classList.toggle("msg-ok", Boolean(ok) && text !== "");
    }
  }

  function childMessage(card) {
    return card ? card.querySelector('[data-role="child-message"]') : null;
  }

  function syncPairButton(card) {
    var box = card.querySelector('[data-role="consent"]');
    var button = card.querySelector('[data-action="pair"]');
    if (box && button) {
      button.disabled = !box.checked;
    }
  }

  function refreshDevices(card) {
    var box = card.querySelector('[data-role="devices"]');
    if (box && window.htmx) {
      window.htmx.trigger(box, "refresh");
    }
  }

  function formatExpiry(ms) {
    var date = new Date(ms);
    if (typeof ms !== "number" || isNaN(date.getTime())) {
      return "";
    }
    return date.toLocaleTimeString("vi-VN", { hour: "2-digit", minute: "2-digit" });
  }

  async function onAddChild(form) {
    var msg = form.querySelector('[data-role="message"]');
    var name = String(form.elements.display_name.value).trim();
    if (!name) {
      notify(msg, TEXT.nameRequired, false);
      return;
    }
    if (name.length > MAX_NAME_LEN) {
      notify(msg, TEXT.nameTooLong, false);
      return;
    }
    notify(msg, "", false);
    var buttons = form.querySelectorAll("button");
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].disabled = true;
    }
    try {
      await OGK.api("POST", "/children", { csrf: true, body: { display_name: name } });
      window.location.reload();
    } catch (err) {
      notify(msg, OGK.describeError(err), false);
      for (var j = 0; j < buttons.length; j++) {
        buttons[j].disabled = false;
      }
    }
  }

  async function onCommand(button, type, params) {
    var card = cardOf(button);
    var msg = childMessage(card);
    var id = button.getAttribute("data-device-id");
    var name = button.getAttribute("data-device-name") || "";
    notify(msg, "", false);
    button.disabled = true;
    try {
      await OGK.api("POST", "/devices/" + encodeURIComponent(id) + "/commands", {
        csrf: true,
        body: { type: type, params: params }
      });
      notify(msg, SENT[type] + "“" + name + "”.", true);
    } catch (err) {
      notify(msg, OGK.describeError(err), false);
    } finally {
      button.disabled = false;
    }
  }

  async function onRevoke(button) {
    var card = cardOf(button);
    var msg = childMessage(card);
    var id = button.getAttribute("data-device-id");
    var name = button.getAttribute("data-device-name") || "";
    if (!window.confirm(TEXT.revokeConfirm(name))) {
      return;
    }
    notify(msg, "", false);
    button.disabled = true;
    try {
      await OGK.api("DELETE", "/devices/" + encodeURIComponent(id), { csrf: true });
      notify(msg, TEXT.revoked, true);
      refreshDevices(card);
    } catch (err) {
      notify(msg, OGK.describeError(err), false);
    } finally {
      button.disabled = false;
    }
  }

  async function onPair(button) {
    var card = cardOf(button);
    var msg = childMessage(card);
    var box = card.querySelector('[data-role="consent"]');
    if (!box || !box.checked) {
      notify(msg, TEXT.consentRequired, false);
      syncPairButton(card);
      return;
    }
    notify(msg, "", false);
    button.disabled = true;
    try {
      var data = await OGK.api("POST", "/children/" + encodeURIComponent(card.getAttribute("data-child-id")) + "/pairing-codes", { csrf: true });
      if (!data || typeof data.code !== "string") {
        throw new Error("bad pairing response");
      }
      var result = card.querySelector('[data-role="pair-result"]');
      var expiry = formatExpiry(data.expires_at);
      card.querySelector('[data-role="pair-code"]').textContent = data.code;
      card.querySelector('[data-role="pair-expiry"]').textContent =
        TEXT.pairHint + (expiry ? " " + TEXT.pairExpiry + expiry + "." : "");
      result.hidden = false;
      // Consent is needed again for the next code.
      box.checked = false;
    } catch (err) {
      notify(msg, OGK.describeError(err), false);
    } finally {
      syncPairButton(card);
    }
  }

  document.addEventListener("click", function (event) {
    var target = event.target;
    if (!(target instanceof Element)) {
      return;
    }
    var button = target.closest("button[data-action]");
    if (!button || button.disabled) {
      return;
    }
    switch (button.getAttribute("data-action")) {
      case "lock":
        onCommand(button, "lock_now", {});
        break;
      case "unlock":
        onCommand(button, "unlock", {});
        break;
      case "add-time":
        onCommand(button, "add_time", { minutes: ADD_TIME_MINUTES });
        break;
      case "revoke":
        onRevoke(button);
        break;
      case "pair":
        onPair(button);
        break;
      default:
        break; // e.g. logout, handled in app.js
    }
  });

  document.addEventListener("submit", function (event) {
    var form = event.target;
    if (form instanceof HTMLFormElement && form.getAttribute("data-action") === "add-child") {
      event.preventDefault();
      onAddChild(form);
    }
  });

  document.addEventListener("change", function (event) {
    var target = event.target;
    if (target instanceof Element && target.matches('[data-role="consent"]')) {
      var card = cardOf(target);
      if (card) {
        syncPairButton(card);
      }
    }
  });

  // Browsers may restore a ticked checkbox (reload, back button): re-sync the buttons.
  function syncAll() {
    var cards = document.querySelectorAll("[data-child-id]");
    for (var i = 0; i < cards.length; i++) {
      syncPairButton(cards[i]);
    }
  }
  syncAll();
  window.addEventListener("pageshow", syncAll);
})();