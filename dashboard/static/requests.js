// OpenGuard Kids: approve or deny child requests. Needs app.js (window.OGK).
// One delegated click handler on document, so it survives HTMX swaps of the list.
// Server text is never inserted as HTML.
(function () {
  "use strict";

  var OGK = window.OGK;
  if (!OGK) {
    return;
  }

  var MIN_MINUTES = 1;
  var MAX_MINUTES = 120;
  var MAX_NOTE_LEN = 500;

  var TEXT = {
    bad_minutes: "Số phút phải là số nguyên từ 1 đến 120.",
    note_too_long: "Ghi chú tối đa 500 ký tự.",
    approved_more_time: "Đã chấp thuận. Lệnh thêm thời gian đang được gửi tới thiết bị.",
    approved_unblock: "Đã chấp thuận. Chính sách mới đã được tạo.",
    denied: "Đã từ chối yêu cầu.",
    already_decided: "Yêu cầu này đã được quyết định trước đó. Danh sách đã được làm mới."
  };

  function pageMessage(text, ok) {
    var el = document.querySelector('[data-role="requests-message"]');
    if (!el) {
      return;
    }
    el.classList.toggle("msg-ok", Boolean(ok));
    OGK.showMessage(el, text);
  }

  function setCardBusy(card, busy) {
    var controls = card.querySelectorAll("button, textarea, input");
    for (var i = 0; i < controls.length; i++) {
      controls[i].disabled = busy;
    }
    card.setAttribute("data-busy", busy ? "1" : "0");
  }

  function refreshList() {
    var button = document.getElementById("requests-refresh");
    if (button) {
      button.click();
    }
  }

  function buildBody(card, decision, msg) {
    var body = { decision: decision };
    var noteField = card.querySelector('[data-role="note"]');
    var note = noteField ? String(noteField.value).trim() : "";
    if (note.length > MAX_NOTE_LEN) {
      OGK.showMessage(msg, TEXT.note_too_long);
      return null;
    }
    if (note) {
      body.note = note;
    }
    if (decision === "approved" && card.getAttribute("data-kind") === "more_time") {
      var input = card.querySelector('[data-role="minutes"]');
      var raw = input ? String(input.value).trim() : "";
      var minutes = /^\d+$/.test(raw) ? parseInt(raw, 10) : NaN;
      if (!(minutes >= MIN_MINUTES && minutes <= MAX_MINUTES)) {
        OGK.showMessage(msg, TEXT.bad_minutes);
        if (input) {
          input.focus();
        }
        return null;
      }
      body.minutes = minutes;
    }
    return body;
  }

  function successText(card, decision) {
    if (decision === "denied") {
      return TEXT.denied;
    }
    return card.getAttribute("data-kind") === "more_time"
      ? TEXT.approved_more_time
      : TEXT.approved_unblock;
  }

  async function decide(card, decision) {
    if (card.getAttribute("data-busy") === "1") {
      return;
    }
    var requestId = card.getAttribute("data-request-id");
    var msg = card.querySelector('[data-role="item-message"]');
    OGK.showMessage(msg, "");
    var body = buildBody(card, decision, msg);
    if (!requestId || body === null) {
      return;
    }
    pageMessage("", false);
    setCardBusy(card, true);
    try {
      await OGK.api("POST", "/requests/" + encodeURIComponent(requestId) + "/decision", {
        body: body,
        csrf: true
      });
      pageMessage(successText(card, decision), true);
      refreshList();
    } catch (err) {
      if (err && err.code === "already_decided") {
        pageMessage(TEXT.already_decided, false);
        refreshList();
        return;
      }
      OGK.showMessage(msg, OGK.describeError(err));
      setCardBusy(card, false);
    }
  }

  function onClick(event) {
    var target = event.target;
    if (!target || typeof target.closest !== "function") {
      return;
    }
    var button = target.closest("button[data-decision]");
    if (!button) {
      return;
    }
    var card = button.closest("article[data-request-id]");
    if (card) {
      decide(card, button.getAttribute("data-decision"));
    }
  }

  document.addEventListener("click", onClick);
})();