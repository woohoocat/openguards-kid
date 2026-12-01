// OpenGuard Kids: report page. Filter swaps and the "delete data" form.
// Relies on window.OGK from app.js. Server text only goes in through textContent.
(function () {
  "use strict";

  var OGK = window.OGK;
  if (!OGK) {
    return;
  }

  var COUNT_KEYS = ["events", "ingested_batches", "child_requests", "commands"];

  // HTMX does not swap 4xx by default; the report fragment answers 422 with a message.
  document.body.addEventListener("htmx:beforeSwap", function (event) {
    var detail = event.detail;
    if (detail && detail.xhr && detail.xhr.status === 422 &&
        detail.target && detail.target.id === "report-body") {
      detail.shouldSwap = true;
      detail.isError = false;
    }
  });

  function setBusy(form, busy) {
    var buttons = form.querySelectorAll("button");
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].disabled = busy;
    }
  }

  function purgeError(err) {
    if (err && err.code === "invalid_credentials") {
      return "Mật khẩu không đúng. Dữ liệu chưa bị xóa.";
    }
    return OGK.describeError(err);
  }

  function showCounts(form, counts) {
    for (var i = 0; i < COUNT_KEYS.length; i++) {
      var slot = form.querySelector('[data-count="' + COUNT_KEYS[i] + '"]');
      var value = counts && counts[COUNT_KEYS[i]];
      if (slot) {
        slot.textContent = typeof value === "number" ? String(value) : "0";
      }
    }
    form.querySelector('[data-role="purge-result"]').hidden = false;
  }

  function refreshReport() {
    var filter = document.getElementById("report-filter");
    if (filter && window.htmx) {
      window.htmx.trigger(filter, "submit");
    }
  }

  function setupPurge(form) {
    var opener = document.querySelector('[data-action="purge-open"]');
    var cancel = form.querySelector('[data-action="purge-cancel"]');
    var msg = form.querySelector('[data-role="purge-message"]');
    var result = form.querySelector('[data-role="purge-result"]');
    var password = form.elements.password;
    var confirmBox = form.elements.confirm;

    function setOpen(open) {
      form.hidden = !open;
      if (opener) {
        opener.setAttribute("aria-expanded", open ? "true" : "false");
      }
      if (open) {
        password.focus();
      } else {
        password.value = "";
        confirmBox.checked = false;
        OGK.showMessage(msg, "");
      }
    }

    if (opener) {
      opener.addEventListener("click", function () {
        setOpen(form.hidden);
      });
    }
    if (cancel) {
      cancel.addEventListener("click", function () {
        setOpen(false);
      });
    }

    form.addEventListener("submit", async function (event) {
      event.preventDefault();
      var childId = form.getAttribute("data-child-id");
      OGK.showMessage(msg, "");
      result.hidden = true;
      if (!password.value) {
        OGK.showMessage(msg, "Hãy nhập mật khẩu.");
        return;
      }
      if (!confirmBox.checked) {
        OGK.showMessage(msg, "Hãy tích ô xác nhận để tiếp tục.");
        return;
      }
      setBusy(form, true);
      try {
        var counts = await OGK.api(
          "POST",
          "/children/" + encodeURIComponent(childId) + "/purge",
          { body: { password: password.value }, csrf: true }
        );
        password.value = "";
        confirmBox.checked = false;
        showCounts(form, counts);
        refreshReport();
      } catch (err) {
        // A wrong password is a 401 from the purge call only; never leave the page.
        OGK.showMessage(msg, purgeError(err));
        password.focus();
      }
      setBusy(form, false);
    });
  }

  var purgeForm = document.querySelector('form[data-action="purge"]');
  if (purgeForm) {
    setupPurge(purgeForm);
  }
})();