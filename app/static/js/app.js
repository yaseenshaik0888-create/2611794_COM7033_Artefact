// Yaseen Shaik
// STUDENT ID-2611794

/*
  Small progressive enhancements only. The site works fully without JavaScript, and every
  rule shown here is enforced again on the server. This file is loaded from our own origin,
  so it is allowed by the Content Security Policy (script-src 'self'); no inline script is used.
*/
(function () {
  "use strict";

  // Mobile navigation toggle.
  var toggle = document.querySelector(".nav-toggle");
  var nav = document.getElementById("site-nav");
  if (toggle && nav) {
    toggle.addEventListener("click", function () {
      var open = nav.classList.toggle("is-open");
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
    });
  }

  // Show the explicit consent box only for Wellbeing and Disability requests.
  // The server still refuses these categories without consent (UK GDPR Article 9).
  var category = document.getElementById("category");
  var consentBox = document.getElementById("consent-box");
  if (category && consentBox) {
    var special = (consentBox.getAttribute("data-special") || "").split(",");
    var update = function () {
      var needs = special.indexOf(category.value) !== -1;
      consentBox.classList.toggle("is-hidden", !needs);
    };
    category.addEventListener("change", update);
    update();
  }

  // Live character counters for long text fields (helps users stay within the limits).
  var fields = document.querySelectorAll("textarea[maxlength]");
  Array.prototype.forEach.call(fields, function (field) {
    var counter = document.createElement("div");
    counter.className = "help";
    counter.setAttribute("aria-live", "polite");
    field.parentNode.insertBefore(counter, field.nextSibling);
    var max = parseInt(field.getAttribute("maxlength"), 10);
    var render = function () {
      counter.textContent = field.value.length + " of " + max + " characters used";
    };
    field.addEventListener("input", render);
    render();
  });
})();
