"use strict";

/**
 * The page an upload link opens (uploadRouter.js serves it). One static
 * document for every link: the ticket lives in the URL fragment, which the
 * browser never sends, and the script below hands it to the receiver in a
 * header. Nothing here is specific to a link, a user or a host.
 */

const { layout, esc, STYLE } = require("./loginPage");
const { TICKET_HEADER, FILENAME_HEADER } = require("./uploadCore");

const TEXTS = {
  ar: {
    dir: "rtl",
    title: (app) => `${app} — رفع صورة`,
    heading: (app) => app,
    intro: "اختر الصورة المطلوبة ثم اضغط رفع.",
    pick: "اختر صورة",
    send: "رفع",
    sending: "جارٍ الرفع…",
    done: "تم رفع الصورة. ارجع إلى المحادثة وأكمل.",
    again: "إذا اخترت صورة خاطئة، اختر الصحيحة وارفعها من جديد.",
    limits: (maxMb) => `صورة واحدة، بحد أقصى ${maxMb} ميغابايت.`,
    errors: {
      invalid_or_expired_link: "هذا الرابط غير صالح أو انتهت مدته. اطلب رابطاً جديداً من المحادثة.",
      link_expired: "انتهت صلاحية هذا الرابط. اطلب رابطاً جديداً من المحادثة.",
      too_large: "الصورة أكبر من الحد المسموح.",
      empty: "لم تصل أي صورة. اختر صورة وحاول مرة أخرى.",
      unsupported_type: "هذا النوع من الملفات غير مقبول هنا.",
      forbidden: "حسابك لا يملك صلاحية رفع هذه الصورة.",
      not_found: "السجل المطلوب غير موجود.",
      conflict: "تعذّر الرفع بسبب تعارض. راجع المحادثة.",
      host_error: "تعذّر حفظ الصورة. حاول مرة أخرى.",
      no_answer: "الخادم لم يرد. قد تكون الصورة حُفظت: تحقق من المحادثة قبل إعادة المحاولة.",
      rate_limited: "محاولات كثيرة. انتظر دقيقة ثم حاول.",
    },
  },
  en: {
    dir: "ltr",
    title: (app) => `${app} — upload an image`,
    heading: (app) => app,
    intro: "Pick the image, then press Upload.",
    pick: "Choose an image",
    send: "Upload",
    sending: "Uploading…",
    done: "The image was uploaded. Go back to the conversation and continue.",
    again: "Picked the wrong image? Choose the right one and upload again.",
    limits: (maxMb) => `One image, up to ${maxMb} MB.`,
    errors: {
      invalid_or_expired_link: "This link is not valid or has expired. Ask for a new one in the conversation.",
      link_expired: "This link has expired. Ask for a new one in the conversation.",
      too_large: "The image is larger than allowed.",
      empty: "No image arrived. Pick one and try again.",
      unsupported_type: "This kind of file is not accepted here.",
      forbidden: "Your account is not allowed to upload this image.",
      not_found: "The record this image belongs to was not found.",
      conflict: "The upload was refused because of a conflict. Check the conversation.",
      host_error: "The image could not be saved. Try again.",
      no_answer: "The server did not answer. The image may have been saved: check the conversation before trying again.",
      rate_limited: "Too many attempts. Wait a minute and try again.",
    },
  },
};

/** The page's texts for a locale ('ar' | 'en', default 'en'), with a host's overrides on top. */
function texts(locale, overrides) {
  const base = TEXTS[locale] || TEXTS.en;
  const over = overrides || {};
  return { ...base, ...over, errors: { ...base.errors, ...(over.errors || {}) } };
}

const PAGE_STYLE = `${STYLE}
input[type=file] { width:100%; margin-top:14px; font-size:1rem; }
img.preview { display:block; max-width:100%; max-height:260px; margin:14px auto 0; border-radius:8px; border:1px solid var(--line); }
button[disabled] { opacity:.55; cursor:default; }
[hidden] { display:none !important; }
`;

/** A text that may be a function of one argument (as in TEXTS) or, from a host's override, a plain string. */
const say = (value, arg) => (typeof value === "function" ? value(arg) : String(value ?? ""));

/** JSON that is safe inside a <script> element. */
function scriptJson(value) {
  return JSON.stringify(value).replace(/</g, "\\u003c").replace(/>/g, "\\u003e").replace(/&/g, "\\u0026").replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029");
}

// Runs in the browser. Talks only to ./info and ./file on this origin.
function client(cfg) {
  var $ = function (id) { return document.getElementById(id); };
  var ticket = location.hash.slice(1);
  var msg = $("msg"), form = $("form"), file = $("file"), send = $("send"), preview = $("preview");
  var maxBytes = 0;
  function show(text, kind) { msg.textContent = text; msg.className = kind; msg.hidden = false; }
  function fail(code) { show(cfg.t.errors[code] || cfg.t.errors.host_error, "error"); }
  function codeOf(res) {
    if (res.status === 429) return Promise.resolve("rate_limited");
    return res.json().then(function (b) { return (b && b.error) || "host_error"; }, function () { return "host_error"; });
  }
  function headers(extra) { var h = extra || {}; h[cfg.ticketHeader] = ticket; return h; }
  if (!ticket) { fail("invalid_or_expired_link"); return; }
  fetch("info", { method: "POST", headers: headers(), cache: "no-store" }).then(function (res) {
    if (!res.ok) return codeOf(res).then(fail);
    return res.json().then(function (info) {
      maxBytes = info.maxBytes;
      if (info.label) { $("label").textContent = info.label; $("label").hidden = false; }
      $("limits").textContent = cfg.t.limits.replace("{mb}", String(Math.max(0.1, Math.floor(maxBytes / 104857.6) / 10)));
      file.accept = info.accept.join(",");
      form.hidden = false;
    });
  }).catch(function () { fail("no_answer"); });
  file.addEventListener("change", function () {
    var f = file.files[0];
    msg.hidden = true;
    if (preview.src) URL.revokeObjectURL(preview.src);
    preview.hidden = !f;
    if (f) preview.src = URL.createObjectURL(f);
    send.disabled = !f;
  });
  form.addEventListener("submit", function (e) {
    e.preventDefault();
    var f = file.files[0];
    if (!f) return;
    if (f.size > maxBytes) { fail("too_large"); return; }
    send.disabled = true;
    send.textContent = cfg.t.sending;
    var h = {}; h[cfg.filenameHeader] = encodeURIComponent(f.name);
    fetch("file", { method: "POST", body: f, headers: headers(h), cache: "no-store" }).then(function (res) {
      if (res.ok) { show(cfg.t.done + " " + cfg.t.again, "notice"); return; }
      return codeOf(res).then(fail);
    }).catch(function () { fail("no_answer"); }).then(function () {
      send.disabled = false;
      send.textContent = cfg.t.send;
    });
  });
}

/**
 * @param {object} o
 * @param {string} o.appName
 * @param {string} [o.locale]  'ar' | 'en'
 * @param {object} [o.texts]   overrides for TEXTS[locale]
 * @param {string} o.nonce     the CSP nonce of this response
 */
function renderUploadPage({ appName = "", locale, texts: overrides, nonce }) {
  const t = texts(locale, overrides);
  const cfg = {
    ticketHeader: TICKET_HEADER,
    filenameHeader: FILENAME_HEADER,
    t: { send: t.send, sending: t.sending, done: t.done, again: t.again, limits: say(t.limits, "{mb}"), errors: t.errors },
  };
  const body = `<h1>${esc(say(t.heading, appName))}</h1>
<p class="muted">${esc(t.intro)}</p>
<p id="label" hidden></p>
<form id="form" hidden>
  <p class="muted" id="limits"></p>
  <label for="file">${esc(t.pick)}</label>
  <input id="file" type="file" required>
  <img id="preview" class="preview" alt="" hidden>
  <button id="send" type="submit" disabled>${esc(t.send)}</button>
</form>
<p id="msg" role="status" aria-live="polite" hidden></p>
<script nonce="${esc(nonce)}">(${client.toString()})(${scriptJson(cfg)});</script>`;
  return layout({ title: say(t.title, appName), body, lang: TEXTS[locale] ? locale : "en", dir: t.dir, style: PAGE_STYLE });
}

module.exports = { TEXTS, texts, renderUploadPage };
