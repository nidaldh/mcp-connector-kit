"use strict";

/**
 * The login page Claude / ChatGPT open when a user connects. Server-rendered,
 * no JavaScript. The default page asks for an identifier and a password; a
 * host with another flow (OTP, email links) passes its own `render` and can
 * reuse layout(), hiddenFields() and esc() from here.
 *
 * The OAuth request travels in hidden fields and is re-validated on every
 * POST, so editing them in the browser gains nothing. client_name comes from
 * dynamic registration (anyone can register), so it is escaped and shown next
 * to the host the code will actually be sent to.
 */

const AUTH_FIELDS = ["client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method", "scope", "resource"];

const TEXTS = {
  ar: {
    dir: "rtl",
    title: (app) => `ربط ${app} — تسجيل الدخول`,
    heading: (app) => app,
    intro: "سجّل دخولك لربط حسابك.",
    unknownClient: "تطبيق خارجي",
    asks: (who, app) => `<b>${who}</b> يطلب الوصول إلى ${app} بصلاحيات حسابك.`,
    redirectTo: "سيتم التحويل إلى:",
    identifier: "اسم المستخدم",
    password: "كلمة السر",
    submit: "دخول والسماح بالوصول",
    notYou: "إذا لم تكن أنت من بدأ عملية الربط، أغلق هذه الصفحة.",
    errorTitle: (app) => `${app} — خطأ في الربط`,
    errorHeading: "تعذّر إكمال الربط",
    errorHint: "ارجع للتطبيق وحاول إضافة الـ connector من جديد.",
    fatal: { unknown_client: "هذا التطبيق غير مسجّل (client_id غير معروف).", redirect_mismatch: "عنوان التحويل (redirect_uri) غير مطابق للتسجيل." },
    serverError: "حدث خطأ في الخادم، حاول مرة أخرى.",
    badLogin: "بيانات الدخول غير صحيحة.",
  },
  en: {
    dir: "ltr",
    title: (app) => `Connect ${app} — sign in`,
    heading: (app) => app,
    intro: "Sign in to connect your account.",
    unknownClient: "An external app",
    asks: (who, app) => `<b>${who}</b> is asking to access ${app} with your account's permissions.`,
    redirectTo: "You will be sent back to:",
    identifier: "Username",
    password: "Password",
    submit: "Sign in and allow access",
    notYou: "If you did not start connecting an app, close this page.",
    errorTitle: (app) => `${app} — connection error`,
    errorHeading: "Could not finish connecting",
    errorHint: "Go back to the app and add the connector again.",
    fatal: { unknown_client: "This app is not registered (unknown client_id).", redirect_mismatch: "The redirect_uri does not match the registration." },
    serverError: "Server error, please try again.",
    badLogin: "Wrong sign-in details.",
  },
};

function texts(locale, overrides) {
  const base = TEXTS[locale] || TEXTS.en;
  return { ...base, ...(overrides || {}), fatal: { ...base.fatal, ...((overrides && overrides.fatal) || {}) } };
}

function esc(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function hiddenFields(params) {
  return AUTH_FIELDS.filter((k) => params[k] != null && params[k] !== "")
    .map((k) => `<input type="hidden" name="${k}" value="${esc(params[k])}">`)
    .join("\n      ");
}

function redirectHost(uri) {
  try {
    return new URL(uri).host;
  } catch {
    return "";
  }
}

const STYLE = `
:root { --bg:#f5f3ef; --card:#fff; --ink:#1f1b16; --muted:#6b625a; --brand:#3b4a5a; --line:#e2ddd5; --err:#a1260d; --ok:#2f6b3a; }
@media (prefers-color-scheme: dark) { :root { --bg:#14120f; --card:#1e1b17; --ink:#f1ece6; --muted:#b3a99f; --brand:#a9c1d9; --line:#38322b; --err:#ff8a70; --ok:#8fd19a; } }
* { box-sizing: border-box; }
body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; padding:16px;
  background:var(--bg); color:var(--ink); font-family: "Segoe UI", Tahoma, "Noto Sans Arabic", system-ui, sans-serif; line-height:1.6; }
main { width:100%; max-width:420px; background:var(--card); border:1px solid var(--line); border-radius:14px; padding:28px 24px; }
h1 { font-size:1.35rem; margin:0 0 4px; color:var(--brand); }
p { margin:0 0 12px; }
.muted { color:var(--muted); font-size:.92rem; }
.client { background:var(--bg); border:1px solid var(--line); border-radius:10px; padding:10px 12px; margin:14px 0 18px; font-size:.92rem; }
.client b { overflow-wrap:anywhere; }
label { display:block; font-weight:600; margin:14px 0 6px; font-size:.95rem; }
input[type=tel], input[type=password], input[type=text], input[type=email] { width:100%; padding:11px 12px; font-size:1rem; border:1px solid var(--line);
  border-radius:8px; background:transparent; color:var(--ink); direction:ltr; text-align:left; }
input:focus-visible, button:focus-visible { outline:3px solid var(--brand); outline-offset:2px; }
button { width:100%; margin-top:16px; padding:12px; font-size:1rem; font-weight:700; border-radius:8px; cursor:pointer;
  border:1px solid var(--brand); background:var(--brand); color:var(--card); }
button.secondary { background:transparent; color:var(--brand); margin-top:10px; }
.error { color:var(--err); font-weight:600; margin-top:12px; }
.notice { color:var(--ok); font-weight:600; margin-top:12px; }
hr { border:0; border-top:1px solid var(--line); margin:20px 0 4px; }
`;

/** Full HTML document. `style` replaces the default CSS if given. */
function layout({ title, body, lang = "en", dir = "ltr", style = STYLE }) {
  return `<!doctype html>
<html lang="${esc(lang)}" dir="${esc(dir)}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>${esc(title)}</title>
<style>${style}</style>
</head>
<body>
<main>
${body}
</main>
</body>
</html>`;
}

/** The "who is asking, where will the code go" box every login page should show. */
function clientBox({ clientName, redirectUri, appName, t }) {
  const who = clientName ? esc(clientName) : esc(t.unknownClient);
  return `<div class="client">
      ${t.asks(who, esc(appName))}<br>
      <span class="muted">${esc(t.redirectTo)} <b dir="ltr">${esc(redirectHost(redirectUri))}</b></span>
    </div>`;
}

/**
 * Default page: identifier + password, posted as action=password. Host
 * options: appName, locale ('ar' | 'en'), texts (overrides), identifierType
 * ('text' | 'email' | 'tel'), style.
 */
function renderDefaultLoginPage({ params, clientName, values = {}, error, notice, options = {} }) {
  const appName = options.appName || "App";
  const t = texts(options.locale, options.texts);
  const idType = options.identifierType || "text";
  return layout({
    title: t.title(appName),
    lang: options.locale || "en",
    dir: t.dir,
    style: options.style,
    body: `
    <h1>${esc(t.heading(appName))}</h1>
    <p class="muted">${esc(t.intro)}</p>
    ${clientBox({ clientName, redirectUri: params.redirect_uri, appName, t })}
    <form method="post" action="/oauth/authorize">
      ${hiddenFields(params)}
      <label for="identifier">${esc(t.identifier)}</label>
      <input id="identifier" name="identifier" type="${esc(idType)}" autocomplete="username" required value="${esc(values.identifier || "")}" autofocus>
      <label for="password">${esc(t.password)}</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required>
      <button type="submit" name="action" value="password">${esc(t.submit)}</button>
    </form>
    ${error ? `<p class="error" role="alert">${esc(error)}</p>` : ""}
    ${notice ? `<p class="notice" role="status">${esc(notice)}</p>` : ""}
    <hr>
    <p class="muted">${esc(t.notYou)}</p>`,
  });
}

function renderErrorPage(message, options = {}) {
  const appName = options.appName || "App";
  const t = texts(options.locale, options.texts);
  return layout({
    title: t.errorTitle(appName),
    lang: options.locale || "en",
    dir: t.dir,
    style: options.style,
    body: `<h1>${esc(t.errorHeading)}</h1><p class="error" role="alert">${esc(message)}</p>
     <p class="muted">${esc(t.errorHint)}</p>`,
  });
}

module.exports = { AUTH_FIELDS, TEXTS, texts, esc, hiddenFields, redirectHost, layout, clientBox, renderDefaultLoginPage, renderErrorPage, STYLE };
