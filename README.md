# mcp-connector-kit

Connector واحد (MCP server بعيد مع OAuth 2.1) لأي مشروع Express عنده sessions على السيرفر، أو لمشروع مش Node (مثلاً PHP) كـ sidecar جنبه (القسم «مشروع مش Node» تحت). نفس الرابط بيشتغل مع **Claude** (Custom Connectors) ومع **ChatGPT** (Apps / Developer mode).

الهدف: كل مشاريعك بتستخدم نفس الكود. أي إصلاح بالـ OAuth أو البروتوكول أو سجل الحركات بينعمل هون مرة وحدة، وكل مشروع بياخده بتحديث رقم النسخة. المشروع نفسه بيكتب بس شغلتين: **ست دوال ربط** و**قائمة الأدوات**.

أصل الكود: الـ connector اللي انبنى بـ `atad_backoffice` (PR 4 و PR 5)، مسحوب ومفصول عن عتاد.

---

## الفكرة باختصار

قاعدتين بيخلّوا النمط آمن وقابل للتكرار:

1. **الـ access token هو نفس session token تبع المشروع.** ما في نظام صلاحيات جديد. المستخدم بيسجّل دخول بصفحة الدخول، وبياخد session عادية، وإيقاف المستخدم أو حذف الـ session بيقطع الـ connector فوراً.
2. **كل أداة بتستدعي route موجود بالـ API عن طريق loopback HTTP (`ctx.api`)، ومش service ولا القاعدة.** هيك كل الحمايات الموجودة (الأدوار، الصلاحيات، إخفاء التكلفة، حماية الكتابة) بتنطبق تلقائياً، وأي إصلاح بالـ API بيوصل للـ connector بدون ما تلمسه.

النتيجة: اللي بيربط الـ connector ما بيشوف إلا اللي بيشوفه على الشاشة.

### تدفق الطلب

1. الـ client بيطلب `POST /mcp` بدون token، بياخد 401 مع `WWW-Authenticate: Bearer … resource_metadata="…"`.
2. بيقرأ `/.well-known/oauth-protected-resource/mcp` و `/.well-known/oauth-authorization-server`.
3. بيسجّل حاله بـ `POST /oauth/register`، وبيفتح `/oauth/authorize` (صفحة الدخول) بالمتصفح.
4. بعد الدخول بيرجع لـ `redirect_uri?code=…&state=…&iss=…`، وبيبدّل الكود بـ tokens بـ `POST /oauth/token` مع `code_verifier`.
5. من هون ورايح كل سؤال هو `POST /mcp` مع `Authorization: Bearer <token>`، والأداة بتطلب نفس الـ API من جوّا بنفس الـ token.

---

## شرط مسبق

- **Node 20+**، **Express 4 أو 5**، **zod 4** (`z.toJSONSchema`).
- **MySQL 8 أو MariaDB 10.6+**، وأي pool بواجهة mysql2: `query(sql, params)` بترجّع `[rows]`.
- **sessions على السيرفر**: جدول بينفحص بكل طلب. بدونه ما في إلغاء token ولا قطع فوري لموظف موقوف.
- الـ middleware تبع المشروع لازم يقبل الـ session token كـ `Authorization: Bearer <token>` (عشان `ctx.api`).

---

## التركيب

```bash
npm install github:nidaldh/mcp-connector-kit#v0.1.0
```

ثبّت دايماً على tag (`#v0.1.0`)، مش على `main`. التحديث بيكون بتغيير الـ tag بـ `package.json` تبع المشروع.

> الريبو خاص. أي جهاز بيعمل `npm install` (جهازك، الـ CI، أو الـ Docker build على السيرفر) لازم يكون عنده صلاحية قراءة عليه عبر git. إذا ما بدك تتعامل مع هاد، خلّي الريبو public (ما فيه أسرار)، أو استخدم token للقراءة بس بالـ build.

انسخ ملفات الـ migration من `sql/` لمجلد الـ migrations تبع المشروع، باسم بيترتّب بعد جداول الـ users والـ sessions:

- `sql/001_oauth.sql`: الجداول `oauth_clients` و `oauth_codes` و `oauth_refresh_tokens`
- `sql/002_activity_log.sql`: جدول `mcp_activity_log` (اختياري، إذا السجل شغّال)

`user_id` و `session_id` بالجداول `varchar(64)`، فبيناسبوا أي نوع id (رقم أو uuid).

---

## الربط

```js
const { createConnector } = require("mcp-connector-kit");
const tools = require("./src/mcp/tools");   // قائمة الأدوات تبع المشروع
const hooks = require("./src/mcp/hooks");   // دوال الربط الست

const connector = createConnector({
  db: pool,
  hooks,
  tools,
  server: {
    name: "my-app",                 // اسم تقني، بيطلع بـ serverInfo وبالـ realm
    title: "My App",                // اسم بيشوفه المستخدم
    version: "1.0.0",
    instructions: "What the app is, the currency, the time zone, the language to answer in.",
  },
  publicOrigin: process.env.PUBLIC_API_ORIGIN,   // https://api.example.com (لازم بالـ production)
  oauth: { scope: "my-app" },
  loginPage: { appName: "My App", locale: "ar" }, // أو render خاص فيك (تحت)
  activity: { resolveUserName: async (id) => (await pool.query("SELECT name FROM users WHERE id = ?", [id]))[0][0]?.name },
});

app.set("trust proxy", 1);                         // خلف Caddy / Nginx / Cloudflare
app.use(connector.oauthRouter);                    // على الجذر: /.well-known/* و /oauth/*
app.use("/mcp", connector.mcpRouter);
// شاشة السجل: الـ router بيفحص كل طلب بـ hooks.authorizeActivityAccess (قسم "مين بيشوف السجل").
// بدون هالدالة قراءة connector.activityRouter بترمي خطأ، يعني السيرفر ما بيقوم.
app.use("/api/mcp-activity", connector.activityRouter);
// كل هاد قبل الـ 404 handler

cron.schedule("15 3 * * *", () => connector.purgeExpired());       // تنظيف يومي

// وين ما المشروع بيغيّر كلمة السر، أو بيوقّف مستخدم، أو بيعمل "خروج من كل الأجهزة":
await connector.revokeUser(userId);                                // بيقطع كل connectors هالمستخدم
```

### دوال الربط الست (hooks)

كلها `async`. هاي كل اللي الـ package بيعرفه عن المشروع:

| الدالة | بترجّع | وين بتنستخدم |
|---|---|---|
| `createSession(userId, { label, ip })` | `{ sessionId, token }` | بعد تبديل الكود وبكل تجديد. `label` هو `"MCP: Claude"`، خزّنه كـ user agent عشان تبين الـ session بقائمة الجلسات. الـ `token` لازم يقبله الـ middleware كـ Bearer |
| `verifyToken(token)` | `{ user, sessionId, userAgent }` أو `null` | بكل `POST /mcp`. لازم تفحص إن الـ session موجودة وما انتهت وإن المستخدم فعّال. `user.id` إجباري، والباقي بيوصل للأدوات كـ `ctx.user`. `null` بيعني 401، أما إذا الدالة رمت exception فالرد 503 مع `Retry-After`، لأن تعطّل المشروع ما بيعني إن الـ token مات |
| `deleteSession(sessionId)` | — | تدوير الـ refresh والإلغاء، و `purgeExpired` لكل صف ملغي عمره أكثر من `keepRevokedDays` قبل ما يمسحه (عادةً الـ session محذوفة أصلاً). إذا فشلت، التنظيف بيوقف وبيخلّي الصفوف الملغية للمرة الجاية. عشان هيك الـ session id ما لازم يرجع ينستخدم لـ session ثانية، لأن الاستدعاء ممكن يجي بعد أيام وبينهي الـ session الغلط. ممكن تنستدعى مرتين لنفس الـ id (إعادة محاولة بعد فشل)، فـ session مش موجودة لازم تكون no-op مش exception |
| `isUserActive(userId)` | `boolean` | قبل كل تجديد |
| `findSessionIdByToken(token)` | `sessionId` أو `null` | `/oauth/revoke` لما ينبعت access token. الـ package بيلغي بس الـ sessions اللي انعملت لـ connector، وما بيلمس session المتصفح. لـ token غلط أو مش معروف رجّع `null` وما ترمي: الـ exception معناها المشروع واقع، والرد 503 |
| `checkLogin({ action, fields, ip, req })` | `{ userId }` أو `{ error, step?, notice?, values? }` | `POST /oauth/authorize`. `fields` هي حقول الفورم بدون حقول OAuth. ارمي exception لخطأ سيرفر |

`checkLogin` بترجّع `{ userId }` لما الدخول ينجح. غير هيك الصفحة بترجع تنعرض مع `error` أو `notice`، وبالـ `step` اللي بدك (مثلاً `"otp"` بعد ما تبعت الرمز). كلمة السر والرمز ما بيرجعوا للفورم أبداً (`safeValues`).

### دوال اختيارية

الست فوق إجباريات. هدول اختياريات، والـ package بيشتغل بدونهم (بس `authorizeActivityAccess` شرط لتركيب `activityRouter`):

| الدالة | بترجّع | وين بتنستخدم |
|---|---|---|
| `tokensValidAfter(userId)` | `null`، أو `Date`، أو epoch **بالثواني**، أو نص ISO 8601 **مع timezone** | بكل تجديد وبكل تبديل كود. أي grant انعمل بهديك الثانية أو قبلها بينرفض (`invalid_grant`) والـ session تبعته بتنحذف. رجّع وقت آخر تغيير لكلمة السر أو آخر "خروج من كل الأجهزة"، و `null` إذا ما في. `userId` بيوصل نص |
| `authorizeActivityAccess(req)` | `{ scope: "all" }` (أو `true`)، أو `{ scope: "own", userId }`، أو `null` | بكل طلب على `connector.activityRouter`. التفاصيل بقسم سجل الحركات |

`tokensValidAfter` بتفشل مسكّرة: رقم بالميلي ثانية، أو `0`، أو وقت بدون timezone (`"2027-01-15 08:00:00"`) بيرمي خطأ والرد 500 `server_error` والـ token بضل زي ما هو، لأنه الغلط بالوحدة يا بيرفض الكل يا ما بيرفض حدا. المقارنة بتصير مع `created_at` تبع الصف بساعة القاعدة، فخلّي الوقت اللي بترجّعه من نفس الساعة (مثلاً عمود `password_changed_at` بينكتب بـ `NOW()`).

### صفحة الدخول

الافتراضية: حقل `identifier` وحقل `password`، و `action=password`. الخيارات: `appName`، و `locale` (`"ar"` أو `"en"`)، و `texts` لتغيير أي جملة، و `identifierType` (`text` أو `email` أو `tel`)، و `style` (CSS).

لدخول بالهاتف و OTP مثل عتاد، اكتب `render` خاص فيك واستخدم أدوات الـ package:

```js
const { loginPage } = require("mcp-connector-kit");
const { layout, hiddenFields, clientBox, esc, texts } = loginPage;

function render({ params, clientName, step = "phone", values = {}, error, notice, options }) {
  const t = texts("ar");
  const otp = step === "otp";
  return layout({
    title: "ربط عتاد", lang: "ar", dir: "rtl",
    body: `
      <h1>عتاد</h1>
      ${clientBox({ clientName, redirectUri: params.redirect_uri, appName: "عتاد", t })}
      <form method="post" action="/oauth/authorize">
        ${hiddenFields(params)}
        <input type="hidden" name="step" value="${otp ? "otp" : "phone"}">
        <label for="phone">رقم الهاتف</label>
        <input id="phone" name="phone" type="tel" required value="${esc(values.phone || "")}" ${otp ? "readonly" : ""}>
        ${otp ? `<label for="code">رمز واتساب</label><input id="code" name="code" inputmode="numeric" required>` : ""}
        <button name="action" value="${otp ? "verify_otp" : "send_otp"}">${otp ? "تأكيد" : "أرسل الرمز"}</button>
      </form>
      ${error ? `<p class="error" role="alert">${esc(error)}</p>` : ""}
      ${notice ? `<p class="notice" role="status">${esc(notice)}</p>` : ""}`,
  });
}

// و checkLogin:
async function checkLogin({ action, fields }) {
  if (action === "send_otp") { await sendOtp(fields.phone); return { step: "otp", notice: "أرسلنا الرمز." }; }
  if (action === "verify_otp") {
    const userId = await verifyOtp(fields.phone, fields.code);
    return userId ? { userId } : { step: "otp", error: "الرمز غير صحيح." };
  }
  return { error: "طلب غير معروف." };
}
```

الصفحة دايماً لازم تبيّن اسم الـ client والـ host اللي رح يروحله الكود (`clientBox`)، لأنه أي حدا بيقدر يسجّل client باسم يختاره.

---

## مشروع مش Node (PHP مثلاً): sidecar

الـ package بيضل Node، وبيشتغل كـ process صغير جنب مشروع الـ PHP. هاد بيزبط لأن تعامله مع المشروع كله HTTP: الـ access token هو session token تبع المشروع، والأدوات بتستدعي routes المشروع بـ `ctx.api`. الشي الوحيد اللي كان لازم يكون JS هو الـ hooks، و`createHttpHooks` بتحوّلها لطلبات HTTP على المشروع.

```
client ──> reverse proxy ──> /mcp و /oauth/* و /.well-known/*  ──> الـ sidecar (Node)
                        ├──> /internal/mcp-hooks/*              ──> مقفول (404)
                        └──> كل الباقي                          ──> مشروع الـ PHP

الـ sidecar ──> PHP: /internal/mcp-hooks/<hook>   (الـ hooks، بـ secret مشترك)
الـ sidecar ──> PHP: /api/...                     (ctx.api، بـ Bearer token تبع المستخدم)
الـ sidecar ──> قاعدة MySQL تبع المشروع           (جداول oauth_* و mcp_activity_log بس)
```

```js
const { createConnector, createHttpHooks } = require("mcp-connector-kit");

const connector = createConnector({
  db: mysql.createPool(process.env.DATABASE_URL),
  hooks: createHttpHooks({ base: process.env.MCP_HOOKS_BASE, secret: process.env.MCP_HOOK_SECRET }),
  tools,
  server: { ... },
  publicOrigin: process.env.PUBLIC_API_ORIGIN,
  api: { base: process.env.HOST_API_BASE },   // إجباري هون: بدونه ctx.api بيستدعي الـ sidecar نفسه
});
```

مثال كامل جاهز للنسخ بـ [`examples/sidecar/`](examples/sidecar/): `package.json` و `server.js` و `tools.js`. الـ sidecar هو مشروع Node صغير خاص فيك، فـ `mysql2` و `express` و `zod` dependencies تبعه هو، مش تبع الـ package.

### الـ contract بين الـ sidecar والـ PHP

كل hook هو `POST <MCP_HOOKS_BASE>/<اسم الـ hook>`، مع header اسمه `X-MCP-Hook-Secret`، والـ body هو JSON فيه المدخلات بأسمائها. الرد الوحيد المقبول هو `200 {"result": ...}`، وأي شي ثاني بيعتبر فشل.

| الـ hook | الـ body | `result` |
|---|---|---|
| `createSession` | `{userId, label, ip}` | `{sessionId, token}` |
| `verifyToken` | `{token}` | `{user: {id, ...}, sessionId, userAgent}` أو `null` (و `false` أو `[]` بيعتبروا `null`) |
| `deleteSession` | `{sessionId}` | أي اشي (بيتجاهله). ممكن يوصل مرتين لنفس الـ id (إعادة محاولة، أو التنظيف اليومي)، فـ session مش موجودة no-op |
| `isUserActive` | `{userId}` | `true` أو `false` حرفياً. `1` أو `"true"` بيعتبر فشل |
| `findSessionIdByToken` | `{token}` | الـ session id أو `null` (و `false` أو `[]` بيعتبروا `null`). لـ token غلط رجّع `null` وما ترمي، وإلا الإلغاء بيرد 503 |
| `checkLogin` | `{action, fields, ip, userAgent}` | `{userId}` أو `{error, step, notice, values}`. و `null` أو `false` أو `[]` بيعتبروا `{}`: دخول غلط، زي ما الـ hook بـ Node بترجّع `null` |

الدوال الاختيارية ما بتننادى إلا إذا طلبتها: `createHttpHooks({ base, secret, optional: ["tokensValidAfter", "authorizeActivityAccess"] })`. بدون `optional` الـ sidecar ما بيعرف عنهم، وهيك مشروع ما عنده الـ endpoint ما بينكسر تجديده.

| الـ hook الاختياري | الـ body | `result` |
|---|---|---|
| `tokensValidAfter` | `{userId}` | epoch بالثواني (`$dt->getTimestamp()`)، أو نص ISO مع timezone (`$dt->format(DATE_ATOM)`)، أو `null` (و `false` أو `[]` بيعتبروا `null`). ميلي ثانية أو `0` أو وقت بدون timezone = فشل |
| `authorizeActivityAccess` | `{token, ip, userAgent}` | `{scope: "all"}` أو `{scope: "own", userId}` أو `null`. `token` هو الـ Bearer token تبع اللي فاتح الشاشة، أو `null` |

- كل مفتاح بالـ body موجود دايماً، وقيمته `null` إذا مش معروف. الـ ids بتوصل **نصوص** (`"5"` مش `5`)، لأن الـ store بيخزّنها `varchar`. حوّلها قبل ما تمررها لدالة PHP typed.
- **`verifyToken` ما بترمي أبداً لـ token غلط.** رجّع `null`. الـ exception أو الـ 500 بيعتبرهم الـ sidecar "المشروع واقع" وبيرد 503، فالـ client ما بيعرف إنه لازم يعيد الربط.
- **ليش `{"result": ...}`؟** لأن `json_encode` بيحوّل الـ array الفاضية لـ `[]`، والـ frameworks ما بتبعت `null` لحالها مضبوط. لهيك `values: []` و `null` بأي حقل اختياري مقبولين وبيعتبروا "ما في".
- كل رد بينفحص بـ zod، وأي شكل غلط بيرمي exception (fail closed). الـ exception بتذكر اسم الـ hook ورقم الـ HTTP بس، وما بتذكر الـ secret ولا أي token.
- الـ redirects ممنوعة (`redirect: "error"`)، عشان الـ secret والـ tokens ما يطلعوا لمكان ثاني. الـ timeout الافتراضي 15 ثانية (`timeoutMs`).
- `checkLogin` ما بياخد `req` لأنه ما بيعبر الشبكة، فبياخد `ip` و `userAgent` بداله.

### المشروع بينادي الـ sidecar: إلغاء مستخدم

الاتجاه المعاكس طلب واحد. الـ sidecar بيركّب router داخلي بنفس الـ secret:

```js
app.use("/internal/mcp", connector.internalRouter({ secret: process.env.MCP_HOOK_SECRET }));
```

والمشروع بيناديه لما تتغيّر كلمة السر، أو ينوقف مستخدم، أو "خروج من كل الأجهزة":

```php
// Laravel
Http::withHeaders(['X-MCP-Hook-Secret' => config('services.mcp.hook_secret')])
    ->post(config('services.mcp.sidecar_base') . '/internal/mcp/revokeUser', ['userId' => (string) $user->id])
    ->throw();   // أي رد غير 200 = ما خلص، أعد المحاولة (queue job مع retry)
```

| الطلب | الرد |
|---|---|
| `POST <mount>/revokeUser` مع `X-MCP-Hook-Secret` و `{"userId": "5", "deleteSessions": true}` | `200 {"result": {"refreshTokens": 2, "codes": 0, "sessionIds": ["..."], "sessionsDeleted": true}}` |
| secret غلط أو ناقص | `403`، قبل ما ينقرأ الـ body |
| body غلط | `400` |
| القاعدة أو hook فشل | `503` مع `Retry-After`. الـ refresh tokens بتكون انلغت أول، وإعادة المحاولة بتكمّل حذف الـ sessions |

- `deleteSessions` افتراضياً `true`: الـ sidecar بينادي `deleteSession` عندك لكل session. إذا المشروع بيحذف كل sessions المستخدم لحاله، أو السيرفر بيخدم طلب واحد بنفس الوقت (`php artisan serve`، وهون نداء راجع من الـ sidecar بيعلّق)، ابعت `false` واحذف الـ `sessionIds` اللي رجعت.
- `connector.internalRouter` بيرفض ينبني بدون secret من 32 حرف. **والمسار ممنوع يكون public** زي مسار الـ hooks: اقفل `/internal/*` بالـ proxy.

### جهة الـ PHP

[`examples/php/McpHooks.php`](examples/php/McpHooks.php) ملف واحد بدون framework، بيفحص الـ secret بـ `hash_equals`، وبيوزّع على الـ hooks، وبيرجّع الغلاف. انسخه للمشروع واستدعيه من route واحد:

```php
// routes: POST /internal/mcp-hooks/{hook}
McpHooks::serve(getenv('MCP_HOOK_SECRET'), [
    'createSession'        => fn (array $a) => ['sessionId' => $id, 'token' => $plainToken],  // session جديدة للمستخدم $a['userId'] مع label = $a['label']
    'verifyToken'          => fn (array $a) => /* session حيّة ومستخدم فعّال؟ */ $found ? ['user' => ['id' => ..., 'name' => ...], 'sessionId' => ..., 'userAgent' => ...] : null,
    'deleteSession'        => fn (array $a) => /* احذف $a['sessionId'] */ null,
    'isUserActive'         => fn (array $a) => (bool) ...,
    'findSessionIdByToken' => fn (array $a) => /* id أو */ null,
    'checkLogin'           => fn (array $a) => /* افحص $a['fields'] */ ['userId' => ...],
    // اختياريات، مع optional: [...] بالـ sidecar:
    'tokensValidAfter'        => fn (array $a) => User::find($a['userId'])?->password_changed_at?->getTimestamp(),
    'authorizeActivityAccess' => fn (array $a) => /* مين صاحب $a['token']؟ */ $isAdmin ? ['scope' => 'all'] : null,
]);
```

بـ Laravel، `McpHooks::dispatch($hook, $request->header('X-MCP-Hook-Secret'), config('services.mcp.hook_secret'), $request->getContent(), $impl)` بترجّع `[status, body]`، فبترجعها `response()->json($body, $status)`. شغّلها برّا الـ middleware تبع الـ auth والـ CSRF.

`test/php.test.js` بيشغّل هاد الملف فعلياً بـ `php -S` وبيفحص الـ contract ضد `json_encode` الحقيقي (بيتخطّى إذا `php` مش موجود).

### شروط مشروع الـ PHP

- sessions على السيرفر بتنفحص بكل طلب، والـ API بيقبل الـ session token كـ `Authorization: Bearer <token>` (Laravel Sanctum بيعمل هيك). نفس الشرط تبع Node، ما تغيّر.
- **الـ sidecar و MySQL لازم يتفقوا على الـ timezone.** الـ store بيكتب أوقات الانتهاء من Node وبيقارنها بـ `NOW()` تبع MySQL. إذا الـ sidecar على UTC (container مثلاً) والسيرفر على توقيت محلي، كل كود دخول (5 دقايق) بينكتب منتهي من أول لحظة وما حدا بيقدر يربط. المثال بيحل هاد بـ pool فيه `timezone: "Z"` و `SET time_zone = '+00:00'` لكل connection، فبيصير كل اشي UTC بجداول الـ connector بس، و connections الـ PHP ما بتتأثر. إذا كتبت الـ pool بإيدك، حط نفس الإعدادين.
- **بورت الـ sidecar لازم يوصله الـ proxy بس.** `trust proxy` بياخد IP المستخدم من `X-Forwarded-For`، فأي حدا بيوصل للبورت مباشرة بيختار الـ IP اللي بده (rate limit الدخول، والـ `ip` اللي بيوصل لـ PHP).
- **مسار الـ hooks ممنوع يكون public.** هاد الـ endpoint بيقدر يعمل session لأي مستخدم بس بالـ secret. اربطه على الشبكة الداخلية أو امنعه بالـ proxy، وخلّي الـ secret 32 حرف عشوائي على الأقل وبرّا الريبو.
- بعض إعدادات Apache و FastCGI بتشيل header الـ `Authorization` قبل ما يوصل PHP، وهاد بيكسر `ctx.api` بصمت. افحصه بعد النشر (تحت).
- الـ `ip` اللي بيوصل لـ PHP هو IP المستخدم مثل ما شافه الـ sidecar. صدّقه بس لأنه الطلب جاي مع الـ secret.

## الأدوات

```js
const { z } = require("zod");
const { defineTool, CREATE, UPDATE, clean } = require("mcp-connector-kit");

module.exports = [
  defineTool({
    name: "whoami",
    title: "Who am I",
    description: "The signed-in user: name, role and permissions. Call first if unsure what this user may do.",
    handler: async (_a, { api }) => api("GET", "/api/auth/me"),
  }),
  defineTool({
    name: "sales_summary",
    title: "Sales summary",
    description: "Sales totals for a date range. Admin only.",
    schema: { startDate: z.string().optional(), endDate: z.string().optional() },
    handler: async (a, { api }) => api("GET", "/api/reports/sales", { query: clean(a) }),
  }),
  defineTool({
    name: "create_expense",
    title: "Create expense",
    description: "WRITES a real expense. State exactly what will be created and get the user's confirmation first.",
    schema: { amount: z.number().positive(), note: z.string().max(200).optional() },
    annotations: CREATE,
    // أداة إنشاء: الـ package بيبعت Idempotency-Key لحاله (تحت). هون كمان بالـ body لمشروع بيقرأه من هناك.
    handler: async (a, { api, idempotencyKey }) => api("POST", "/api/expenses", { body: { ...a, idempotency_key: idempotencyKey } }),
  }),
];
```

- `schema` بيصير `z.object(schema).strict()`، فأي حقل زيادة بينرفض. وبيتحوّل لـ JSON Schema بـ `tools/list`.
- **الـ handler ما بيلمس القاعدة أبداً.** بيستدعي `ctx.api(method, path, { query, body, headers })` بس. هاي بتبعت لـ `http://127.0.0.1:$PORT` (أو `MCP_INTERNAL_API_BASE`) مع نفس الـ Bearer token، وما بتسمح لأي path يطلع برّا هاد الـ origin.
- `annotations` الافتراضي `READ`. أداة الكتابة لازم تحط `CREATE` أو `UPDATE`، وهاد كمان اللي بيخلّي السجل يعتبرها كتابة.
- لا تعرّف حقل `reason`. الـ package بيضيفه لكل أداة لحاله (تحت).
- خطأ الأداة مش خطأ بروتوكول: 403 بترجع نتيجة `isError: true` بنص مثل "Forbidden: …"، عشان النموذج يشرح للمستخدم. النص قابل للتغيير بـ `api.messages`.
- النتيجة الأطول من 60 ألف حرف بتنقص مع تلميح للنموذج يضيّق الطلب.
- المفتاح بيفيد بس إذا الـ route نفسه بيحترمه. إذا المشروع ما عنده هيك اشي، ابنيه قبل أي أداة إنشاء.

### رفع الصور (upload links)

النموذج بيشوف الصورة اللي المستخدم أرفقها بالمحادثة، بس **ما بيقدر يمرّر ملفها لأداة**: مدخلات الأداة نص بيكتبه النموذج. فإذا المشروع بده الصورة نفسها (وصل مصروف، صورة منتج)، الأداة بتعطي **رابط رفع** قصير العمر، والصورة بتوصل من طريق ثاني:

```js
defineTool({
  name: "attach_expense_receipt",
  description: "Gives the user a link to upload the receipt photo of an expense.",
  schema: { expense_id: z.number().int() },
  annotations: UPDATE,
  handler: async ({ expense_id }, ctx) => {
    const link = ctx.uploadLink({
      path: `/api/expenses/${expense_id}/receipt`,   // route عند المشروع، بيستقبل multipart
      label: `Receipt for expense ${expense_id}`,    // بيبين للمستخدم بصفحة الرفع
    });
    return {
      upload_page: link.url, expires_at: link.expiresAt, link_id: link.id, direct_upload: link.direct,
      next: "Ask the user to open upload_page and pick the photo, then confirm with get_expense.",
    };
  },
});
```

```js
createConnector({
  // ...
  uploads: { secret: process.env.MCP_UPLOAD_SECRET },   // 32 حرف أو أكثر. بدونه الميزة مطفية
});
app.use("/mcp-upload", connector.uploadRouter);          // null إذا uploads مش موجود
```

**شو بيصير:** المستخدم بيفتح `upload_page`، بيختار الصورة، والـ package بيبعتها لـ route المشروع عن طريق loopback **بتوكن المستخدم نفسه**، زي `ctx.api` بالضبط. يعني كل حمايات الـ route (صلاحية، ملكية السجل) شغّالة، والـ package ما بيخزّن الملف أبداً. و `direct_upload` لعميل بيقدر يرفع الـ bytes لحاله: `POST` على `direct.url` والصورة هي الـ body، مع `direct.ticket` بـ header اسمه `direct.ticketHeader`.

خيارات `ctx.uploadLink` (بترجّع فوراً، بدون أي طلب شبكة، وخيار غلط بيرمي خطأ):

| الخيار | الافتراضي | المعنى |
|---|---|---|
| `path` | مطلوب | route المشروع. نفس قاعدة `ctx.api`: ما بيطلع برّا الـ origin. |
| `method` | `"POST"` | `"POST"` أو `"PUT"` بس. |
| `query` | بدون | query للـ route. |
| `field` | `"file"` | اسم حقل الملف بالـ multipart. |
| `fields` | بدون | حقول نصية إضافية بالـ multipart (10 بالكثير، كل قيمة 500 حرف). |
| `label` | بدون | نص قصير بيبين بالصفحة (200 حرف). |
| `accept` | jpeg, png, webp | من `image/jpeg` `image/png` `image/webp` `image/gif`. |
| `maxBytes` | حد الـ connector | بينزّل الحد بس، ما بيرفعه. |
| `ttlSeconds` | حد الـ connector | بينزّل المدة بس. |

خيارات `uploads`: `secret` (مطلوب)، و `path` (افتراضي `/mcp-upload`، ولازم يطابق وين ركّبت الـ router)، و `maxBytes` (افتراضي 10MB، أقصاه 25MB)، و `ttlSeconds` (افتراضي 600، من 30 لـ 3600)، و `texts` (نصوص الصفحة، ولغتها من `loginPage.locale`).

**العقد مع route المشروع:**

- بيوصله `multipart/form-data` فيه الملف بحقل `field` وأي `fields`، مع `Authorization: Bearer <توكن المستخدم>`.
- **النوع من محتوى الملف مش من اسمه**: الـ package بيفحص أول bytes، وبيبعت `Content-Type` الصح للملف واسم نظيف (`[A-Za-z0-9_-]` + الامتداد الصح). ملف مش صورة بينرفض قبل ما يوصلك.
- مع كل رفع `Idempotency-Key` (نفس إعدادات `idempotency`) محسوب من **الرابط والملف**: نفس الصورة مرتين مفتاح واحد، وصورة ثانية على نفس الرابط مفتاح ثاني (عشان المستخدم يصحّح صورة غلط). فالـ route لازم **يستبدل مش يضيف**، أو يحترم المفتاح.
- رد الـ route **ما بيوصل المتصفح**. الصفحة بتعرض نصوص الـ package بس، ونص الخطأ (`error` بالـ JSON) بيروح لسجل الحركات.

**ترتيب الشغل الصح:** أنشئ السجل أول (المصروف)، بعدين اطلب رابط الرفع عليه، وبعد ما المستخدم يرفع تأكد بأداة قراءة. النموذج ما بيعرف شو ردّ المشروع على الرفع.

**بسجل الحركات:** التذكرة (`mcpu1.…`) بتنشال من كل صف قبل ما ينخزّن، بأي حقل، حتى لو المشروع ما حط قواعد redaction. وكل محاولة رفع بتذكرة صالحة صف لحاله بـ `event = 'upload'`: المستخدم، الـ route، النوع، الحجم، الـ IP، و `link_id` اللي بيربطه باستدعاء الأداة (إذا الأداة رجّعت `link.id`). بدون محتوى الملف وبدون اسمه.

**بالـ sidecar:** `uploadRouter` لازم يكون على مسار **عام** بيوصله المتصفح، عكس مسار الـ hooks.

### headers و idempotency

`ctx.api` بتاخد `headers` لكل طلب: `api("POST", "/api/x", { body, headers: { "X-Trace": id } })`. الـ `Authorization` و `Cookie` و `Host` و `Proxy-Authorization` و `Content-Length` و `Transfer-Encoding` و `Connection` بضلوا بإيد الـ package: أداة بتحاول تحط واحد منهم بترمي خطأ (بأي حالة أحرف) وما بينبعت اشي. و header باسم أو قيمة غلط (سطر جديد، حروف مش ASCII) بينرفض قبل الإرسال، عشان ما يبين كأنه "الكتابة يمكن صارت".

**مفتاح تلقائي لأدوات الإنشاء.** كل استدعاء لأداة كتابة مش idempotent (يعني `CREATE`) بياخد مفتاح، و `ctx.api` بتبعته بـ header اسمه `Idempotency-Key` على كل طلب كتابة (أي method غير `GET` و `HEAD`):

- المفتاح محسوب من: المستخدم، واسم الأداة، والمدخلات بعد الـ schema (ترتيب المفاتيح ما بيفرق، و `reason` مش داخل). فإعادة نفس الطلب بتطلّع نفس المفتاح، ومستخدم ثاني أو مدخلات ثانية بتطلّع غيره.
- **الشكل بالضبط:** `<prefix><separator><48 حرف hex صغير>`. الافتراضي `mcp-` وبعدها 48، يعني **52 حرف**، وكلها من `A-Z a-z 0-9 - _`. الـ prefix من 1 لـ 32 حرف من نفس المجموعة، والـ separator واحد من `-` `_` `.` `:`، فأقصى طول **81 حرف** (32 + 1 + 48).
- نفس المفتاح موجود بـ `ctx.idempotencyKey` إذا المشروع بيقرأه من الـ body.
- أداة بتعمل كتابتين بنفس الاستدعاء: الأولى بتاخد المفتاح، والثانية مفتاح ثاني ثابت (ونفس الاثنين عند الإعادة).
- header بتحطه الأداة بإيدها بنفس الاسم بيغلب التلقائي.
- **أدوات `UPDATE` ما بتاخد مفتاح** إلا إذا طلبت (`defineTool({ idempotency: true })`)، لأنها idempotent أصلاً، ومفتاح ثابت على المحتوى بيخلّي backend بيحترم المفاتيح يتجاهل "رجّع السعر لـ 5" بعد 5 ← 6 ← 5. و `idempotency: false` بيطفيه لأداة إنشاء.
- زي أي مفتاح على المحتوى: إنشاءين متطابقين عن قصد بدهم حقل بيختلف (ملاحظة).

```js
createConnector({
  // ...
  idempotency: { header: "Idempotency-Key", prefix: "mcp", separator: "-" },  // هاي الافتراضيات
  // header: "X-Request-Key" لتغيير الاسم، أو header: false عشان ما ينبعت (المفتاح بضل بـ ctx.idempotencyKey)
});
```

الدالة القديمة `idempotencyKey(prefix, userId, parts)` لسا بترجّع نفس مفاتيح 0.2 حرفياً (`mcp:<48 hex>`)، عشان المفاتيح المخزّنة عند المشاريع تضل تطابق. لـ backend بيرفض `:` استخدم `ctx.idempotencyKey`، أو مرّر `{ separator: "-" }` كمدخل رابع.

خيارات `api`: `base` (افتراضي `MCP_INTERNAL_API_BASE` أو `http://127.0.0.1:$PORT`)، و `timeoutMs` (افتراضي 130 ثانية، خلّيه أطول من أبطأ كتابة عندك)، و `appName`، و `messages`.

---

## سجل الحركات

مفعّل افتراضياً (`activity: false` بيطفيه). كل تسجيل دخول (`event = 'connect'`) وكل استدعاء أداة (`event = 'tool_call'`)، قراءة أو كتابة، مهما كانت النتيجة (`ok` أو `error` أو `invalid` أو `unknown_tool`)، بينكتب صف بـ `mcp_activity_log` مع المستخدم واسمه، والـ session، والـ client، والأداة، والمدخلات (لحد 4000 حرف)، والمدة، والـ IP. نص النتيجة بينحفظ لأدوات الكتابة بس، لأنه فيه رقم الشي اللي انعمل أو اتغيّر.

**سبب الطلب (`reason`)**: كل أداة بتقبل حقل اختياري `reason` (لحد 500 حرف)، والنموذج بيعبّيه باللي طلبه المستخدم، لأن السيرفر ما بيشوف المحادثة. الـ package بيضيفه للـ schema بـ `tools/list`، وبيشيله من المدخلات قبل الـ schema الـ strict تبع الأداة، وبيضيف جملة للـ instructions بتطلب من النموذج يعبّيه. هاد كلام النموذج، مش نص المحادثة: سياق مش دليل.

- السجل ما بيوقّف الطلب. إذا فشلت الكتابة بالسجل، بينكتب خطأ بالـ console والرد بيروح عادي.
- بدون foreign key للـ users عن قصد، واسم المستخدم بيننسخ بكل صف (`resolveUserName`).
- القراءة: `connector.activityRouter` (`GET /?user_id=&tool=&event=&outcome=&writes_only=1&from=&to=&limit=&before_id=`) أو `connector.activity.list(filters)`. الصلاحية بالقسم الجاي.
- ما في حذف تلقائي. إذا بدك: `connector.activity.purgeOlderThan(days)`.

### مين بيشوف السجل

الـ router بيفحص كل طلب بـ `hooks.authorizeActivityAccess(req)`:

```js
hooks.authorizeActivityAccess = async (req) => {
  const user = await userFromRequest(req);            // زي ما المشروع بيعرف المستخدم
  if (!user) return null;                             // 403
  if (user.role === "admin") return { scope: "all" }; // كل الصفوف، وبيقدر يفلتر بـ user_id
  return { scope: "own", userId: user.id };           // صفوفه هو بس، مهما حط بـ ?user_id=
};
app.use("/api/mcp-activity", connector.activityRouter);
```

- أي رد غير هدول (`false`، `{}`، `scope` مش معروف، `own` بدون `userId`) = 403. القراءة صارمة عن قصد: شكل مش مفهوم رفض، مش موافقة.
- إذا الدالة رمت exception الرد 503 وما بينقرأ ولا صف (fail closed).
- **بالـ sidecar**: `createHttpHooks({ ..., optional: ["authorizeActivityAccess"] })`، والـ sidecar بيسأل المشروع على `POST <base>/authorizeActivityAccess` بالـ Bearer token تبع اللي فاتح الشاشة. فشاشة الأدمن بتطلب السجل من الـ sidecar بنفس الـ session token.
- **الدالة إجبارية لتركيب الشاشة.** بدونها قراءة `connector.activityRouter` بترمي خطأ وقت التشغيل: ما في router مفتوح. التسجيل نفسه بيشتغل بدونها، و `connector.activity.list(filters)` بتضل للمشروع اللي بيبني شاشته بإيده (وهو المسؤول عن حمايتها).
- `connector.activity.router({ authorize })` نفس الـ router لو بدك تبنيه بإيدك، وبيرفض ينبني بدون الدالة.
- **جاي من 0.x؟** `app.use(path, requireAdmin, connector.activityRouter)` ما عاد يكفي: اكتب `authorizeActivityAccess` (ممكن تكون نفس فحص `requireAdmin`)، وبعدها الـ guard القديم صار زيادة.

### حجب الحقول الحساسة (redaction)

افتراضياً المدخلات بتنحفظ زي ما هي. لتحجب حقول قبل ما ينكتب الصف:

```js
createConnector({
  // ...
  activity: {
    redact: ["password", "card.number", "payments.*.iban"],
    // أو: redact: { fields: [...], custom: (row) => ({ ...row, reason: null }) }
  },
});

defineTool({ name: "set_pin", /* ... */ redact: ["pin"] });                                   // بتنضاف على العامة
defineTool({ name: "list_pages", /* ... */ redact: { fields: [], replaceGlobal: true } });    // هاي الأداة: قواعدها بس
```

- **اسم بدون نقطة** (`"password"`) بيطابق هاد المفتاح بأي عمق. **مسار بنقط** (`"card.number"`) بيطابق من الجذر، و `*` أي مفتاح واحد. المطابقة مش حساسة لحالة الأحرف، والـ arrays شفافة (القاعدة بتشوف جوّاها).
- القيمة المحجوبة بتصير `"[REDACTED]"` والمفتاح بضل، فالسجل بيبيّن إن الحقل انبعت. قيمة object بتنحجب كلها.
- بينطبق على: المدخلات، ونتيجة أداة الكتابة المحفوظة (نفس القواعد على الـ object اللي رجع)، ونص الخطأ. وكل قيمة انحجبت طولها 4 أحرف أو أكثر بتنمسح كمان من النصوص الحرة: نتيجة نصية، ورسالة الخطأ، والـ `reason`.
- القواعد العامة بتغطي كمان الصفوف اللي ما إلها أداة: مدخلات غلط (`invalid`) وأداة مش موجودة (`unknown_tool`).
- الحجب قبل القصّ، فالـ preview تبع مدخلات طويلة ما فيه القيمة الأصلية.
- `custom(row)` بتشتغل آخر اشي على `{ tool, outcome, isWrite, arguments, reason, result, error }` بعد حجب الحقول، وبترجّع أي من الأربعة الأخيرة معدّلة. لازم تكون sync. إذا رمت exception أو رجّعت شكل غلط، الصف بينكتب بعلامات بدل القيم (`{"_redaction_failed": true}` و `[REDACTED]`): ولا مرة القيم الأصلية، ولا مرة بدون صف.
- الحجب للسجل بس. النموذج بيشوف نتيجة الأداة كاملة.
- `reason` كلام النموذج وما إله حقول: بينمسح منه بس اللي انحجب من المدخلات. إذا بدك تشيله كله، `custom`.

---

## OAuth: شو بيعمل الـ package

| Endpoint | المعيار | شو بيعمل |
|---|---|---|
| `GET /.well-known/oauth-protected-resource/mcp` | RFC 9728 | مين الـ authorization server |
| `GET /.well-known/oauth-authorization-server` | RFC 8414 | عناوين الـ endpoints، و S256 بس |
| `POST /oauth/register` | RFC 7591 | تسجيل client عام (`token_endpoint_auth_method: none`) |
| `GET` و `POST /oauth/authorize` | OAuth 2.1 | صفحة الدخول، وبعد النجاح تحويل مع `code` و `state` و `iss` |
| `POST /oauth/token` | OAuth 2.1 | `authorization_code` مع PKCE، و `refresh_token` |
| `POST /oauth/revoke` | RFC 7009 | إلغاء refresh أو access token. إذا المشروع ما رد (hook رمت exception) الرد 503 مع `Retry-After`، والـ client بيعيد المحاولة |

القواعد الأمنية، وكلها مغطاة بالاختبارات:

- PKCE S256 إجباري، والـ plain مرفوض.
- الـ redirect URI لازم https، أو http على localhost بس (للـ Inspector)، ومطابقة حرفية مع المسجّل، بدون fragment أو credentials.
- client أو redirect URI غلط = صفحة خطأ ومش redirect، عشان السيرفر ما يصير open redirector.
- **حصر عناوين التحويل (اختياري، 1.1+):** `oauth: { allowedRedirectHosts: ["claude.ai", "claude.com", "chatgpt.com", "localhost"] }`. بدونه أي حدا بقدر يسجّل client بأي عنوان https، ويبعت لموظف رابط دخول حقيقي على دومينك، وإذا الموظف دخل بيروح الـ code لموقع المرسل (الصفحة بتعرض وين رح يتحوّل، بس هذا كل الحماية). معه التسجيل بينرفض لأي host مش بالقائمة (مطابقة حرفية للـ host، أي port، بدون subdomains)، وصفحة الدخول بترفض حتى الـ clients اللي تسجّلوا قبل القائمة. بس الـ grants اللي أخذوها قبل (refresh tokens) بتضل شغّالة لحد ما تنتهي أو تلغيها بـ `revokeUser`. قائمة فاضية أو فيها URL بدل host = خطأ عند التشغيل. لما تحطه تأكد من عناوين الـ callback الحالية لكل client بتستخدمه.
- الكود بيعيش 5 دقايق وبينستخدم مرة وحدة. الخطوات اللي بتنستخدم مرة وحدة هي `UPDATE … WHERE used_at IS NULL` والـ `affectedRows` بيحدد مين ربح، فطلبين بنفس اللحظة ما بياخدوا نفس الكود. الكود اللي فشل بالـ PKCE بينحرق.
- الـ refresh token بيعيش 90 يوم وبيتدوّر بكل استخدام: القديم بينلغى، والـ session تبعه بتنحذف، وبينعمل زوج جديد. وبيرتبط بالـ client اللي أخذه.
- التدوير ما بيحرق الـ token إذا المشروع فشل بالنص. الزوج الجديد بينعمل أول (`isUserActive` ثم `createSession`)، وإلغاء القديم بالـ `UPDATE` المحروس هو آخر خطوة. إذا hook رمت exception الرد 500 `server_error` والـ refresh token والـ access token القديمين بضلوا شغّالين. طلبين تجديد بنفس اللحظة: واحد بيربح، والثاني بيحذف الزوج اللي عمله.
- الإلغاء ما بيرد 200 إلا لما يخلص. إذا المشروع فشل بالنص الرد 503، والترتيب مختار عشان إعادة المحاولة تكمّل حتى لو المشروع عمل الشغل وضاع بس الرد: بالنوعين الصف بينعلّم ملغي أول وبعدين الـ session بتنحذف، فأي تدوير شغّال بنفس اللحظة بيخسر وبيمسح الزوج اللي عمله. وإعادة المحاولة بتلاقي الـ refresh token بالـ hash حتى لو صار ملغي، فبتكمّل حذف الـ session.
- المستخدم الموقوف بينقطع بأول طلب (`verifyToken`)، والتجديد بينرفض (`isUserActive`).
- التجديد بيسأل المشروع كل مرة: `isUserActive`، وبعدها `tokensValidAfter` إذا موجودة. وتبديل الكود بيسأل `tokensValidAfter` كمان. فمن لحظة ما المشروع يقول "هالـ grant خلص"، ما في تجديد.
- إلغاء access token بيلغي الـ refresh token تبعه، وما بيلمس session متصفح أبداً.
- منع الـ iframe على صفحة الدخول: `Content-Security-Policy: frame-ancestors 'none'` و `X-Frame-Options: DENY`.
- Rate limit لكل IP: الدخول 10 بالدقيقة، والتسجيل 10، والـ token ستين، والإلغاء 30. الافتراضي بالذاكرة (replica وحدة). لأكثر من replica مرّر `rateLimit: ({ windowMs, max }) => middleware`.
- `Cache-Control: no-store` على كل رد فيه tokens.
- بالقاعدة بس SHA-256 للأكواد والـ refresh tokens.

### إلغاء كل connectors مستخدم

تغيير كلمة السر عند المشروع ما بيلغي لحاله الـ refresh token تبع الـ connector: الـ connector بيرجع يجدّد وبياخد session جديدة. لهيك **المشروع لازم ينادي `revokeUser` بثلاث حالات: تغيير كلمة السر، إيقاف المستخدم، و"خروج من كل الأجهزة".**

```js
const out = await connector.revokeUser(userId);
// { refreshTokens: 2, codes: 0, sessionIds: ["..."], sessionsDeleted: true }
```

- بيحرق الأكواد اللي لسا ما انستخدمت، وبيلغي كل الـ refresh tokens، وبيحذف الـ sessions اللي وراهم (يعني الـ access tokens) بـ `deleteSession`. sessions المتصفح مش شغله وما بيلمسها.
- الصفوف أول والـ sessions ثاني، زي `/oauth/revoke`: تدوير شغّال بنفس اللحظة بيخسر وبيمسح الزوج اللي عمله. مغطّى باختبار على MySQL حقيقي بالترتيبين.
- إذا المشروع أو القاعدة فشلوا بالنص بيرمي exception. أعد النداء: بيرجع يحذف sessions كل صف انلغى بآخر ساعة (no-op للي انحذفت)، فالإعادة بتكمّل.
- `revokeUser(userId, { deleteSessions: false })` ما بينادي `deleteSession` وبيرجّع الـ `sessionIds` للمشروع يحذفها هو.
- لمشروع مش Node: نفس الاشي كـ endpoint (قسم الـ sidecar، "المشروع بينادي الـ sidecar").
- `tokensValidAfter` خط دفاع ثاني لنفس الحالات: إذا النداء ما وصل (queue واقف، deploy)، التجديد الجاي بينرفض لحاله.

## بروتوكول MCP

Stateless: كل `POST /mcp` بيحمل JSON-RPC وبيرجع JSON عادي، بدون SSE وبدون sessions، فبيشتغل خلف أي proxy أو Cloudflare. الـ methods: `initialize` (بيرجّع نفس الـ protocolVersion إذا مدعوم، وإلا `2025-06-18`)، و `ping`، و `tools/list`، و `tools/call`، و `resources/list` و `resources/templates/list` و `prompts/list` بقوائم فاضية. الـ notifications بتاخد 202. والـ batches مدعومة. `GET` و `DELETE /mcp` بيرجعوا 405. بدون token أو بـ token ميّت الرد 401 مع `WWW-Authenticate`، وإذا `verifyToken` رمت exception (المشروع واقع) الرد 503 مع `Retry-After: 5` وبدون `WWW-Authenticate`، عشان الـ client ما يطلب من المستخدم يعيد الربط.

البروتوكول مكتوب يدوياً بدون `@modelcontextprotocol/sdk`، لأن الـ npm registry كان محجوب ببيئة الجهاز والمشروع ما بياخد مكتبات بدون موافقة. لما تتغيّر المواصفات، التحديث بيصير هون بـ `lib/protocol.js` مرة وحدة.

---

## حدود معروفة، اعرفها قبل ما تستخدمه

- **الـ token مش محصور بالـ connector.** الـ access token هو session كاملة، وبيشتغل على كل الـ API مش بس على الأدوات. الـ scope شكلي، والـ `resource` بيوصل وما بينفحص. إذا تسرّب، بيعطي صلاحيات المستخدم كلها لحد ما تنحذف الـ session.
- **ما في كشف لإعادة استخدام refresh token.** القديم بعد التدوير بينرفض بس، وما بيلغي الأزواج الجديدة.
- **الـ annotations تلميح، مش حماية.** Claude و ChatGPT عادةً بيطلبوا تأكيد قبل أداة كتابة، بس هاد قرار الـ client، والمستخدم بيقدر يختار "اسمح دايماً". ونتائج الأدوات فيها نصوص من مصدر خارجي ممكن تحاول توجّه النموذج. خلّي أدوات الكتابة قليلة، وكل وحدة محمية بالـ route نفسه (صلاحية، حدود، idempotency).
- **جدول `oauth_clients` ما بيتنظّف.** أي حدا بيقدر يسجّل client (10 بالدقيقة لكل IP).
- **التدوير مش ذرّي مع المشروع بالكامل.** إذا `createSession` انتهى وقتها بس المشروع عمل الـ session فعلاً، بتضل session يتيمة ما حدا معه الـ token تبعها (بتبين بقائمة الجلسات لحد ما تنتهي). وحذف الـ session القديمة بعد التدوير محاولة وحدة: إذا فشل بهديك اللحظة، الـ access token القديم بضل شغّال لحد ما `purgeExpired` يعيد محاولة الحذف قبل ما يمسح الصف الملغي (بعد `keepRevokedDays`، وإذا المشروع لسا واقع بيخلّي الصف للمرة الجاية). بس الصف اللي خلص عمره (90 يوم) بينمسح بكل الأحوال، وبعدها `/oauth/revoke` بيعتبر الـ session تبعه session متصفح وما بيلغيها. ونفس الاشي لـ session ما انلغت وعاشت عند المشروع أكثر من الـ refresh token تبعها. الحل الكامل بده idempotency key بـ `createSession`، وهاد تغيير بتوقيع الـ hook (major).
- **`revokeUser` ودخول بنفس اللحظة.** كود انبدّل قبل `revokeUser` بلحظة ممكن يكتب الـ refresh token تبعه بعده، فبضل شغّال. بدون `tokensValidAfter` هاد سباق مفتوح (نافذته أجزاء من الثانية)؛ معها بينرفض بأول تجديد.
- **إعادة محاولة `revokeUser` إلها ساعة.** بعدها الـ sessions اللي ما انحذفت بتستنى `purgeExpired` (بعد `keepRevokedDays`). خلّي الإعادة بـ queue job مش يدوية.
- **`tokensValidAfter` بتقارن بالثانية وبساعتين.** grant انعمل بنفس ثانية الـ cut-off بينرفض (المستخدم بيعيد الربط). وإذا ساعة المشروع سابقة ساعة القاعدة، ربط جديد بهالفرق بينرفض عند أول تجديد.
- **مسار الـ hooks بالـ sidecar أقوى من أي اشي ثاني بالـ package.** بالـ secret لحاله بتقدر تعمل session لأي مستخدم. الـ secret لازم يضل سرّي، والمسار لازم يضل داخلي.
- **رابط الرفع بيشتغل لأي حدا معه.** طول مدته (10 دقايق افتراضياً) اللي معه الرابط بيقدر يرفع صورة على هداك الـ route بس، كهداك المستخدم. ما بيقدر يقرأ اشي ولا يوصل route ثاني. خلّي المدة قصيرة.
- **التذكرة فيها توكن المستخدم، مشفّر.** أمانها من أمان `uploads.secret`: سر متسرّب + رابط ممسوك = الـ session كلها. عامله زي secret الـ hooks. وتغيير السر بيموّت الروابط المفتوحة.
- **رابط الرفع مش لمرة وحدة.** ما في جدول، فالـ package ما بيقدر يمنع رفع ثاني على نفس الرابط؛ الحماية هي الـ `Idempotency-Key` و route بيستبدل.
- **النموذج ما بيعرف رد المشروع على الرفع.** "ارفع أول وبعدين أنشئ سجل من الـ id اللي رجع" بده route قراءة عند المشروع (آخر المرفوعات).
- **الصورة بتنحمل بالذاكرة** عند الـ package قبل ما تنبعت، ولحظة الإرسال نسختين (لحد 2 × `maxBytes` لكل طلب).
- **التذكرة إلها حجم أقصى (8192 حرف).** `fields` و `label` و `query` طوال (خصوصاً بالعربي) أو توكن طويل بيخلّوا `ctx.uploadLink` ترمي خطأ "too long" بدل ما تعطي رابط ما بيفتح.
- **صور بس.** PDF وغيره مش مدعوم. و HEIC من الآيفون: Safari بيحوّله JPEG لحاله بصفحة الرفع، بس رفع مباشر لـ HEIC بينرفض (415).
- **مش مثبت إن Claude بيقدر يرفع لحاله** (`direct_upload`) من بيئته. لازم ينجرّب على deployment حقيقي؛ التصميم مش معتمد عليه، والمستخدم دايماً بيقدر يفتح الصفحة.
- **`openai/fileParams` تبع ChatGPT مش مدعوم.**
- **SQL خاص بـ MySQL و MariaDB.** Postgres بده store ثاني بنفس الواجهة (`createOAuthStore`).

---

## الاختبارات

```bash
npm test                                                     # بدون قاعدة (اختبار الـ PHP بيتخطّى بدون php)
MCP_KIT_TEST_DB_URL='mysql://user:pass@127.0.0.1:3306/?allowPublicKeyRetrieval=true' npm run test:db
```

MySQL 8.4 وما بعده بيطلب `caching_sha2_password`، و `mysql2` بيرفضها على اتصال بدون TLS إلا مع `allowPublicKeyRetrieval=true` (ما في خطر على `127.0.0.1`). خلّي علامات التنصيص: zsh بيقرأ `?` كـ glob. والمستخدم لازم يكون عنده صلاحية `CREATE DATABASE`.

اختبارات القاعدة ثلاث ملفات، وبيتشاركوا `test/helpers/stack.js` (قاعدة مؤقتة ومشروع وهمي): `flow.dbtest.js` للرحلة كاملة، و `revoke.dbtest.js` لـ `revokeUser` (مع سباق التدوير وفشل المشروع بالنص) و `tokensValidAfter` والـ endpoint الداخلي، و `activity.dbtest.js` لصلاحية السجل والحجب زي ما بينكتب بالجدول.

`test/flow.dbtest.js` بيعمل قاعدة مؤقتة وبيحذفها، وبيمشي الرحلة كاملة على قاعدة حقيقية ومشروع وهمي بالذاكرة: تسجيل، دخول غلط وبعدين صح، رفض verifier غلط، كود بينحرق، طلبين بنفس اللحظة على نفس الكود (واحد بس بيربح)، client ثاني ما بيقدر يستخدم الكود، أدوات عبر loopback، أداة كتابة مرفوضة لموظف، السجل مع `reason` واسم المستخدم، تدوير الـ refresh، مستخدم موقوف، الإلغاء بأنواعه، والتنظيف.

## الإعداد والنشر

- `PUBLIC_API_ORIGIN=https://api.example.com`: هاد اللي بيظهر بالـ discovery. بدونه بيننبنى من الطلب، وخلف proxy بده `trust proxy` و `X-Forwarded-Proto`.
- `MCP_INTERNAL_API_BASE` (اختياري): عنوان الـ loopback.
- الـ reverse proxy لازم يمرّر `/mcp` و `/oauth/*` و `/.well-known/*` للـ API.
- بالـ WAF أو Cloudflare bot protection، لا تعمل challenge على هالمسارات. بعد النشر افحص إن `/oauth/authorize` بيرجّع صفحتك مش صفحة Cloudflare.
- فحص بعد النشر بـ curl:
  - `curl -s https://api.example.com/.well-known/oauth-authorization-server` → الـ `issuer` صح وبـ https
  - `curl -si -X POST https://api.example.com/mcp` → 401 مع `WWW-Authenticate: Bearer … resource_metadata="…"`
  - `curl -si "https://api.example.com/oauth/authorize?client_id=x"` → 400 من صفحتك
- مع الـ sidecar، زيادة:
  - `curl -si -X POST https://api.example.com/internal/mcp-hooks/verifyToken` من برّا → لازم الـ proxy يقفله (404 أو 403 من عنده). إذا الرد `{"error":"forbidden"}`، يعني الطلب وصل لـ `McpHooks` والمسار مفتوح للعالم
  - `curl -si https://api.example.com/api/<route محمي> -H "Authorization: Bearer <session token حقيقي>"` → 200. إذا رجع 401 وهو شغّال من المتصفح، الـ Authorization header عم ينشال بالطريق

الربط:

- **Claude**: Settings ← Connectors ← Add custom connector، حط `https://api.example.com/mcp`، وخلي حقول الـ OAuth فاضية.
- **ChatGPT**: Settings ← Apps & Connectors ← Advanced ← فعّل Developer mode ← Create، حط الرابط واختار OAuth.
- محلياً: `npx @modelcontextprotocol/inspector` على `http://localhost:3000/mcp`.

## خطوات تطبيقه على مشروع جديد

1. تأكد إن المشروع عنده sessions على السيرفر، وإن الـ middleware بيقبل Bearer، و zod 4.
2. `npm install github:nidaldh/mcp-connector-kit#<آخر tag>`، وانسخ ملفات `sql/` للـ migrations.
3. اكتب `src/mcp/hooks.js` بالدوال الست، و `authorizeActivityAccess` إذا بدك شاشة السجل.
4. اكتب `src/mcp/tools.js`: ابدأ بـ `whoami` وأداة حالة. أداة لكل route مفيد، وكلها بتستدعي `ctx.api` بس.
5. لكل أداة كتابة: `CREATE` أو `UPDATE`، ووصف بيبدأ بـ "WRITES … confirm with the user first". أدوات الإنشاء بتبعت `Idempotency-Key` لحالها: تأكد إن الـ route بيحترمه. وأي حقل حساس حطه بـ `activity.redact`.
6. اكتب `server.instructions`: شو المشروع، والعملة، والتوقيت، ولغة الرد.
7. ركّب الـ routers والتنظيف اليومي وشاشة السجل للأدمن، ونادي `connector.revokeUser(userId)` من تغيير كلمة السر وإيقاف المستخدم و"خروج من كل الأجهزة".
8. شغّل اختبارات المشروع، وجرّب الرحلة بحساب أدمن وحساب بصلاحيات أقل.
9. حط `PUBLIC_API_ORIGIN`، وانشر، وافحص بالـ curl.
10. اربطه من Claude و ChatGPT واسأل سؤال حقيقي.
11. ضيف سطر بـ CLAUDE.md المشروع: "MCP connector: `mcp-connector-kit` (github.com/nidaldh/mcp-connector-kit). الأداة بتستدعي route، مش service. أي إصلاح بالـ OAuth أو البروتوكول بينعمل بالـ package، مش هون."

## القاعدة اللي بتحمي التوحيد

أي إصلاح بالـ OAuth أو البروتوكول أو السجل بينعمل **هون بس**، مع اختبار، وبعدين tag جديد، وكل مشروع بيرفع رقم النسخة. أي شي خاص بمشروع بيروح بأدواته أو بدوال الربط تبعه. لا تعدّل نسخة الـ package جوّا `node_modules` تبع مشروع.

### إصدار نسخة

1. `npm test` و `npm run test:db` لازم يمرّوا.
2. ارفع `version` بـ `package.json` (patch للإصلاح، minor لميزة، major لأي تغيير بيكسر الـ hooks أو الجداول).
3. سجّل التغيير بـ `CHANGELOG.md`، وإذا في migration جديدة اذكرها.
4. ادمج لـ `main`، وبعدين اعمل الـ tag من https://github.com/nidaldh/mcp-connector-kit/releases/new (Choose a tag ← `v0.1.1` ← Create new tag ← Publish). جلسات Claude السحابية ما بتقدر تدفع tags، فهاي الخطوة إلك. لحد ما ينعمل الـ tag، المشروع بيقدر يثبّت على commit: `github:nidaldh/mcp-connector-kit#<sha>`.
