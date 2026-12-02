# 双管理站点 + 普通用户入口下 django-axes 防护边界分析与接入方案

- 分析对象：本检出的 django-axes 代码（`axes/`，任务分支 `task/676`）
- 验证运行时：Python 3.12 + Django 6.1.4 + django-ipware，axes 以可编辑方式指向本检出
- 验证方式：通读请求识别、认证后端、信号处理、handler、中间件全部相关代码；用真实 axes 代码搭建"两个 AdminSite + 一个普通用户登录入口"的最小 Django 工程做端到端复现（22 项断言全部通过）；并运行仓库现有 `test_handlers / test_backends / test_signals / test_login / test_middleware / test_failures` 共 185 个测试，全部通过
- 日期：2026-12-02

## 结论速览

**仅设置 `AXES_ONLY_ADMIN_SITE=True` 不能完整实现题述部署语义。** 这个开关只在"认证后端的前置拒绝"这一个点上按 `reverse("admin:index")` 的路径前缀做了短路；而失败信号的接收、失败计数的累计、锁定标志的置位和中间件的响应替换都是**全局、不分站点**的。实测确认：

1. 普通用户入口（或第二个管理站点）上的失败会写入与受保护管理站点**同一张计数表、同一套身份键**，并能把受保护的 `/admin/` 锁掉——跨入口的失败累计使防护边界失效，也给了攻击者用其他入口对受保护管理站点做"恶意锁定/拒绝服务"的路径。
2. 当共享计数在范围外入口被推过阈值时，**范围外入口自身也会被 Axes 中间件替换成 429 锁定响应**——尽管 `AXES_ONLY_ADMIN_SITE` 的本意是不管这些入口。
3. 反之，在共享计数已锁定时，范围外入口用**正确密码仍可登录成功**（Axes 后端对非 admin 路径直接放行，真实后端照常认证）。边界行为在三个作用点上互相不一致。
4. 该开关识别的"admin 站点"只是默认 `django.contrib.admin.site` 单例经 `reverse("admin:index")` 解析出的路径（通常是 `/admin/`）。项目自建的第二个 `AdminSite(name="ops")` 挂在 `/ops-admin/` 时，`is_admin_request()` 对它返回 `False`，开关无法把防护指向"被指定的那一个"管理站点。

要实现"只对其中一个管理站点启用登录防护、其他入口保持现有认证语义、所有请求可审计、范围内计数始终针对同一身份"，需要在 axes 已有的扩展点上增加一个**显式保护域（scope）维度**：scope 解析/标记 + 范围感知 handler（`AXES_HANDLER` 子类），范围外请求只审计不累计、不拦截，范围内按 `(scope, 身份键)` 累计与拒绝。本文第 6 节给出经端到端验证的接入方案与代码骨架。

---

## 1. 部署语义与验收标准

目标部署中有三个认证入口：

| 入口 | 示例挂载 | 期望语义 |
|---|---|---|
| A：安全团队指定受保护的管理站点 | 如 `/secure-admin/`（自定义 `AdminSite`）或默认 `/admin/` | 失败按阈值累计，超限拒绝并返回锁定响应；锁定决策只由 A 自己域内的失败驱动 |
| B：另一个管理站点 | 如 `/ops-admin/`（另一个 `AdminSite` 实例） | 保持其现有认证语义：Axes 不对它做前置拒绝，其失败不应计入 A 的锁定 |
| C：普通用户登录入口 | 如 `/accounts/login/`（`LoginView` 或自定义视图） | 同上；登录成功/失败行为与未接入站点级防护时一致 |

据此把需求拆成四条可检验标准：

1. **拒绝边界**：只有 A 的登录请求会触发 Axes 的锁定拒绝；B、C 的认证链路与响应不被 Axes 的锁定状态改变。
2. **累计隔离**：A 的失败计数与 B、C 的失败计数互不混入；A 的阈值只统计 A 域内、同一身份的失败。
3. **审计归属**：B、C 的每一次失败（以及 A 的失败）都留有可定位到入口（路径/站点）、身份、IP、UA、时间的审计记录。
4. **身份一致**：请求识别（`update_request`）、后端预检（`is_allowed`/`is_locked`）、信号记录（`user_login_failed`）三处使用同一套身份解析与键参数，避免"预检按 A 身份、记账按 B 身份"的错配。

---

## 2. 实际代码链路：四个作用点

Axes 对一次登录的干预分布在四个相互独立的作用点上。理解边界问题的关键是：**站点范围判断只存在于其中一个点。**

### 2.1 请求识别：`AxesProxyHandler.update_request`

`axes/handlers/proxy.py:77-98` 在 `is_allowed`、`is_locked`、`get_failures`、`user_login_failed`、`user_logged_in/out` 被调用前执行，向 request 挂载：

- `axes_ip_address`：`get_client_ip_address()`（`axes/helpers.py:285-328`），依次使用 `AXES_CLIENT_IP_CALLABLE`、django-ipware（受 `AXES_IPWARE_*` 配置）、`REMOTE_ADDR`；
- `axes_user_agent`（`helpers.py:331-332`，截断 255）、`axes_path_info`（`helpers.py:335-336`，取 `META["PATH_INFO"]` 截断 255）、`axes_http_accept`；
- `axes_attempt_time = now()`、`axes_locked_out = False`（仅在属性不存在时初始化，`proxy.py:89-90`）、`axes_credentials = None`、`axes_updated = True`。

注意：`path_info` 在这里只是被**采集和存档**，后续没有任何过滤键包含它（见 2.4）。

### 2.2 认证后端：唯一的站点范围闸门

标准配置把 `AxesStandaloneBackend` 放在 `AUTHENTICATION_BACKENDS` 首位（仓库测试配置 `tests/settings.py:22-25` 即如此；`AxesBackend` 是它与 `ModelBackend` 的组合）。

`AxesStandaloneBackend.authenticate`（`axes/backends.py:26-74`）的逻辑：

```python
credentials = get_credentials(username=username, password=password, **kwargs)
if AxesProxyHandler.is_allowed(request, credentials):
    return                      # 放行：返回 None，Django 继续尝试后续后端
...
if not settings.AXES_RESET_COOL_OFF_ON_FAILURE_DURING_LOCKOUT:
    request.axes_locked_out = True
raise AxesBackendPermissionDenied(...)   # PermissionDenied 子类
```

`AxesBackendPermissionDenied` 继承 `django.core.exceptions.PermissionDenied`（`axes/exceptions.py:4-7`）。

Django 6.1 的 `django.contrib.auth.authenticate()`（已核对本机安装源码）行为是：

```python
for backend, backend_path in _get_compatible_backends(request, **credentials):
    try:
        user = backend.authenticate(request, **credentials)
    except PermissionDenied:
        break          # 后端明确说"停止"：不再尝试其余后端
    if user is None:
        continue
    ...
# 没有任何后端返回 user：无条件发送 user_login_failed
user_login_failed.send(sender=__name__, credentials=_clean_credentials(credentials), request=request)
```

因此 Axes 后端拒绝时，真实密码根本不会被校验，且 `user_login_failed` 信号仍会带着**同一个 request** 发出——这正是 Axes 能在"锁定拒绝"后继续记账/发 `user_locked_out` 信号的原因。

预检的全部范围逻辑在 `AxesBaseHandler.is_allowed`（`axes/handlers/base.py:70-97`）：

```python
def is_allowed(self, request, credentials=None) -> bool:
    if settings.AXES_ONLY_ADMIN_SITE and not self.is_admin_request(request):
        return True                       # ← 站点范围唯一的生效点
    if self.is_blacklisted(request, credentials):
        return False
    if self.is_whitelisted(request, credentials):
        return True
    if self.is_locked(request, credentials):
        return False
    return True
```

`is_locked`（`base.py:125-136`）在 `AXES_LOCK_OUT_AT_FAILURE=True`（默认，`axes/conf.py:35`）时调用 handler 的 `get_failures()` 并与 `get_failure_limit()`（默认 3，`conf.py:32`）比较。

全仓 grep 确认：`AXES_ONLY_ADMIN_SITE` 在运行时路径中**只被 `base.py:85` 读取一次**（`base.py:173` 属于已弃用、主流程不调用的 `is_admin_site`）。

### 2.3 "admin 请求"是按 `admin:index` 路径字符串判定的

`axes/handlers/base.py:138-158`：

```python
def get_admin_url(self) -> Optional[str]:
    try:
        return reverse("admin:index")
    except NoReverseMatch:
        return None

def is_admin_request(self, request) -> bool:
    if hasattr(request, "path"):
        admin_url = self.get_admin_url()
        return (
            admin_url is not None
            and re.match(f"^{admin_url}", request.path) is not None
        )
    return False
```

这带来三个结构性事实：

1. **它只认识默认 AdminSite。** `admin:index` 是全局单例 `django.contrib.admin.site`（`AdminSite(name="admin")`）的 index 视图名，反解结果是该站点的挂载前缀加 `/`，默认即 `/admin/`。项目中第二个管理站点通常是 `AdminSite(name="ops")`，以 `path("ops-admin/", ops_site.urls)` 挂载，URL 命名空间是 `ops`（`reverse("ops:index")` → `/ops-admin/`），但 `reverse("admin:index")` 仍然返回 `/admin/`。实测（Django 6.1）：

   ```text
   reverse('admin:index') = /admin/
   is_admin_request(/admin/login/)      = True
   is_admin_request(/ops-admin/login/)  = False
   is_admin_request(/accounts/login/)  = False
   ```

2. **判定依据是路径前缀字符串，不是 Django 的站点/命名空间对象。** 挂载前缀变化（如把默认 admin 挂到 `/manage/admin/`）会被 `reverse` 自动跟随；但任何"第二个 AdminSite"都不在这个前缀内。正则带 `^` 和反解出的尾斜杠，不会把 `/admin-evil/` 误判为 `/admin/`。

3. **urlconf 未注册默认 admin 时全部放行。** 此时 `reverse("admin:index")` 抛 `NoReverseMatch`，`get_admin_url()` 返回 `None`，`is_admin_request()` 恒为 `False`；在 `AXES_ONLY_ADMIN_SITE=True` 下 `is_allowed` 对所有请求短路返回 `True`。官方配置文档对此有明确说明（`docs/4_configuration.rst:33`）："If `True`, lock is only enabled for admin site. Admin site is determined by checking request path against the path of `"admin:index"` view. If admin urls are not registered in current urlconf, all requests will not be locked."

仓库现有的相关测试也只覆盖到 `is_allowed` 对 `/test/` 放行和路径判定本身（`tests/test_handlers.py:41-88`），**没有**任何端到端测试验证"范围外失败不进入受保护计数"——因为当前实现本就没有这层隔离。

### 2.4 失败信号处理与累计：全局、无站点维度

信号在 `axes/apps.py:63-64` 的 `AppConfig.ready()` 中通过导入 `axes.signals` 完成注册。`axes/signals.py:26-28`：

```python
@receiver(user_login_failed)
def handle_user_login_failed(*args, **kwargs):
    AxesProxyHandler.user_login_failed(*args, **kwargs)
```

代理类（`axes/handlers/proxy.py:115-121`，带 `@toggleable`，仅受 `AXES_ENABLED` 开关控制）调用 `AXES_HANDLER` 指定的实现，默认是 `axes.handlers.database.AxesDatabaseHandler`（`axes/conf.py:110-112`）。

`AxesDatabaseHandler.user_login_failed`（`axes/handlers/database.py:125-285`）中**没有任何 `AXES_ONLY_ADMIN_SITE` 或 `is_admin_request` 判断**。其记账与累计要点：

1. 解析用户名：`get_client_username()`（`axes/helpers.py:236-282`），优先级为 `AXES_USERNAME_CALLABLE` → `credentials[AXES_USERNAME_FORM_FIELD]`（默认 `username`，并回退到 Django `USERNAME_FIELD`）→ `request.POST`；超长截断到 `AccessAttempt.username` 字段长度。
2. 构造可读客户端串 `get_client_str(...)`，其中 **path_info 始终作为最后一个分量追加**（`helpers.py:481-484`），用于日志追溯。
3. 若本次请求已被 Axes 后端标记锁定（且 `AXES_RESET_COOL_OFF_ON_FAILURE_DURING_LOCKOUT=False`），只发 `user_locked_out` 信号后返回，不新增计数（`database.py:153-164`）。
4. 白名单（用户名/IP/方法，`base.py:109-123`）命中则只记日志返回（`database.py:175-177`）。
5. 以 **`(username, ip_address, user_agent)`** 为键 `get_or_create` `AccessAttempt`（`database.py:190-202`）；模型层有对应的 `unique_together`（`axes/models.py:51`）。已存在记录则 `failures_since_start = F("failures_since_start") + 1`，并**用本次请求覆盖 `path_info` 与 `http_accept`**（`database.py:217-228`，覆盖发生在 `database.py:224-225`）；GET/POST 数据是拼接留存的。
6. 重新计算失败数 `get_failures()`（`database.py:253` → `database.py:112-123`）：对 `get_user_attempts()` 返回的每个查询集做 `Sum("failures_since_start")` 取最大值。过滤条件由 `get_client_parameters()`（`helpers.py:359-403`）生成，而允许的键**只有** `username / ip_address / user_agent`（`helpers.py:376-380`），`path_info` 不在其中，也没有 scope/site 维度。
7. 达阈值则置 `request.axes_locked_out = True`、发自定义 `user_locked_out` 信号（`database.py:256-271`）。
8. 若开启 `AXES_ENABLE_ACCESS_FAILURE_LOG`（默认 `False`，`conf.py:102-104`），追加一条 `AccessFailureLog`（含 `path_info` 与 `locked_out` 标志，`database.py:274-285`；模型见 `models.py:24-35`）。

默认锁控参数是 **`["ip_address"]`**（`conf.py:42-51` 的遗留推导结果），即 `get_failures` 实际执行 `AccessAttempt.objects.filter(ip_address=<客户端IP>)` 后对所有用户名、所有 UA 的失败求和（cooloff 时间窗内，`database.py:381-400`）。这意味着同一 NAT/代理出口后的所有登录失败天然合并。

缓存 handler 同构且同样无站点维度：缓存键是身份过滤字典拼接值的 SHA-256（`helpers.py:406-442`），`AxesCacheHandler.user_login_failed`（`axes/handlers/cache.py:68-166`）对所有入口的失败做 `cache.incr`，达阈值同样置锁定标志。

成功登录侧 `user_logged_in`（`database.py:287-328`）写 `AccessLog`（含 `path_info`、会话哈希），但 `AXES_RESET_ON_SUCCESS` 默认 `False`（`conf.py:98`），成功登录不会清零失败计数。

### 2.5 中间件：锁定响应映射也是全局的

`axes/middleware.py:42-53`：

```python
response = self.get_response(request)
if settings.AXES_ENABLED:
    if getattr(request, "axes_locked_out", None):
        credentials = getattr(request, "axes_credentials", None)
        response = get_lockout_response(request, response, credentials)
return response
```

它只认 `request.axes_locked_out`，**不看路径**。而该标志既可能由后端在预检拒绝时设置（受 `AXES_RESET_COOL_OFF_ON_FAILURE_DURING_LOCKOUT` 控制，默认 `True` 时后端不置位，`backends.py:63-64`），也可能由信号 handler 在记账越过阈值时设置（`database.py:264`）。默认配置下，即使是后端已拒绝的 admin 请求，信号处理仍会再记一次失败并由 handler 重新置位，中间件据此把视图响应替换为锁定响应（默认状态码 429，`conf.py:174`；文案/模板/URL/callable 见 `helpers.py:578-634`）。

此外，`axes/decorators.py:7-26` 的 `axes_dispatch` / `axes_form_invalid` 直接调用 `AxesProxyHandler.is_allowed(request)`（不传 credentials，用户名从 `request.POST` 取），同样经过 2.2 的路径短路。

### 2.6 三个作用点的范围感知对照

| 作用点 | 代码位置 | 是否读取站点范围 | 范围外请求的行为 |
|---|---|---|---|
| 后端前置拒绝 | `base.py:85`（经 `backends.py:52`） | **是**，仅 `admin:index` 前缀 | `is_allowed` 直接返回 `True`，Axes 后端返回 `None`，真实后端照常认证 |
| 失败记账/累计 | `database.py:125-285`、`cache.py:68-166` | **否**，全局记录 | 失败写入同一 `AccessAttempt`/缓存键，参与同一阈值计算；越阈时在该请求上置锁定标志 |
| 锁定响应 | `middleware.py:48-51` | **否**，只看 `axes_locked_out` | 若信号路径把标志置位，范围外入口的响应也被替换为 429/锁定页 |
| 审计记录 | `AccessFailureLog`/`AccessLog`/日志/`AccessAttempt.path_info` | 记录路径但不参与判定 | 每条记录都带 `path_info`，审计归属本身是完整的 |

结论：`AXES_ONLY_ADMIN_SITE` 是一个**单点闸门**，而 Axes 的防护状态（计数、锁定标志、响应）是**进程内全局共享**的。

---

## 3. 实测复现：仅设置管理站点限制的真实行为

### 3.1 复现拓扑

在工作区临时目录中用本检出的 axes 代码 + Django 6.1.4 搭建工程（验证后已清理）：

- `path("admin/", admin.site.urls)`：默认 AdminSite（namespace `admin`），即开关唯一认识的站点；
- `OpsAdminSite(AdminSite)`，`name="ops"`，挂 `path("ops-admin/", ops_site.urls)`：第二个管理站点；
- `path("accounts/login/", normal_user_login)`：普通用户登录入口，视图调用 `django.contrib.auth.authenticate()` + `login()`，失败返回 200 错误页、成功 302；
- `AUTHENTICATION_BACKENDS = ["axes.backends.AxesStandaloneBackend", "django.contrib.auth.backends.ModelBackend"]`，`AxesMiddleware` 置于中间件末尾；
- `AXES_FAILURE_LIMIT=3`，其余默认（DB handler、IP 键、`AXES_ENABLE_ACCESS_FAILURE_LOG=True`），sqlite 内存/文件库，建超级用户 `alice / CorrectPass-123`；
- 用 Django test Client 发真实 HTTP 请求，断言状态码、锁定文案与数据库记录。

### 3.2 场景一：范围外的普通用户入口喂饱计数，受保护 admin 被锁

`AXES_ONLY_ADMIN_SITE=True`，对 `/accounts/login/` 连续 3 次错误密码：

| 请求 | 结果 |
|---|---|
| 普通入口失败 #1 | 200，普通错误（无锁定文案） |
| 普通入口失败 #2 | 200，普通错误 |
| 普通入口失败 #3 | **429 + "Account locked" 锁定响应**（信号记账越过阈值，中间件替换响应） |
| 随后 POST `/admin/login/`（任意密码） | **429 + 锁定文案**——后端预检读到的共享计数已 ≥ 3，在密码校验前拒绝 |
| 锁定状态下对 `/accounts/login/` 提交 **alice 正确密码** | **302 登录成功** |

数据库与审计：`AccessAttempt` 中 alice/127.0.0.1/同一 UA 的累计 `failures_since_start=4`（3 次普通入口 + 1 次被后端拒绝的 admin 请求仍被信号记账）；`AccessFailureLog` 按事件保留路径：`{"/accounts/login/": 3, "/admin/login/": 1}`。

这一组结果同时证明了 2.6 表中的三个错位：计数跨入口合并、锁定响应泄漏到范围外入口、范围外入口的正确认证不受共享锁定影响。

### 3.3 场景二：失败来自第二个 AdminSite

同一开关下，对 `/ops-admin/login/`：匿名 GET 返回 200 登录页；3 次错误 POST 的状态序列为 `200 / 200 / 429`；随后 POST `/admin/login/` 同样得到 **429**。审计路径计数为 `{"/ops-admin/login/": 3, "/admin/login/": 1}`。

这说明：即便 B 在语义上"也是管理站点"，开关既不会把它识别为 admin（2.3），也挡不住它的失败进入全局计数；若安全团队想保护的恰恰是 `/ops-admin/` 这个第二站点，现成开关对它的前置拒绝**完全不生效**，只剩共享计数的事后效应。

### 3.4 场景三：拟议的 scope 隔离方案（原型验证）

用第 6 节的范围感知 handler 原型（项目自有 `ScopedAttempt` 表 + `ScopeMiddleware` 置 `request.axes_scope`，scope 解析把 `/admin/` 映射为 `secure_admin`，其余为 `None`；`AXES_LOCKOUT_PARAMETERS=["username"]`），同样的请求序列：

- `/accounts/login/` 3 次错误：全部 **200 普通错误**，`ScopedAttempt` 中**无任何记录**；每次失败仍写 `AccessFailureLog`（路径 `/accounts/login/`）；
- `/admin/login/` 3 次错误：`200 / 200 / 429`，第 3 次在域内达到阈值；第 4 次请求被后端预检拒绝 → 429；
- 此时对 `/accounts/login/` 提交正确密码 → **302 成功**，原有认证语义不变；
- `ScopedAttempt` 仅一行：`{scope: "secure_admin", username: "alice", failures_since_start: 4}`；`AccessFailureLog` 路径计数 `{"/accounts/login/": 3, "/admin/login/": 4}`。

该原型的 22 项断言全部通过，证明"审计全量、计数分域、拒绝只作用于受保护域、其他入口语义不变"的方案在真实 axes 代码上成立。

### 3.5 判定

`AXES_ONLY_ADMIN_SITE=True` 在以下**窄情形**下近似可用：受保护站点恰好是默认 `admin.site`（占据 `admin:index` 路径），且团队接受"所有入口共享失败计数、范围外入口在阈值跨越时也会收到锁定响应、锁定期间范围外正确凭据仍可登录"这一整套耦合行为。它**不满足**题述的部署语义，原因可归纳为：

- 它控制的是"要不要在某条路径上做后端预检"，而不是"哪个入口的失败属于哪个防护域"；
- 计数键（默认 IP，或 username/UA 组合）中没有站点/scope 维度，记账与预检共用的全局状态天然跨入口；
- 三个作用点中只有一个读取该开关，边界无法闭合；
- 它无法表达"两个 admin 中的某一个"这种选择——路径身份绑定在默认 admin 的反解名上。

---

## 4. URL 挂载与自定义认证入口对防护边界的影响

### 4.1 URL 挂载决定 axes 能看到的"站点身份"

- Django 的"管理站点"在运行时是 `AdminSite` 实例 + URL 命名空间，而 axes 的范围判定是 `request.path` 对 `reverse("admin:index")` 的**前缀字符串匹配**。两者不是同一概念：一个项目可以有任意多个 `AdminSite` 实例，但 axes 内置开关只知道名为 `admin` 的默认实例。
- 挂载方式直接改变判定结果：
  - `path("admin/", admin.site.urls)` → `admin:index=/admin/`，该站点全部子路径（`/admin/login/`、`/admin/logout/` 等）命中前缀；
  - `path("secure-admin/", SecureAdminSite(...).urls)` → 其命名空间是自定义 `name`（如 `secure_admin`），`admin:index` 仍指向默认站点；
  - 若用 `include` 或在 `settings.FORCE_SCRIPT_NAME`/前缀代理后部署，`request.path` 与 `PATH_INFO` 的差异、代理前缀都需要在 scope 解析时用与实际挂载一致的方式取路径（axes 采集 `PATH_INFO` 仅用于日志，判定用的是 `request.path`）。
- 因此任何方案都应**显式维护"受保护 scope ↔ 挂载前缀（或显式标记）"的映射**，而不是复用 `admin:index` 这一隐式约定。

### 4.2 自定义认证入口的三种接入形态

axes 的监测建立在 Django 认证信号与 `authenticate()` 流程之上（`docs/7_architecture.rst` 明确陈述了这一假设）。不同入口对边界的影响：

1. **标准流程入口**：使用 `django.contrib.auth.views.LoginView`（admin 登录内部就是 `LoginView` + `AdminAuthenticationForm`，已核对 Django 6.1 `AdminSite.login` 源码）或自定义视图中调用 `django.contrib.auth.authenticate()` / `login()`。此时首位的 `AxesStandaloneBackend`、`user_login_failed` 信号、Axes 中间件全部生效——本报告复现中的普通用户入口即属此类。边界行为完全由第 2 节的全局机制决定。
2. **第三方/JSON 认证端点**（DRF、OAuth、自研 API）：只要内部调用 `django.contrib.auth.authenticate(request, ...)`，链路相同；DRF 的 `Request` 对底层 `HttpRequest` 做代理，axes 在原 request 上挂载的属性可透传（`AxesMiddleware` 文档字符串专门提到 DRF 场景）。若端点用 `@axes_dispatch` 装饰（`docs/5_customization.rst:62-63` 有示例），预检走同一个 `is_allowed`，同样受路径短路影响，且装饰器不传 credentials、用户名从 POST 取，需保证表单字段名与 `AXES_USERNAME_FORM_FIELD` 一致。
3. **绕过 `authenticate` 的自定义认证**：如 `docs/5_customization.rst:30-113` 的示例，视图自行校验后手动 `user_login_failed.send(...)` / `user_logged_in.send(...)`。此时 axes 的信号 receiver 仍会记账（request 与 credentials 由视图提供），但**不会经过 Axes 后端预检**——是否拒绝完全取决于视图自己是否调用 `AxesProxyHandler.is_allowed` 或 `@axes_dispatch`。若自定义认证连信号都不发，axes 对该入口完全不可见，审计与防护都无从谈起。

结论：接入方案必须同时覆盖"后端预检、信号记账、中间件响应"三个作用点，并对不经过 `authenticate` 的入口显式调用 scope 感知的 `is_allowed` 与发送信号；scope 标记应在请求进入视图前由中间件统一完成，避免每个入口各自为政。

---

## 5. 推荐接入方案：显式保护域（scope）+ 范围感知 handler

设计原则：**不修改 axes 公共 API，使用其文档承诺的 `AXES_HANDLER` 可替换扩展点（`docs/5_customization.rst:9-14`）；把"站点范围"变成请求上的显式数据和计数键的一部分；审计对所有入口全量开启。** 第 3.4 节的原型已验证该模式的端到端行为。

### 5.1 拓扑与挂载

把安全团队指定的那一个管理站点实现为**具名自定义 `AdminSite` 子类**并挂到明确前缀；另一个 admin 与普通用户入口保持原样：

```python
# myproject/admin_sites.py
from django.contrib.admin import AdminSite

class SecureAdminSite(AdminSite):
    name = "secure_admin"          # URL 命名空间，同时作为 scope 键
    site_header = "Secure Administration"
    site_title = "Secure Admin"

secure_admin_site = SecureAdminSite(name="secure_admin")
# 在该站点上注册需要管理的模型（与默认 admin.site 的注册互相独立）
```

```python
# myproject/urls.py
from django.contrib import admin
from django.contrib.auth import views as auth_views
from django.urls import path
from myproject.admin_sites import secure_admin_site

urlpatterns = [
    path("admin/", admin.site.urls),                    # 管理站点 B：保持现状
    path("secure-admin/", secure_admin_site.urls),      # 管理站点 A：唯一受保护域
    path("accounts/login/", auth_views.LoginView.as_view(
        template_name="registration/login.html"), name="login"),  # 普通用户入口 C
    # ...
]
```

如果受保护的恰好是现有默认 `/admin/`，也可以保留默认站点、把 scope 前缀配置为 `/admin/`；但推荐显式自定义站点，使"受保护的是哪一个"在代码与配置中一目了然，且不依赖 `admin:index` 的隐式匹配。

### 5.2 scope 解析与请求标记

```python
# myproject/axes_scope.py
from typing import Optional
from django.http import HttpRequest

# scope 键 -> 该受保护管理站点的挂载前缀。集中维护，替代 AXES_ONLY_ADMIN_SITE 的隐式约定。
PROTECTED_SCOPE_PREFIXES = {
    "secure_admin": "/secure-admin/",
    # 若将来需要保护默认 admin，可再加："admin": "/admin/",
}

def resolve_scope(request: HttpRequest) -> Optional[str]:
    """返回受保护域键；范围外入口返回 None。"""
    path = getattr(request, "path", "") or ""
    for scope, prefix in PROTECTED_SCOPE_PREFIXES.items():
        if path.startswith(prefix):
            return scope
    return None

class ScopeMiddleware:
    """在视图与认证流程之前把 scope 挂到 request 上。"""
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        request.axes_scope = resolve_scope(request)
        return self.get_response(request)
```

对于"前缀无法唯一标识入口"或自定义认证端点的场景，可改为在受保护站点的自定义登录表单/登录视图中显式 `request.axes_scope = "secure_admin"`（自定义 `AdminSite.login_form` 或覆盖 `AdminSite.login` 改用带自定义 form 的 `LoginView`），解析函数优先读取该标记。

### 5.3 范围感知 handler（核心）

下游项目不应直接向 axes 的模型迁移里加字段（Django 迁移的 `app_label` 归属迁移所在 app，项目迁移无法干净地给 `axes.AccessAttempt` 加列；见 5.6 的产品化建议）。推荐用**项目自有分域计数表 + 继承 `AxesDatabaseHandler` 的自定义 handler**——这正是第 3.4 节已验证的原型结构：

```python
# myproject/models.py
from django.db import models

class ScopedAccessAttempt(models.Model):
    """分保护域的失败计数；键中包含 scope，path 仅作最新路径存档。"""
    scope = models.CharField(max_length=64, db_index=True)
    username = models.CharField(max_length=255, null=True, db_index=True)
    ip_address = models.GenericIPAddressField(null=True, db_index=True)
    user_agent = models.CharField(max_length=255, default="")
    failures_since_start = models.PositiveIntegerField(default=1)
    attempt_time = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = [["scope", "username", "ip_address", "user_agent"]]
```

```python
# myproject/axes_scope/handler.py
from django.db import transaction
from django.db.models import Sum
from django.utils.timezone import now

from axes.conf import settings as axes_settings
from axes.handlers.database import AxesDatabaseHandler
from axes.helpers import (
    get_client_parameters,
    get_client_username,
    get_failure_limit,
    get_cool_off_threshold,
)
from axes.models import AccessFailureLog
from axes.signals import user_locked_out

from myproject.models import ScopedAccessAttempt
from myproject.axes_scope import resolve_scope


class ScopedAxesDatabaseHandler(AxesDatabaseHandler):
    def _scope(self, request):
        return getattr(request, "axes_scope", None) or resolve_scope(request)

    # --- 作用点 1：后端预检。范围外直接放行，保持原有认证语义 ---
    def is_allowed(self, request, credentials=None) -> bool:
        if self._scope(request) is None:
            return True
        # AXES_ONLY_ADMIN_SITE 必须为 False：范围由本 handler 统一裁决，
        # 避免 base.is_allowed 里的 admin:index 短路与 scope 规则叠加冲突。
        return super().is_allowed(request, credentials)

    # --- 身份键与 stock 完全同源，保证预检/记账同一身份 ---
    def _identity_filters(self, request, credentials):
        username = get_client_username(request, credentials)
        return get_client_parameters(
            username, request.axes_ip_address, request.axes_user_agent,
            request, credentials,
        )

    # --- 作用点 2 的计数：只统计当前 scope ---
    def get_failures(self, request, credentials=None) -> int:
        scope = self._scope(request)
        if scope is None:
            return 0
        threshold = None
        if axes_settings.AXES_COOLOFF_TIME is not None:
            threshold = get_cool_off_threshold(request)
        counts = []
        for filter_kwargs in self._identity_filters(request, credentials):
            qs = ScopedAccessAttempt.objects.filter(scope=scope, **filter_kwargs)
            if threshold is not None:
                qs = qs.filter(attempt_time__gte=threshold)
            counts.append(qs.aggregate(total=Sum("failures_since_start"))["total"] or 0)
        return max(counts)

    # --- 作用点 2 的记账：所有失败都审计；只有受保护域累计 ---
    def user_login_failed(self, sender, credentials: dict, request=None, **kwargs):
        if request is None:
            return
        scope = self._scope(request)
        username = get_client_username(request, credentials)

        # 后端已判定锁定时的早期返回（与 stock 语义一致）
        if (not axes_settings.AXES_RESET_COOL_OFF_ON_FAILURE_DURING_LOCKOUT
                and getattr(request, "axes_locked_out", False)):
            request.axes_credentials = credentials
            user_locked_out.send("axes", request=request, username=username,
                                 ip_address=request.axes_ip_address)
            self._write_audit(request, username, locked_out=True)
            return

        locked_out = False
        if scope is not None and not self.is_whitelisted(request, credentials):
            with transaction.atomic():
                attempt, created = ScopedAccessAttempt.select_for_update().get_or_create(
                    scope=scope,
                    username=username,
                    ip_address=request.axes_ip_address,
                    user_agent=request.axes_user_agent,
                    defaults={"failures_since_start": 1, "attempt_time": now()},
                )
                if not created:
                    attempt.failures_since_start += 1
                    attempt.attempt_time = request.axes_attempt_time
                    attempt.save(update_fields=["failures_since_start", "attempt_time"])

            failures = self.get_failures(request, credentials)
            request.axes_failures_since_start = failures
            if (axes_settings.AXES_LOCK_OUT_AT_FAILURE
                    and failures >= get_failure_limit(request, credentials)):
                locked_out = True
                request.axes_locked_out = True      # 作用点 3：中间件据此返回锁定响应
                request.axes_credentials = credentials
                user_locked_out.send("axes", request=request, username=username,
                                     ip_address=request.axes_ip_address)

        # 无论是否在保护域，每次失败都写 append-only 审计（含真实 path_info）
        self._write_audit(request, username, locked_out=locked_out)

    def _write_audit(self, request, username, *, locked_out):
        AccessFailureLog.objects.create(
            username=username,
            ip_address=request.axes_ip_address,
            user_agent=request.axes_user_agent,
            http_accept=request.axes_http_accept,
            path_info=request.axes_path_info,
            attempt_time=request.axes_attempt_time,
            locked_out=locked_out,
        )

    # user_logged_in / user_logged_out 可直接沿用 AxesDatabaseHandler 的
    # AccessLog 审计行为；如需按 scope 重置分域计数，可在 user_logged_in
    # 中对 ScopedAccessAttempt 按 scope+身份删除（对应 AXES_RESET_ON_SUCCESS）。
```

要点说明：

- **三个作用点闭合**：后端仍走 `AxesStandaloneBackend` → 代理 → 本 handler 的 `is_allowed`（scope 为 `None` 即放行）；信号 receiver 与代理装配不变，记账分流到本 handler；只有受保护域计数越阈才会置 `request.axes_locked_out`，因此 `AxesMiddleware` 自然只对 A 的请求返回锁定响应，B、C 永远不会被 Axes 替换响应。
- **身份一致**：预检的 `is_locked → get_failures` 与记账后重算 `get_failures` 使用同一个 `request`、同一份 `credentials`、同一个 `get_client_parameters` 和同一套 `AXES_LOCKOUT_PARAMETERS`，不存在"两处身份键不同"。
- **审计不降级**：范围外失败照常写 stock `AccessFailureLog`（`path_info` 是真实入口路径），axes logger 的每条 `client_str` 也带 `path_info`（可再用 `AXES_CLIENT_STR_CALLABLE` 追加 scope）。
- 若使用缓存 handler 体系，等价做法是实现一个自定义 `AxesCacheHandler` 子类并在缓存键中加入 scope 前缀（stock 的键生成函数不接受额外维度，不能只靠配置）。

### 5.4 配置

```python
# settings.py
MIDDLEWARE = [
    # ... Django 默认中间件 ...
    "myproject.axes_scope.ScopeMiddleware",   # 放在 AxesMiddleware 之前
    "axes.middleware.AxesMiddleware",         # 保持最后（最贴近视图）
]

AUTHENTICATION_BACKENDS = [
    "axes.backends.AxesStandaloneBackend",    # 首位；不需要换成 AxesBackend
    "django.contrib.auth.backends.ModelBackend",
    # 项目原有的其他认证后端保持不变
]

AXES_HANDLER = "myproject.axes_scope.handler.ScopedAxesDatabaseHandler"
AXES_ONLY_ADMIN_SITE = False          # 范围交由 scope handler 裁决，不要与旧开关叠加
AXES_LOCKOUT_PARAMETERS = ["username"]
# 若威胁模型更看重来源暴力破解，可用 ["ip_address", ["username", "ip_address"]]
# 或 [["username", "ip_address"]]；注意默认纯 IP 键会合并同出口所有用户。
AXES_FAILURE_LIMIT = 5                # 按安全团队策略设置
AXES_ENABLE_ACCESS_FAILURE_LOG = True
AXES_RESET_COOL_OFF_ON_FAILURE_DURING_LOCKOUT = False  # 锁定期重试不刷新冷却（可选）
# AXES_COOLOFF_TIME = timedelta(minutes=15)            # 建议配置冷却窗
```

`AXES_LOCKOUT_PARAMETERS` 选 `["username"]` 时，A 域内的限制始终针对提交的同一用户名；若不同入口对同一自然人使用不同标识（用户名 vs 邮箱 vs 工号），应配置 `AXES_USERNAME_CALLABLE` 做归一化（`docs/5_customization.rst:125-156` 给出了示例），否则同一身份会被拆成多个计数。用户名仍由客户端提交、可被攻击者轮换，因此高安全场景建议组合 `["username", "ip_address"]` 并配合 IP 白/黑名单（`AXES_IP_WHITELIST/BLACKLIST`）。

### 5.5 受保护站点的自定义登录入口（可选加固）

若希望 A 的登录页与默认 admin 外观/表单不同，可给 `SecureAdminSite` 指定自定义 `login_form`（继承 `AdminAuthenticationForm`）或覆盖 `login()` 使用自定义 `LoginView`；只要请求仍经过 `ScopeMiddleware` 且路径以 `/secure-admin/` 开头，scope 标记即自动生效，无需在表单里耦合 axes。对不经过 `authenticate()` 的自研端点，需在视图中显式：

```python
from axes.handlers.proxy import AxesProxyHandler
if not AxesProxyHandler.is_allowed(request, credentials):
    return get_lockout_response(request)   # 或自行返回 429
# 认证失败时确保发送 django.contrib.auth.signals.user_login_failed
```

### 5.6 更上游的产品化形态（对 django-axes 自身的建议）

本任务仓库就是 django-axes。上述方案是下游项目今天即可落地的集成；若要把"按管理站点/入口范围防护"做成 axes 的内置能力，正确的产品化改动是：

1. 在 `AccessAttempt`、`AccessFailureLog` 上增加 `scope`（或 `site`/`entry`）字段与迁移（当前最新迁移序列见 `axes/migrations/`），`AccessAttempt` 的唯一键与 `get_client_parameters`/`filter_user_attempts` 增加 scope 维度；
2. 新增配置（如 `AXES_SCOPE_CALLABLE` 或 `AXES_PROTECTED_SCOPES` 前缀映射）与一个在 `update_request`/中间件阶段解析 scope 的统一入口；
3. 让 `AxesDatabaseHandler.user_login_failed` 按 scope 决定"仅审计"还是"累计+锁定"，并让 `AxesBaseHandler.is_allowed` 用同一 scope 裁决；保留 `AXES_ONLY_ADMIN_SITE` 作为向后兼容的简写（内部映射为 `scope="admin:index"` 的单域）；
4. 按 AGENTS.md 要求补"跨入口失败不串计数、范围外仅审计"的回归测试（当前 `tests/test_handlers.py:41-45` 只测了 `is_allowed` 短路），并在 `docs/4_configuration.rst`、`docs/5_customization.rst` 与 `CHANGES.rst` 记录。

这能从根上消除 2.6 的三个作用点错位，也避免每个部署方各自维护 handler 子类。

---

## 6. 备选方案与权衡

| 方案 | 能否满足语义 | 代价/风险 |
|---|---|---|
| 仅设 `AXES_ONLY_ADMIN_SITE=True`（现状） | **不能完整满足**；仅在"A 是默认 `/admin/` 且接受全局共享计数与响应泄漏"时部分可用 | 零开发；但存在跨入口恶意锁定 A、范围外入口收到 429、锁定后范围外正确凭据可登录等不一致；无法保护第二 AdminSite |
| 配置缓解：开 `AXES_ENABLE_ACCESS_FAILURE_LOG`、`AXES_LOCKOUT_PARAMETERS=["username"]`、`AXES_RESET_COOL_OFF_ON_FAILURE_DURING_LOCKOUT=False`，并在日志/审计中按 `path_info` 监控 | 不改变边界，只提升可观测性与身份键明确性 | 仍有跨入口计数耦合；可作为自研 handler 上线前的临时措施 |
| 第 5 节：scope 中间件 + 项目自有分域表 + scope-aware handler（**推荐**） | 完整满足四条验收标准，已端到端验证 | 一个小模型 + 一个 handler 子类 + 一个中间件；需维护与 axes 版本的兼容性（继承的是公开 handler 基类与稳定 helper） |
| 给 axes 上游加 scope 维度（5.6） | 最干净的长期方案 | 需要改库、迁移、测试、文档与发布流程；可作为本任务后续贡献 |
| 把两个 admin 拆成独立部署/独立进程并使用独立数据库或独立缓存 | 物理隔离最彻底 | 运维成本高；若仍共用同一 axes 数据库/缓存则计数依旧共享，必须连存储一起隔离 |
| 用 `AXES_USERNAME_CALLABLE` 给不同入口的用户名加前缀来"伪 scope" | 能让计数键分开 | 污染审计用户名与 axes admin 展示，破坏"同一身份"语义，且对默认 IP 键无效；不推荐 |

---

## 7. 验证记录与可复现性

- 代码结论均来自本检出源码，关键位置见附录索引；Django `authenticate()` 与 `AdminSite.login` 的行为在本机 Django 6.1.4 源码中核对。
- 端到端复现工程位于任务工作区的临时目录（验证完成后已清理虚拟环境与临时工程，仅保留本报告）：拓扑为 `/admin/`（默认 admin）+ `/ops-admin/`（自定义 `OpsAdminSite`）+ `/accounts/login/`（调用 `authenticate` 的普通入口），sqlite + test Client。
- 复现断言结果：**22/22 通过**，覆盖：路径身份判定 3 项；场景一（跨入口累计锁定 A、范围外第 3 次 429、锁定后范围外正确密码 302、共享计数总量、双路径审计）9 项；场景二（第二 admin 页面与累计、反向锁定、双挂载审计）4 项；场景三（scope handler 下范围外 200 且无分域计数、A 的 `200/200/429` 与持续锁定、范围外正确登录 302、`ScopedAttempt` 单域身份行、全量路径审计）6 项。
- 仓库回归：在同一验证环境运行 `pytest tests/test_handlers.py tests/test_backends.py tests/test_signals.py` → 69 passed, 7 subtests passed；`pytest tests/test_login.py tests/test_middleware.py tests/test_failures.py` → 116 passed。

---

## 附录：关键代码位置索引

| 职责 | 位置 |
|---|---|
| 范围短路（唯一读取 `AXES_ONLY_ADMIN_SITE` 的运行时点） | `axes/handlers/base.py:85-86`（`AxesBaseHandler.is_allowed`，`base.py:70-97`） |
| admin 路径判定（`reverse("admin:index")` + 前缀正则） | `axes/handlers/base.py:138-158` |
| 弃用的 `is_admin_site` | `axes/handlers/base.py:160-180` |
| Axes 认证后端预检与拒绝 | `axes/backends.py:26-74`（闸门 `:52`，置锁定标志 `:63-64`，抛异常 `:72-74`） |
| 拒绝异常类型 | `axes/exceptions.py:4-7` |
| `user_login_failed/logged_in/logged_out` 全局接收器 | `axes/signals.py:26-38`；注册于 `axes/apps.py:63-64` 与 `:36` |
| 代理 handler 与 request 属性识别 | `axes/handlers/proxy.py:77-98`（`update_request`）、`:100-133` |
| DB handler 失败记账/累计/锁定/审计 | `axes/handlers/database.py:125-285`；计数 `:112-123`；get_or_create 键 `:190-202`；递增与 path 覆盖 `:217-228`；越阈置标志 `:256-271`；`AccessFailureLog` `:274-285` |
| 查询集与 cooloff 窗口 | `axes/handlers/database.py:359-400`；`axes/attempts.py:13-28` |
| 身份键参数（仅 username/ip_address/user_agent） | `axes/helpers.py:359-403`；缓存键 `:406-442` |
| 用户名解析 | `axes/helpers.py:236-282` |
| path_info 采集与日志追加 | `axes/helpers.py:335-336`、`:481-484` |
| 锁定响应生成 | `axes/helpers.py:578-634` |
| 中间件响应替换（不看路径） | `axes/middleware.py:42-67` |
| 视图装饰器 | `axes/decorators.py:7-26` |
| 数据模型与唯一键、path_info 列 | `axes/models.py:14`、`:24-35`、`:38-51`（`unique_together` 在 `:51`） |
| 配置默认值 | `axes/conf.py:32`（limit 3）、`:35`（锁定开）、`:42-51`（默认 IP 键）、`:63`（`AXES_ONLY_ADMIN_SITE=False`）、`:98`（成功不重置）、`:102-104`（失败日志默认关）、`:174`（429）、`:182-184`（锁定期失败默认重置冷却） |
| 配置文档对该开关的定义 | `docs/4_configuration.rst:33` |
| 自定义认证入口/自定义 handler 扩展文档 | `docs/5_customization.rst:30-113`、`:176-216` |
| 认证流程架构说明 | `docs/7_architecture.rst` |
| axes 自带 admin 审计展示（含 path_info 过滤/搜索） | `axes/admin.py:30-51` |
| 现有 admin-site 相关测试（仅判定层） | `tests/test_handlers.py:41-88` |
