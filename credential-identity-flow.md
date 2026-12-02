# django-axes 凭据身份流分析：自定义认证后端下的失败累计与重置主体

## 背景与问题

自定义 Django 认证后端可以接受与最终用户名不同的登录标识（例如用邮箱、手机号登录，
而用户模型的 `USERNAME_FIELD` 是 `username`）。django-axes 的失败累计完全围绕
"用户名"这一身份键展开，但代码里其实存在**三个不同来源的身份证据**：

1. **请求凭据（request credentials）**：视图调用 `authenticate()` 时传入、并随
   `user_login_failed` 信号发出的原始提交标识；
2. **规范身份（canonical identity）**：axes 内部经 `get_client_username()` 归一化后
   实际用于计数、锁定和缓存键的身份；
3. **用户对象（user object）**：认证成功后 `user_logged_in` 信号携带的 `user`，
   其 `user.get_username()` 是数据库中的最终用户名。

当三者不一致时，失败累计与成功重置会作用在**不同的主体**上。本报告逐段追踪代码，
给出结论与接入约定。

## 1. 认证调用与身份归一代码路径

### 1.1 入口：AxesStandaloneBackend

`axes/backends.py:27-53`：`AxesStandaloneBackend.authenticate(request, username, password, **kwargs)`
用 `get_credentials(username=username, password=password, **kwargs)`
（`axes/helpers.py:197-207`）把 `authenticate()` 收到的**原始 kwargs** 组装成凭据字典，
键名由 `AXES_USERNAME_FORM_FIELD`（默认 `'username'`，`axes/conf.py:74-79`）决定，
然后交给 `AxesProxyHandler.is_allowed(request, credentials)` 做锁定检查。

注意：这里的凭据是**视图传给 `authenticate()` 的原样输入**，axes 自己不做任何归一化；
自定义后端把 `username=` 参数解释成邮箱还是别的什么，axes 完全不知道。

### 1.2 身份归一：`get_client_username()`

`axes/helpers.py:236-282`，优先级：

1. `AXES_USERNAME_CALLABLE(request, credentials)`（若配置，`helpers.py:255-261`）；
2. `credentials[AXES_USERNAME_FORM_FIELD]`，缺失时回退到用户模型的 `USERNAME_FIELD`
   键（`get_username_from_data()`，`helpers.py:210-233`，为兼容 Django
   `user_login_failed` 信号而加，见 issue #1159）；
3. `request.POST`（或 DRF 的 `request.data`）中同样的键。

最后统一截断到 `AccessBase.username` 的 `max_length=255`
（`helpers.py:274-281`，`axes/models.py:10`）。

**关键点**：归一化只做了"取哪个键"和"截断"，**不做大小写折叠、不去空白、不做
邮箱→用户名的映射**。提交什么就记什么（原始输入），除非项目自己提供
`AXES_USERNAME_CALLABLE`。

### 1.3 请求属性初始化

`AxesProxyHandler.update_request()`（`axes/handlers/proxy.py:77-98`）在每个信号入口
注入 `axes_attempt_time / axes_ip_address / axes_user_agent / axes_path_info /
axes_http_accept / axes_locked_out / axes_credentials`，供两个处理器共用。

## 2. 信号清洗链路追踪

### 2.1 Django 侧（`user_login_failed` 发出前）

Django 的 `django.contrib.auth.authenticate()` 在所有后端都返回 `None`（或抛出
`PermissionDenied`）后发送：

```python
user_login_failed.send(sender=__name__, credentials=_clean_credentials(credentials), request=request)
```

其中 `_clean_credentials` 把键名匹配 `api|token|key|secret|password|signature`
（不区分大小写）的**值**替换为 `********************`。因此：

- 信号里的 `credentials` 就是**视图传入的原始 kwargs**，键名原样保留；
- 密码等敏感值已被 Django 屏蔽，但**登录标识（username/email 等）仍是明文原始输入**；
- 自定义后端内部解析出的用户对象、规范用户名**不会**进入失败信号——后端返回
  `None` 时 Django 无从得知它。

### 2.2 axes 侧

`axes/signals.py:26-28` 把信号转发给 `AxesProxyHandler.user_login_failed`
（`proxy.py:115-121`，先 `update_request` 再委派给配置的处理器的实现）。

axes 自己的清洗只发生在**日志/落库展示层**，不改变身份键：

- `cleanse_parameters()`（`helpers.py:494-522`）：屏蔽 `password`、
  `AXES_PASSWORD_FORM_FIELD`、`AXES_SENSITIVE_PARAMETERS` 及带表单前缀的
  `prefix-field` 变体，用于 `get_query_str()`（`helpers.py:525-541`）生成的
  `post_data`/`get_data` 审计文本和 `get_client_str()` 日志串；
- 数据库处理器在 `user_login_failed` 里把清洗后的 GET/POST 全文存入
  `AccessAttempt.get_data/post_data`（`database.py:167-173, 195-196, 220-223`）。

**结论**：清洗链路只屏蔽敏感值，**保留原始登录标识**于 `credentials`、
`post_data` 审计文本与 `username` 列中；链路上没有任何环节把原始标识映射为
规范用户名。

## 3. 失败累计的主体：两个处理器的结论

### 3.1 数据库处理器 `AxesDatabaseHandler`

`axes/handlers/database.py:125-285`：

- `username = get_client_username(request, credentials)`（`:143`）——来自**请求凭据**
  的原始标识；
- `AccessAttempt.objects.get_or_create(username=username, ip_address=..., user_agent=...)`
  （`:186-202`），重复失败在同一行上 `failures_since_start + 1`（`:217-228`）；
- 永久审计表 `AccessFailureLog` 同样记录该 `username`（`:274-285`）；
- 特殊情形：若 `AXES_LOCKOUT_PARAMETERS == ["username"]` 且解析出的 username 为
  `None`（自定义键名既不等于 `AXES_USERNAME_FORM_FIELD` 也不等于
  `USERNAME_FIELD` 时发生），**直接不建记录**（`:180-184`）——防护静默失效；
  若锁定参数含 `ip_address`，则退化为仅按 IP 累计、username 列为 NULL。

### 3.2 缓存处理器 `AxesCacheHandler`

`axes/handlers/cache.py:68-166`：

- 同样先取 `get_client_username(request, credentials)`（`:81`）；
- 缓存键由 `get_client_cache_keys()`（`helpers.py:417-442`）生成：按
  `AXES_LOCKOUT_PARAMETERS` 把 username/IP/UA 的组合拼接后取 SHA-256，
  即 `axes-<sha256(username+ip+ua)>`；
- 计数在缓存键上 `add`/`incr`（`:115-133`）。

### 3.3 结论

**两个处理器都对"请求凭据中的原始登录标识"（经 `get_client_username` 取值与截断）
累计失败**，而不是对用户对象的最终用户名。锁定检查 `is_locked()`（`base.py:125-136`
→ `get_failures()`）走的也是同一身份，因此"累计—锁定"是自洽的：用邮箱暴力破解，
按邮箱锁定。

## 4. 登录成功后的重置范围

`AXES_RESET_ON_SUCCESS` 默认为 `False`（`conf.py:98`）；开启后：

- **数据库处理器**（`database.py:287-328`）：`username = user.get_username()`
  （`:292`，**用户对象证据**），构造 `credentials = get_credentials(username)`，
  `reset_user_attempts()` → `filter_user_attempts()` 按该 username + 本次请求
  IP/UA 经 `AXES_LOCKOUT_PARAMETERS` 过滤后删除（`:439-454, 359-379`）。
- **缓存处理器**（`cache.py:168-194`）：同样用 `user.get_username()` 重建缓存键并
  删除（`:173-189`）。

不被重置的：`AccessFailureLog`（永久失败审计）与 `AccessLog`（登录日志，
`database.py:307-319`，记录的也是 `user.get_username()`）只能由
`axes_reset_logs` / `axes_reset_failure_logs` 按年龄清理。

### 4.1 身份错配的后果

| 路径 | 使用的身份 | 来源 |
|---|---|---|
| 失败累计（DB 行 / 缓存键） | 原始提交标识（如 `Alice@Example.com`） | 请求凭据 |
| 锁定检查 | 同上 | 请求凭据 |
| 成功后重置 | `user.get_username()`（如 `alice`） | 用户对象 |
| `AccessLog` / `user_logged_out` | `user.get_username()` | 用户对象 |
| `AccessAttempt` / `AccessFailureLog` | 原始提交标识 | 请求凭据 |

当自定义后端接受的登录标识 ≠ `user.get_username()` 时：

1. **重置落空**：成功登录删除的是规范用户名 `alice` 的记录，而失败累计在
   `Alice@Example.com` 上——`AXES_RESET_ON_SUCCESS=True` 也清不掉，合法用户一旦
   输错几次就被自己的旧失败记录锁定，且锁定不会因成功登录解除；
2. **审计分裂**：`AccessAttempt`/`AccessFailureLog` 里是邮箱，`AccessLog` 里是
   用户名，同一主体在两张表里无法直接关联；
3. **极端情形防护失效**：标识放在自定义键（如 `email`）且两个查找键都不命中时，
   username 为 `None`，纯 username 锁定参数下完全不记录（见 §3.1）；
4. 管理命令 `axes_reset --username` 与 `reset_attempts(username=...)` 按**存储值**
   匹配，运维必须用原始标识而非规范用户名才能解除。

## 5. 可供自定义后端接入的身份约定

目标：**有效失败与后续解除属于同一主体，同时保留原始输入的审计含义。**

### 约定 A（推荐）：`AXES_USERNAME_CALLABLE` 输出规范身份

自定义后端项目应配置一个归一化函数，使 axes 的规范身份恒等于用户对象身份：

```python
# settings.py
AXES_USERNAME_CALLABLE = "myapp.axes.get_canonical_username"

# myapp/axes.py
def get_canonical_username(request, credentials):
    raw = (credentials or {}).get("email") or (credentials or {}).get("username") or ""
    return raw.strip().lower()   # 必须与后端及用户模型的归一化规则一致
```

必须满足的不变量：

1. **对任何可认证用户，`callable(request, credentials) == user.get_username()`**
   ——这保证失败累计、锁定检查（凭据路径）与成功重置（用户对象路径）收敛到同一主体；
2. **纯函数、确定性**：只依赖提交的标识本身，不依赖"用户是否存在"做不同归一化，
   否则不存在的账号与存在的账号会落到不同身份键上，泄露用户存在性并分裂计数；
3. **幂等且在 axes 的 255 字符截断前完成**（截断在 `helpers.py:274-281`，
   作用于 callable 的返回值之后）；
4. 与用户模型的存储归一化一致（如用户表存小写邮箱，则 callable 也输出小写）。

### 约定 B：让提交键与 `USERNAME_FIELD` 同源

若自定义用户模型直接以邮箱为 `USERNAME_FIELD`（邮箱即用户名），则设置
`AXES_USERNAME_FORM_FIELD = 'email'`（或依赖 `get_username_from_data` 的
`USERNAME_FIELD` 回退），原始输入即规范身份，无需 callable。前提是视图把标识放在
该键下传给 `authenticate()`，且后端不做额外变换。

### 约定 C：视图侧预归一

视图在调用 `authenticate()` 前把标识归一化后放入 `username` 键，使信号凭据本身
就携带规范身份。适合无法改 settings 但可控登录视图的场景。

### 保留原始输入的审计含义

归一化不应丢弃原始输入的取证价值：

- 把原始标识放在凭据的**另一个键**（如 `login_identifier`）一起传给
  `authenticate()`——它会随 `user_login_failed` 信号进入 axes，被清洗后存入
  `AccessAttempt.post_data` 审计文本（`database.py:167-173`），而 `username` 列与
  缓存键保持规范身份；
- 该键名不要匹配 Django 的敏感键正则（`api|token|key|secret|password|signature`），
  也不要列入 `AXES_SENSITIVE_PARAMETERS`，否则值会被屏蔽；
- 这样 `AccessAttempt.username`（规范身份，用于计数/解除）与
  `AccessAttempt.post_data`（原始输入，用于审计）各司其职，`AccessFailureLog`
  与 `AccessLog` 也能按规范身份关联同一主体。

### 配套建议

- 开启 `AXES_RESET_ON_SUCCESS = True` 时务必先满足约定 A/B/C，否则重置范围与
  累计范围不一致（§4.1）；
- 运维解除锁定（`axes_reset --username`、管理后台）一律使用**规范身份**；
- 若锁定参数含 `ip_address`（默认配置即 `["username", "ip_address"]`，
  `conf.py:42-51`），错配期间攻击者仍受 IP 维度约束，但合法用户的按名锁定
  无法被成功登录清除——这是该错配最隐蔽的症状。

## 附：证据来源对照

| 证据层 | 载体 | 代码位置 | 可信度/用途 |
|---|---|---|---|
| 请求凭据 | 信号 `credentials`、`request.POST`、`AccessAttempt.post_data/get_data`（已清洗） | `helpers.py:236-282`、`database.py:167-173` | 攻击者可控的原始输入；审计含义 |
| 规范身份 | `get_client_username()` 结果、`AccessAttempt.username`、缓存键、`AccessFailureLog.username` | `helpers.py:236-282`、`helpers.py:417-442` | axes 实际计数与锁定的主体 |
| 用户对象 | `user.get_username()`：`AccessLog.username`、成功重置的过滤键 | `database.py:292`、`cache.py:173` | 认证成功后才存在；数据库最终身份 |
