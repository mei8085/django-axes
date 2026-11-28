# 登录失败记录的过期契约：`AccessAttemptExpiration` 与 `AXES_COOLOFF_TIME` 的双时钟

分析对象：django-axes 当前工作树（`6fa3e7c`，分支 `task/465`）。结论来自源码阅读，
并用仓库外的临时探针脚本逐项验证（清单见附录 A；现有测试套件 404 项全部通过，
本报告未改动仓库代码）。

## 0. 结论摘要

1. **`AXES_USE_ATTEMPT_EXPIRATION` 不参与认证判定。** 账户能否再次认证，只由
   `AccessAttempt.attempt_time`（最后一次失败的时间）与**当前配置**解析出的冷却时长
   `AXES_COOLOFF_TIME` 决定。`AccessAttemptExpiration.expires_at` 在读取路径上从未被查询。
2. `expires_at` 只影响**持久化删除**。删除由登录类事件触发、且是**全局**清扫；它不参与
   本次请求的允许/拒绝，只改变“下一次失败从 0 开始计数，还是在旧计数上 +1”。
3. 因此可以长期并存两种错位：
   - **已过期但仍计入**（策略变长）：记录自己的 `expires_at` 已过，却仍按当前更长的冷却
     时长参与判定并拒绝登录；
   - **已不可见但仍留存**（策略变短）：记录已不参与判定，账户看似恢复，但行仍在；再来
     一次失败会复活旧计数并可能立刻锁定。
4. **“已不参与判定”与“已从数据库删除”不是同一事实。** 前者是读查询谓词的结果，后者是
   清扫动作的结果。存在“不参与但未删除”（僵尸行）与“过期但参与”两种反例（见 §2 状态矩阵）。
5. 两个时间依据**不是共同**决定恢复时刻，而是分工：`attempt_time + 当前冷却` 决定本次恢复；
   `expires_at` 决定该行的存亡，从而决定恢复能否被下一次失败撤销、或被某次清扫提前兑现。
6. 修正的最小判据：**在同一模式下，参与判定与删除必须由同一谓词、同一时钟、同一时刻求值**；
   关闭 flag 的行为必须逐字节保持；打开 flag 时，既有行必须有显式回退规则，不能因为
   “清扫查不到 `expiration` 行”而永久留存。

## 1. 三个时间来源与三条代码路径

系统里实际有三个时间来源，而不是两个：

| 时间 | 产生方式 | 作用 |
|---|---|---|
| `AccessAttempt.attempt_time` | 建行时 `auto_now_add`（`axes/models.py:16`）；更新时显式写成 `request.axes_attempt_time`（`axes/handlers/database.py:227`） | 读取窗口的判定列；flag 关闭时也是删除列 |
| `AccessAttemptExpiration.expires_at` | 仅在 flag 打开时写入（`axes/handlers/database.py:235-250`），值来自 `get_attempt_expiration(request)` | 仅用于删除（`axes/handlers/database.py:417-421`） |
| `request.axes_attempt_time` / `timezone.now()` | 代理层在请求首次被触碰时写入一次（`axes/handlers/proxy.py:91`） | 计算读阈值、写 `expires_at`、写更新时的 `attempt_time` |

`get_attempt_expiration` 在没有 `axes_attempt_time` 时回退到**朴素** `datetime.now()`
（`axes/helpers.py:193`），而读阈值与清扫使用**带时区**的 `django.utils.timezone.now()`
（`axes/attempts.py:27`、`axes/handlers/database.py:418`）。在 `USE_TZ=True` 下这是第三种
时钟，会写出一条按本地时间解释的 `expires_at` 并触发 naive datetime 警告。

### 1.1 写入路径（失败累计）

`AxesDatabaseHandler.user_login_failed`（`axes/handlers/database.py:125`）：

1. 先清扫（`:141`，详见 §1.3）；
2. 若本次请求已被判定为锁定且 `AXES_RESET_COOL_OFF_ON_FAILURE_DURING_LOCKOUT=False`，
   直接返回，不写行（`:152-164`）；
3. `get_or_create` 以 `(username, ip_address, user_agent)` 为唯一键（`:190`）。新建时
   `failures_since_start=1`，并把 `request.axes_attempt_time` 传入 `defaults`；但
   `attempt_time` 是 `auto_now_add`，**传入值被忽略**，落库的是当前时间；
4. 已存在时 `failures_since_start = F(...) + 1`、`attempt_time = request.axes_attempt_time`
   （`:226-227`）——**是覆盖，不是取较大值**；
5. flag 打开时写入/延长 `expires_at`：新行取 `get_attempt_expiration(request)`；已有行取
   `max(新值, 旧值)`（`:246-249`）；
6. 用 `get_failures` 重新求和，再判断是否锁定（`:253-271`）。

注意第 3、4 步的语义差异：新建行的 `attempt_time` 是真实写入时刻；后续失败改写为请求
时间。二者通常只差毫秒，但探针 [17] 证明当调用方直接设置 `axes_attempt_time` 时，新建行
会与请求时间相差整段时间。这使“刷新 `attempt_time`”在新建路径上实际不发生。

### 1.2 有效记录查询

```python
# axes/handlers/database.py:381-400
def get_user_attempts(self, request, credentials=None):
    attempts_list = self.filter_user_attempts(request, credentials)
    if settings.AXES_COOLOFF_TIME is None:
        return attempts_list                       # 不做任何时间过滤
    threshold = get_cool_off_threshold(request)    # request.axes_attempt_time - cooloff
    return [a.filter(attempt_time__gte=threshold) for a in attempts_list]
```

`get_failures`（`:112-123`）对每个匹配到的 queryset 求 `Sum("failures_since_start")` 再取
`max`。判定入口是 `AxesBaseHandler.is_locked`（`axes/handlers/base.py:125-136`）：
`get_failures(...) >= get_failure_limit(...)`。

关键点：

- **过滤列是 `attempt_time`，不是 `expires_at`，也不读 `AccessAttemptExpiration`**；
- 冷却时长每次请求都从**当前**配置重新解析（`get_cool_off`，`axes/helpers.py:94`），因此
  策略变更立刻作用于所有既有行；
- `Sum("failures_since_start")` 汇总的是整行的历史计数，不是窗口内的失败次数。探针 [34]
  显示一行含 3 次失败（最早一次在 40 分钟前）、配置 15 分钟时，仍报告 3 并锁定——这与
  文档所称“任意 15 分钟窗口内最多 N 次”不同；
- 当 `AXES_COOLOFF_TIME is None` 时读路径完全不过滤（`:390-394`），但 `get_cool_off` 在
  配置了 `AXES_LOCKOUT_TIERS` 时仍可能返回分层值，两条分支因此不一致（探针 [16]、[22]）。

### 1.3 清理路径

```python
# axes/handlers/database.py:402-437
if settings.AXES_COOLOFF_TIME is None:
    return 0                                        # 不清扫
if settings.AXES_USE_ATTEMPT_EXPIRATION:
    threshold = timezone.now()
    AccessAttempt.objects.filter(expiration__expires_at__lte=threshold).delete()
else:
    threshold = get_cool_off_threshold(request)
    AccessAttempt.objects.filter(attempt_time__lte=threshold).delete()
```

要点：

- 分支条件是 `AXES_COOLOFF_TIME`，**不是** flag。flag 打开但冷却时长为 `None` 时清扫被
  整体跳过；而写入路径仍会调用 `get_attempt_expiration` 并抛 `TypeError`（探针 [11]、[18]），
  真实登录请求会 500；
- flag 打开的分支使用**绝对当前时刻**，与请求无关，且筛选集是**全表**：任一请求的清扫都会
  删除其他客户端的过期行（探针 [10]，一次无关登录删掉 2 行）；
- `expiration__expires_at__lte` 是 JOIN 条件，**缺少 `expiration` 行的记录永远不被选中**。
  flag 中途打开时，历史行既没有 `expiration`，又不会被删除，成为永久僵尸（探针 [3]）；
- 无条件调用三个入口：`user_login_failed:141`、`user_logged_in:305`、`user_logged_out:346`。
  后两者会在**成功登录后**删除当前用户刚产生的失败行，因此“登录成功即恢复”与 1.2 的判定
  并无因果关系——恢复也可能要等一次清扫动作。

### 1.4 两个谓词的边界并不相同

- 读取用 `attempt_time__gte=threshold`（包含边界）；删除用 `attempt_time__lte=threshold`
  （也包含边界）。同一个 `threshold` 下，恰好处于边界的行**既参与计数，又会被删除**
  （探针 [32]：读得 3，随后一次清扫删掉并归零）。
- flag 打开时，两个谓词的列不同、时钟不同（`expires_at` vs `attempt_time`），边界差异
  无关紧要，因为根本没有共同的开区间；但也因此不存在任何一致性保证。

## 2. 两种时间依据如何共同决定恢复

把账户状态表示成两个相互独立的量：

- **可见性** V：读谓词 `attempt_time >= now - cooloff(now)` 是否为真（以及行是否存在）；
- **存续性** P：行是否还在数据库中。

“恢复认证机会”= `not is_locked` = V 为假或 `failures_since_start < limit`。由于
`failures_since_start` 在该行存在期间只增不减（除 `AXES_RESET_ON_SUCCESS` 外），恢复实际等价
于**该行对读谓词不可见**。于是恢复有三种机制，彼此不可替换：

1. **时间流逝**：`attempt_time` 早于当前阈值的 `cooloff` 秒。
2. **策略变更**：新配置的冷却更短，使既有 `attempt_time` 立刻落到窗口外（无需等待）。
3. **删除**：清扫把行移除，此后计数从零开始。

而 `expires_at` 只作用于第 3 条的**时机**，不影响第 1 条所用的时长。它记录的是“写入那一刻”
的 `attempt_time + 写入时冷却`，写入后可被 `max` 单调抬高（`:246-249`），永远不会因策略变短
而降低。

### 2.1 策略变长：已过期但仍计入

记录在 10 分钟策略下写入，`expires_at = t0+10m`；配置改为 60 分钟。`t0+20m` 时：

- 读谓词：`t0 >= now-60m` 成立 → **计入**，账户仍被拒绝；
- `expires_at` 已过，但清扫只在登录类事件发生时执行。若这段时间没有失败/成功/登出事件，
  行就保持“过期但参与”；
- 一旦发生清扫，行被删除，下一次失败从 0 开始（探针 [1]、[13]）。
- 真实 HTTP 下同样成立：正确密码第一次返回 200（登录表单重渲染，未登录），第二次返回 302
  （登录成功）——第一次请求在计数前清扫掉了旧行（探针 [35]）。

因为失败路径在计数前先清扫（`:141`），被拒绝的请求会“自我触发”清理：第一次被拒绝，
第二次失败前清扫掉旧行，计数重置为 1。探针 [13] 显示同一账户 `is_locked=True` 之后一次
失败即变成 `failures_since_start=1`、不再锁定——**这不是恢复冷却，而是持久化删除导致的
计数丢失**。

### 2.2 策略变短：已不可见但仍留存

记录在 60 分钟策略下写入，`expires_at = t0+60m`；配置改为 10 分钟，`t0+30m` 时：

- 读谓词：`t0 >= now-10m` 不成立 → **不可见**，账户看似恢复；
- 行仍在，`expires_at` 仍在未来 → 清扫继续保留；
- 下次失败请求的 `get_or_create` 命中旧行，执行 `F+1` 并把 `attempt_time` 改成当前时刻，
  于是整条历史计数**立刻重新可见**并参与判定（探针 [2]、[24]、[30]、[46]）。

探针 [30] 是最直观的后果：读时报告 0 次失败、未锁定，只需再失败一次，计数变为 3 并立即
锁定。探针 [46] 用真实 HTTP 复现：僵尸行上第一次密码错误就返回 429，计数变为 3；探针
[47] 是同一场景在 flag 关闭时的对照——旧行被删、新行计数 1、登录表单正常返回 200。

与之对照，正确密码的成功登录**不会**清除僵尸行：探针 [43] 中成功登录返回 302，但该行的
`failures_since_start` 仍为 2、`attempt_time` 仍是 40 分钟前（`AXES_RESET_ON_SUCCESS`
默认为 `False`）。于是“已经恢复”的账户实际仍携带一个随时会复活的计数，直到某次失败触发
清扫。只有 `AXES_RESET_ON_SUCCESS=True` 时，成功登录才会删除该行（探针 [45]）。

`max(new, old)` 还会把旧策略残留带到新策略上：60 分钟策略写下的行，缩短到 10 分钟后发生
一次新失败，`expires_at` 仍按旧的 60 分钟（减去已流逝时间）被保留（探针 [29]：新策略 10
分钟，实际存续 30 分钟）。

### 2.3 状态矩阵

| 场景 | 读谓词可见 | `expires_at` 已过 | 行存在 | 典型表现 |
|---|---|---|---|---|
| 正常窗口内 | 是 | 否 | 是 | 计数并可能锁定 |
| 冷却自然到期（flag 关） | 否 | 不适用 | 否（下次登录前被清扫） | 完全恢复 |
| 冷却自然到期（flag 开） | 否 | 是 | 是，直到某次清扫 | 看似恢复，可能被复活 |
| 策略变长 | **是** | **是** | 是 | **过期仍计入**；被拒绝；下一次失败前清扫会清零 |
| 策略变短 | **否** | 否 | **是** | **僵尸行**；一次失败立即复活计数 |
| flag 中途打开，历史行 | 视策略 | 无字段 | 是 | 永不删除（JOIN 过滤不到） |
| `AXES_COOLOFF_TIME=None` + flag | 是（全量） | 有 | 是 | 写入 500；读永不恢复 |

“已不参与判定”出现在第 3、5、6 行；“已从数据库删除”只有在第 2 行的清扫成功、第 4 行被
清扫或被失败路径清扫时才会发生。两者互相既非充分也非必要——这就是本报告的核心判断。

### 2.4 分层冷却（`AXES_LOCKOUT_TIERS`）的额外错位

文档与 `axes/checks.py` 允许 `AXES_LOCKOUT_TIERS` 与 `AXES_COOLOFF_TIME` 同时存在
（仅 `axes.W007` 警告）。此时：

- 写 `expires_at` 与算读阈值走同一 `get_cool_off(request)`，但它在 `resolve_tier_from_request`
  里读取 `request.axes_failures_since_start`（`axes/helpers.py:168-177`）。写路径在加计数
  **之前**调用它（`database.py:235`），而 `is_allowed`/`is_locked` 只返回失败数、并不把它
  写回请求属性（只有 `database.py:254` 在写完之后赋值），所以写入时该属性总是 `None`，
  分层永远不会命中，实际落库的是全局冷却值。探针 [12] 中 6 次失败时写入的是全局 5 小时，
  而不是第二层 2 小时。
- 读路径在 `is_locked` 调用链里，`axes_failures_since_start` 仍为 `None`（`proxy.py:96`），
  于是 `resolve_tier_from_request` 返回 `None`，`get_cool_off` 回退到全局值（探针 [16]：
  2 小时的分层冷却被 1 小时的全局值顶掉，2 小时前的记录被判为不可见）。
- 若只配置分层、`AXES_COOLOFF_TIME=None`：读路径因 `None` 分支**不过滤**，删除路径因
  `None` 直接返回 0，于是**永不恢复、永不清理**（探针 [22]：5 小时后仍锁定、清扫 0 行）。
  而写路径若同时打开 flag，`get_attempt_expiration` 抛 `TypeError`（探针 [8]、[11]）。

## 3. 查询可见性与持久化删除是否表达同一限制

**不是。** 可以从三个层面证明：

1. **谓词不同**：可见性用 `attempt_time` 与“当前冷却”；删除在 flag 打开时用 `expires_at`
   与“绝对当前时刻”。前者是相对请求的时间，后者是绝对值；前者随配置实时变化，后者在写入
   时固化并只能被 `max` 抬高。
2. **集合不同**：可见性按客户端参数（`AXES_LOCKOUT_PARAMETERS`）过滤；删除是全表。因此
   “A 看不见的行”可以被“B 的登录”删除，反过来 A 看得见的行也可以因为 `expiration` 缺失而
   永不删除（探针 [10]、[3]）。
3. **因果不同**：判定在读，删除在写的副作用里，且只在登录类信号到达时才发生。没有请求就
   没有清扫；“恢复”因此依赖事件，而不是时间本身。

推论：把 `expires_at` 当作“认证保护到期”的权威依据是**错误**的。它既不能延长保护（策略
变长时保护由读谓词延长），也不能保证恢复（策略变短时行仍在，失败即复活）。反过来，把读
谓词当作“行已淘汰”的证据同样错误：它只说明当前请求不计入，不说明持久化状态已清理。

还有一处同义反复的风险：`clean_expired_user_attempts` 在 `AXES_COOLOFF_TIME=None` 时被
读路径跳过、也被写路径调用（后者仍会抛 `TypeError`）。如果仅把 `None` 分支视为“无限制”，
就会误以为“永久锁定 = 不删除”，而 flag 打开时 `None` 是**崩溃**，不是永久锁定。

## 4. 修正判据（保留既有策略兼容性）

以下判据用于评审任何修法，不规定具体实现。每一条都对应上面的一个反例。

### 4.1 必须成立的不变量

- **I1（同谓词）**：同一模式下，“参与判定”的谓词与“删除”的谓词必须可互相推导。推荐
  统一为 `expires_at <= now`（flag 开）或 `attempt_time <= now - cooloff`（flag 关），且
  两处使用同一个阈值对象。
- **I2（同时钟）**：两侧都用 `django.utils.timezone.now()` 或都用请求时间；禁止
  `datetime.now()` 与 `timezone.now()` 混用，也禁止 `auto_now_add` 覆盖显式传入值造成
  “请求时间 ≠ 落库时间”。
- **I3（同边界）**：读用 `>`、删用 `<=`（或反之）时必须明确重叠/空集；当前 `>=` 与 `<=`
  在同一阈值上重叠，需消除。
- **I4（恢复单调）**：对任意固定行、任意时间序列、任意“变长/变短”策略切换，一旦某请求
  观察到恢复（`not is_locked`），后续没有新失败时不得因旧行的存在而再次锁定。

### 4.2 兼容性判据（flag 关闭）

- **C1**：`AXES_USE_ATTEMPT_EXPIRATION=False` 时，`get_user_attempts` 仍只用
  `attempt_time`，`clean_expired_user_attempts` 仍只删 `attempt_time__lte`，不改边界、不改
  时钟。现有测试 `test_clean_expired_user_attempts_expiration_false` 必须原样通过。
- **C2**：flag 关闭时不得读取或写入 `AccessAttemptExpiration`；迁移 `0010` 仍须保留，因为
  `CHANGES.rst:29-31` 说明删除访问记录依赖该表（`on_delete=CASCADE` 的删除路径）。
- **C3**：`AXES_COOLOFF_TIME=None` 且 flag 关闭时维持“永久锁定、不清扫”。这是文档中
  “Hard lockout”的语义，改变它属于破坏性变更，需先在 issue 中确认。

### 4.3 打开 flag 时的兼容性判据（新增行为必须显式）

- **C4（既有行回退）**：对没有 `expiration` 的行，定义确定性的回退，例如
  `COALESCE(expires_at, attempt_time + cooloff_at_write_time)`；禁用“JOIN 不到就当永远不过期”。
  必须能处理 flag 中途打开的历史库。
- **C5（不抬高）**：策略变短时，既有行的 `expires_at` 必须按**当前**策略重估，或至少不在
  读取时把旧策略当成有效策略；`max` 只能用于同一策略内的连续失败，不能跨策略边界。
- **C6（先判后删）**：若保留“写前清扫”，必须先确保本次请求的判定与清扫使用同一快照；
  否则一次被拒绝的请求不应改变“拒绝 → 允许”的计数语义（当前任何一次拒绝都可能让下一次
  计数归零，见 §2.1）。
- **C7（无冷却即失败）**：flag 打开且 `AXES_COOLOFF_TIME=None`（且无分层）时，应在配置
  检查（`axes/checks.py`）阶段拒绝启动或在应用启动时报错，而不是在登录请求中抛
  `TypeError`；`get_attempt_expiration` 的 `datetime.now()` 回退应替换为
  `timezone.now()` 并加类型约束。
- **C8（分层一致）**：`AXES_LOCKOUT_TIERS` 与 `AXES_COOLOFF_TIME` 同时配置时，写路径的
  分层解析必须基于本次失败后的计数，读路径也必须能解析分层；否则应把 `axes.W007` 升级为
  错误并禁止与 `AXES_USE_ATTEMPT_EXPIRATION` 组合，或明确“分层模式下忽略 flag”。

### 4.4 测试判据（应新增且能失败于当前实现）

- 策略变长：“过期但未清扫”的行必须**不**被计入，或必须在同一请求内被删除；
- 策略变短：“不可见”的行不得因一次失败而复活到超过新策略窗口内的计数；
- 边界：同一 `threshold` 下读与删不能同时命中同一行并给出不同结论；
- 全表清扫：无关客户端的清扫不得改变本客户端的判定（或必须说明这是设计）；
- `expiration` 缺失：既有行必须按 C4 的回退参与，并最终可删除；
- 时钟：`USE_TZ=True` 下写出的 `expires_at` 不得是 naive datetime；
- 既有测试：上面 §4.2 的三条必须保持全绿。

## 5. 代码定位索引

| 关注点 | 位置 |
|---|---|
| 失败计数 `F+1` 与 `attempt_time` 覆盖 | `axes/handlers/database.py:226-227` |
| `expires_at` 写入与 `max` 延长 | `axes/handlers/database.py:235-250` |
| 读窗口（`attempt_time__gte`） | `axes/handlers/database.py:381-400` |
| `Sum` 汇总整行历史 | `axes/handlers/database.py:112-123` |
| 清扫双分支 | `axes/handlers/database.py:402-437` |
| 清扫的三个触发点 | `axes/handlers/database.py:141,305,346` |
| 写过期时间（含朴素 `datetime.now()`） | `axes/helpers.py:180-194` |
| 读阈值 | `axes/attempts.py:13-28` |
| 分层冷却解析与请求计数来源 | `axes/helpers.py:155-177` |
| 请求时间/计数初始化 | `axes/handlers/proxy.py:88-99` |
| 判定入口 | `axes/handlers/base.py:125-136` |
| 模型字段 | `axes/models.py:16,43,54-69` |
| 配置默认值 | `axes/conf.py:118-126` |
| 配置检查（`W007` 只警告） | `axes/checks.py:207-233` |
| 文档对两种语义的表述 | `docs/4_configuration.rst:26-28,108-117` |

## 附录 A：探针清单

全部探针在仓库外运行（`PYTHONPATH` 指向工作树，测试设置 `tests.settings`），未修改仓库文件。
编号与正文对应：

| # | 验证内容 | 结果 |
|---|---|---|
| 1 | 变长策略下过期但仍计入 | 计数 5；清扫后 0 |
| 2 | 变短策略下不可见但未删除 | 计数 0；行与 `expiration` 均在 |
| 3 | flag 中途打开、历史行无 `expiration` | 清扫 0 行；`hasattr(expiration)` 为假 |
| 4 | `max` 保留更长的旧到期 | 保留旧值 |
| 5 | `COOLOFF=None` + flag：读不过滤、清扫跳过 | 计数 5、清扫 0 |
| 6 | 分层 + flag + `None`：写路径抛错 | `TypeError` |
| 7 | flag 关闭对照：`attempt_time` 同时驱动读与删 | 行被删除、计数 0 |
| 8 | 分层 + flag 写路径 | `TypeError`，0 行落库 |
| 9 | 只配分层、5 天前的记录 | 仍计入并锁定 |
| 10 | 无关客户端触发全表清扫 | 删除 2 行 |
| 11 | `COOLOFF=None` + flag 写路径 | `TypeError`，0 行 |
| 12 | 分层下写入的到期时长 | 用全局 5 小时而非 2 小时 |
| 13 | 变长：首次拒绝后再次失败 | 计数重置为 1、解除锁定 |
| 14 | 变短后不可见，再变长后重新可见 | 恢复锁定 |
| 15 | 延长策略下 `expires_at` 增长 | +10m → +2h |
| 16 | 分层 2h + 全局 1h，2 小时前的行 | 报告 0、未锁定 |
| 17 | 新建行忽略显式 `axes_attempt_time` | 差 10800 秒 |
| 18 | 真实登录 + `None` + flag | 500（`TypeError`） |
| 19 | 对照：flag 关闭 | 200、1 行 |
| 20 | 5 天前的历史行 + 一次失败 | 计数 3、立即锁定 |
| 21 | 对照：flag 关闭、同类历史行 | 旧行删除，新行计数 1 |
| 22 | 只配分层、5 小时后 | 仍锁定、清扫 0 |
| 23 | 分层 + 全局 + flag 的到期来源 | 全局 30 分钟 |
| 24 | 变短后僵尸行 + 一次失败 | 0 → 3、立即锁定 |
| 25 | 对照：flag 关闭 | 计数 1、不锁定 |
| 26 | 运行中把 `COOLOFF` 改为 `None` | 30 天前的行复活、清扫 0 |
| 27 | 窗口内只有 1 次失败但报告 0 | 整行聚合受窗口裁剪影响 |
| 28 | 对照：flag 关闭、陈旧行 | 旧行被删、新行计数 1 |
| 29 | 变短后新失败继承旧到期 | 新策略 10 分钟、实际 30 分钟 |
| 30 | 不可见行一次失败即锁定 | 0 → 3 |
| 31 | 恰好 15 分钟边界 | 读 0、清扫删 2 行 |
| 32 | 同一阈值读 `>=` 与删 `<=` | 读 3，随后被删 |
| 33/40 | 无 `axes_attempt_time` 的 `datetime.now()` | naive，`USE_TZ` 警告 |
| 34 | 整行 3 次失败中最早在 40 分钟前 | 仍报告 3 并锁定 |
| 35 | 真实 HTTP：变长策略、正确密码 | 首次 200，第二次 302 |
| 36 | 真实 HTTP：僵尸行、正确密码 | 302，行留存但计数不变 |
| 37 | 真实 HTTP：僵尸 → 一次错误 → 后续 | 302 / 429 / 429 / 429 |
| 38/39 | `AXES_RESET_COOL_OFF_ON_FAILURE_DURING_LOCKOUT` 两个取值 | 清扫时机不同，结果不同 |
| 43 | 真实 HTTP：僵尸行、成功登录 | 302，`failures_since_start` 仍为 2、`attempt_time` 未刷新 |
| 44/46 | 真实 HTTP：僵尸行 + 一次密码错误 | 429，计数 3（复活并锁定） |
| 45 | 同上但 `AXES_RESET_ON_SUCCESS=True` | 302，行被删除 |
| 47 | 对照：flag 关闭、同场景 | 200，旧行删除、新行计数 1 |
| 48 | `USE_TZ=True` 下无 `axes_attempt_time` | 朴素 datetime，触发警告 |

编号为探针的执行顺序；[41]、[42] 是探索性对照（用于确认 200/302 的含义），未单列。

## 附录 B：文档与实现的三处不一致

1. `docs/4_configuration.rst:28` 称 flag 打开后 `AXES_COOLOFF_TIME` 变为“每次失败各自到期
   的滚动窗口”。实现中 `get_failures` 汇总整行的 `failures_since_start`，窗口只筛选行、
   不筛选失败；探针 [34] 显示窗口外的历史失败仍被计入。
2. 同一处称 flag 关闭时冷却为“不活跃期”。实现确实如此（每次失败刷新 `attempt_time`），
   但这依赖 `F+1` 不重置计数；一旦行被删除，计数才归零。文档未说明删除是登录事件触发的
   全局动作。
3. `docs/4_configuration.rst:26` 把 `AXES_COOLOFF_TIME` 描述为“清除旧记录”的周期，而
   `expires_at` 被描述为“记录失效”的时间。两句话分别对应删除与判定，但读者会自然认为它们
   是同一限制——本报告 §3 表明不是。
