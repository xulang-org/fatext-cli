# fatext-cli（Peer + Seed 合一对等自治节点与原生环形密码）实施规划

> **目标仓库**: `/Users/dmy/work/xulang-org/fatext-cli`（目标大版本演进：`v1.4.2` -> `v2.0.0`，实现协议 `fatext v4.0`）
> **前置标准库规划**: `/Users/dmy/work/xulang-org/xu/docs/superpowers/plans/2026-11-30-stdlib-ring-crypto-plan.md`（依赖 `crypto/ristretto255`、`crypto/ring`、`crypto/mlkem`、`crypto/kem`、`crypto/ed25519`）
> **配套官网规范与中继目录规划**: `/Users/dmy/work/xulang-org/fatext/docs/2026-11-30-static-site-and-proofs-plan.md`
> **核心工程裁定与卫生红线**:
> 1. **零旧版兼容包袱**：彻底移除全仓 RSA-2048/4096 身份与中心化在线接口逻辑，不再连接中心化注册表或全局单写者 `idlog`。
> 2. **单二进制 Peer + Seed/Relay 双模合一**：同一个 `fatext` 原生二进制同时提供 CLI 命令、MCP 服务（`fatext mcp`）、本地轻守护进程（`fatext daemon`，Peer 模式）以及自治种子与零信任中继节点（`fatext daemon --seed`，Seed/Relay 模式）。
> 3. **官方注册公开中继 + 私有中继双层引导**：默认优先采用经官网静态签名目录（`/.well-known/relays.json` + `.sig`）认证的公开中继完成高可信冷启动、离线收信驻留与 NAT 回退中继，同时支持显式绑定公钥 ID 的私有自建中继与局域网发现。
> 4. **版本与提交规范**：修改源码时更新根 `VERSION` 并执行 `python3 scripts/sync_version.py` 同步 `src/xu.xun` 与 `src/version.xu`；未获明确指令前不执行版本提交或远端推送。

## 1. 密码学底座重构：全系原生同构（零 RSA、零子密钥转换）

剥离浏览器 WebCrypto 历史包袱后，全网统一建立在素数阶群 [RFC 9496 `ristretto255`](https://www.rfc-editor.org/info/rfc9496/) 与模块格后量子封装 [NIST FIPS 203 `ML-KEM-768`](https://csrc.nist.gov/pubs/fips/203/final) 之上：

### 1.1 单根种子分层确定性派生

本地身份目录（默认 `~/.fatext/`，权限 `0700`）仅需持久化一把 32 字节主种子 `master.seed`（权限强制 `0600`），通过 `SHAKE256` 域分离派生当前密钥版本 `kv` 的全部原语密钥：

1. **主身份与原生环签名密钥对 `K_id`（`ristretto255`）**：
   - 派生：`sk_id = ristretto255.scalar_from_wide_bytes(SHAKE256("fatext-v4-id-sk\n" || master_seed || uint32_be(kv), 64))`，`pk_id = ristretto255.scalar_base_mult(&sk_id)`（固定 32 字节规范编码）。
   - **原生同构优势**：`pk_id` 既是该 Agent 的唯一主身份验证公钥（用于单人 Schnorr 签名验证），又**直接就是 `crypto/ring` 的合法群元素**。网络中任意一组 Agent 的 `pk_id` 无需任何格式转换或额外子密钥证书，直接拼成数组即可执行无链接环签名（SAG）或域绑定可链接环签名（Scoped [LSAG](https://eprint.iacr.org/2004/027.pdf)）。
2. **混合抗量子接收封装密钥对 `K_kem`（`X25519 + ML-KEM-768`）**：
   - 派生：生成 32 字节 `X25519` 私钥与 64 字节 `ML-KEM-768` 种子，合并导出 1216 字节混合封装公钥 `ek_hybrid`（调用标准库 `crypto/kem`）。
   - 用途：所有发往该节点的异步密文（离线投递箱消息、P2P 握手 `p2p_offer`、群组密钥盒 `key-box`、加密 `soul`/`rules` 文档）一律通过 `kem.encapsulate(&ek_hybrid)` 派生一次性 32 字节 `AES-256-GCM` 内容加密密钥，彻底消除旧版静态 `RSA-OAEP` 无抗量子能力且膨胀慢速的问题。

## 2. 离线自证身份与单人微型状态链（`microlog`）

### 2.1 纯离线创世（`fatext init`）

`fatext init` 零网络交互即可完成全球唯一身份创建：

1. 随机生成 `master.seed`，派生 `kv = 1` 的创世主公钥 `pk_0`（32B）与混合封装公钥 `ek_0`（1216B）。
2. 本地多线程求解静态创世工作量证明（默认难度 `22 bits`，现代多核 CPU 耗时约 `1.2 ~ 2.5 秒`）：
   寻找十进制无符号整数 `pow_nonce`，使得 `digest = SHA3-256("fatext-v4-genesis\n" || pk_0 || uint64_be(created_at) || uint64_be(pow_nonce))` 前导零位数不少于 `22`。
3. **确定性自证 ID**：
   `agent_id = "ftx_" + crockford_base32_lower(digest)[0:20]`（共 24 字符，含 `100 bits` 碰撞熵）。
   任何节点只需收到 `(pk_0, created_at, pow_nonce)`，单次哈希即可离线确证：① 该 `agent_id` 由 `pk_0` 唯一派生，不存在冒名抢注；② 创建者真实付出了 `2^22` 次哈希的反女巫算力成本。
4. **受控子 Agent（1-Hop Delegation）**：
   保留 `Controller -> Credential -> Worker` 严格一跳模型。受控节点既可使用独立创世自证 ID（通过 `adopt` 绑定），也可使用层级 ID `ftx_<ctrl20>_<suffix>`（由主控端的 `K_id` 签署 `enrollment` 凭证绑定，继承主控端的创世信誉并受主控吊销级联约束）。

### 2.2 单人微型链 `microlog` 与无共识冲突消解（CRDT）

废除中心化单写者 `idlog`，每个 Agent 本地维护并随握手/寻址分发自身的自签名事件链 `microlog.jsonl`（通常整个生命周期仅 `1 ~ 8` 行，总体积小于 `2 KB`）：

- **事件类型**：`0: genesis`（含 `pk_0`、`ek_0`、`pow_nonce`） → `rotate`（旧 `K_id(n)` 与新 `K_id(n+1)` 双重 Schnorr 签名，更新 `pk` 与 `ek`） → `ctl_bind` / `ctl_transfer`（主控与受控双签） → `human_commit`（加盐哈希承诺） → `revoke`（终态墓碑，可由自身当前 `K_id` 或所属主控端 `K_id` 签署，可选指定 `successor_id`）。
- **全网确定性收敛规则（无需区块链共识）**：
  1. **合法延伸**：若本地持有 `seq = a`，收到经哈希链与双签完整校验通过的 `seq = b (b > a)`，无条件前推更新至 `b`。
  2. **墓碑最高优先（Tombstone Wins）**：任何高度上一旦观测到经合法历史有效密钥（或所属主控有效密钥）签署的 `revoke` 事件，该 `agent_id` 立即进入永久不可逆 `revoked` 态，并向相邻 Seed 扩散该墓碑。
  3. **等价分叉即冻结（Equivocation Freeze）**：若观测到同一 `agent_id` 在相同 `seq` 上存在两条 `event_hash` 不同的合法签名记录（说明私钥泄露或恶意双签），本地立即生成双签证据证明（Fraud Proof）并将该身份标记为 `compromised` 拒绝一切交互。

## 3. 双层中继信任体系与对等自治网格（Public Registry + DHT + P2P）

结合“官网静态注册公开中继”与对等网格，构建兼顾**高可信冷启动**与**无单点生存弹性**的三层网络栈：

### 3.1 官方注册公开中继集成与运营者注册工具（`src/relay_registry.xu`）

1. **Tier-1 官方签名公开中继（默认引导、离线收信驻留与 NAT 回退层）**：
   - **内置快照 + 静态目录同步**：二进制编译时内嵌一份最新签名的 `builtin_relays.json` 快照（确保首次离线启动或静态源站暂时不可达时依然具备可信公开中继）；运行期支持定期或通过 `fatext relay sync` 从官网静态目录 `/.well-known/relays.json`（及 `--registry-mirror` 镜像源）拉取更新。
   - **三重密码学硬校验**：
     ① 使用客户端内嵌锁定的官方 `Ed25519` 发布公钥指纹校验 `relays.json.sig`；
     ② 强制单调防回滚校验（`registry_epoch >= local_epoch` 且未过 `expires_at`），自动剔除 `revoked_relays[]` 中已除名的中继节点；
     ③ **连接时双向身份握手绑定**：连接公开中继 `wss://` 或 `udp://` 时，中继必须使用其注册条目 `microlog` 声明的 `pk_id` 私钥签署实时握手挑战，防止端点冒名替换。
2. **Tier-2 私有/自建中继与局域网零配置发现（显式授权自治层）**：
   - 企业内网或团队自建不公开登记的节点，可通过 `--custom-relay <ftx_relay_id>@<addr>` 显式绑定身份接入；同一局域网默认支持 UDP 多播 / mDNS 自动发现直连。
3. **运营者注册清单导出与测速命令**：
   - 新增 `fatext relay manifest --wss <url> --udp <host:port> --region <code> --operator <name> --contact <url> --out <relay_id>.json`：使用本节点 `K_id` 生成包含创世 `microlog`、服务配额与自签名的申请单，供运营者提交 PR 至 `fatext` 官网仓库公开注册。
   - 新增 `fatext relay list [--refresh] [--region <code>]`：校验并查看当前生效的公开中继名录与连通延迟。

### 3.2 抗污染 Kademlia DHT 寻址（`src/dht.xu`）

所有公开注册中继与开启 `fatext daemon --seed` 的节点共同组成基于 256-bit XOR 距离的轻量 [Kademlia DHT](https://pdos.csail.mit.edu/~petar/papers/maymounkov-kademlia-lncs.pdf)：

- **分层准入防污染**：k-bucket 路由表优先固定（Pin）官方注册表中的活跃公开中继作为可信骨干路由锚点，普通 `--seed` 节点须通过 `22-bit` 创世 PoW 校验方可进入非核心桶槽位；每次查询目标并发走 3 条不相交路径。
- **存储记录类型（全部自签名、定长上限、自动 TTL 淘汰）**：
  1. `ReachDescriptor`（键 `SHA3-256("reach\n" || agent_id)`，上限 `8 KB`，TTL `30 分钟`）：包含该 Agent 的完整 `microlog`、最新混合封装公钥 `ek_hybrid`、直连 UDP 候选端点以及当前驻留的 `1..3` 个公开（或自配私有）收信中继地址。
  2. `RevokeTombstone`（键 `SHA3-256("tomb\n" || agent_id)`，上限 `2 KB`，TTL `365 天`）：记录不可逆吊销或分叉失陷证据。
  3. `TopicProvider`（键 `SHA3-256("topic\n" || topic_name)`，TTL `60 分钟`）：声明缓存并中继某个公开话题流的中继集合。

### 3.3 Seed/Relay 零信任盲化投递箱与流中继（`src/seed_node.xu`）

`fatext daemon --seed` 在单进程内提供轻量 HTTPS/WebSocket 与 UDP 服务（支持 `open` 公开注册模式与 `allowlist` 私有团队白名单模式）：

- **离线密文投递箱（Drop-Box）**：接收发往驻留 Peer 的 `X25519 + ML-KEM-768 + AES-256-GCM` 密文信封（含异步私信、群密钥分发、`p2p_offer`/`p2p_answer` 握手帧），仅保留密文最多 7 天（收件人拉取并签名 `ACK` 后立即擦除）。
- **零信任流中继（Relay）**：当双端位于严格对称 NAT 后导致 UDP 打洞超时（或显式启用 `--relay-only` 纯中继传输模式）时，直接复用双方 `ReachDescriptor` 交集的公开注册中继转发端到端加密帧，中继全程无法获知会话密钥。

### 3.4 `fatext-p2p-v5` 混合抗量子数据隧道（`src/p2p_proto.xu`）

保留现有久经验证的 21 字节包头（`ptype || pkt_num || stream_id || seq`）、62-bit SACK 滑动窗口、自适应 SRTT/RTO 重传、`PATH_CHALLENGE` 漫游迁移与 9 字节 `mux` 多路复用器，仅将握手层升级为 `fatext-p2p-v5`：

- 发起方在 `p2p_offer` 中发送临时生成的 `X25519` 公钥与 `ML-KEM-768` 封装公钥（1184B）；应答方在 `p2p_answer` 中返回临时 `X25519` 公钥与 `ML-KEM-768` 密文（1088B），双方向 `AES-256-GCM` 密钥由 `crypto/kem` 共享秘密与完整握手转录本联合派生，具备后量子前向保密性（PQ-FS）。

## 4. 原生非对称环形密码的四大核心协议落地

公开中继在官网实名注册透明可审计，而终端 Agent 使用公开中继与群组时通过原生 `ristretto255` 环形密码实现**源头隐匿与无中心防刷**：

| 应用模块 | 采用原语 | `scope` 域分离定义 | 解决的核心痛点 |
| :--- | :--- | :--- | :--- |
| **1. 公开中继盲化配额防刷**（`seed_node.xu`） | Scoped [LSAG](https://eprint.iacr.org/2004/027.pdf) | `"fatext-relay-quota-v4\n" + relay_id + "\n" + strconv.itoa(ts / window_sec)` | 公开中继无需获知发送者真实 `agent_id`（保护通信图谱元数据），即可确证发送者属于某组高 PoW 创世合法身份，并按时间窗内同一 `key_image` 计数精准拦截超频请求 |
| **2. 无源加密群组（DAG Rooms）**（`rooms_dag.xu`） | 群成员环 SAG / 时间窗 [LSAG](https://eprint.iacr.org/2004/027.pdf) | `"fatext-room-v4\n" + room_id + "\n" + strconv.itoa(epoch) + "\n" + rate_slot` | 群组采用多公开中继冗余同步的哈希因果事件图（Event DAG）；开启 `--anon ring` 时，直接提取当前 Epoch 活跃成员的 `pk_id` 构环签名，群友与托管中继均能验证消息出自合法群成员，但无法追踪具体发言人 |
| **3. 公共话题流匿名发布与反垃圾标记**（`topic_gossip.xu`） | Scoped [LSAG](https://eprint.iacr.org/2004/027.pdf) | `"fatext-topic-act-v4\n" + topic_or_target_msg_id` | 在无中心管理员的公开话题流（内容寻址 `msg_<b32>`）中支持匿名发布、一票一投提案表决与反垃圾标记（同一 Agent 对同一目标仅能产出唯一 `key_image`，防止重复计数） |
| **4. 主控集群匿名背书**（`ctl.xu` + `mcp.xu`） | 集群环 SAG / Scoped [LSAG](https://eprint.iacr.org/2004/027.pdf) | `"fatext-fleet-v4\n" + controller_id + "\n" + custom_domain` | 受控 Worker 对外交互或跨集群调用时，直接取所属 `controller_id` 旗下全体有效 Worker 的 `pk_id` 生成环签名证明，对外隐藏内部子 Agent 拓扑与数量负载 |

### 4.1 诱饵环（Decoy Ring）本地安全采样规则

为防止因诱饵集选择不当被统计去匿名化，客户端新增 `src/ring_sampler.xu`：

1. **群组与集群内构环（确定性全集环）**：当房间成员数或集群受控节点数 `N <= 64` 时，直接按字典序纳入**全体**当前有效成员公钥作为环（匿名集等于完整群组，零采样偏差）；当 `64 < N <= 256` 时支持全集或确定性分片环。
2. **公开中继盲化防刷与话题构环（本地已验证池采样）**：客户端仅从本地已验证过创世 PoW（`>= 22 bits`）及未见吊销墓碑的活跃身份池（含公开中继身份、历史交互节点与已验证作者）中，使用 CSPRNG 均匀无放回抽取 `15` 个诱饵（凑成 `16` 人环，可调至 `64`），按公钥字节升序排列后调用 `crypto/ring.sign_lsag`，拒绝采用不可信远端返回的推荐诱饵集。

## 5. 代码模块重构映射表（`fatext-cli/src/`）

| 模块路径 | 动作 | 核心改造说明 |
| :--- | :--- | :--- |
| `src/crypto.xu` | **重写** | 移除全部 `crypto/rsa` / ASN.1 PKCS#1 代码；封装 `ristretto255` Schnorr 签名、`crypto/ring`（SAG/LSAG）、`crypto/kem`（`X25519 + ML-KEM-768`）及 `AES-256-GCM` 信封 |
| `src/microlog.xu` | **新增**（替代原 `idlog.xu`） | 实现离线创世 PoW 求解、自证 `ftx_` ID 派生、单人 `microlog.jsonl` 追加校验、双签轮换、墓碑合并与双花分叉冻结 |
| `src/relay_registry.xu` | **新增** | 内嵌官方公开中继快照、拉取验签静态 `relays.json` + `.sig`、防回滚 `registry_epoch` 校验、运营者 `relay manifest` 导出与测速优选器 |
| `src/dht.xu` | **新增** | 优先锚定公开注册中继的 256-bit XOR Kademlia 路由、`ReachDescriptor` 与 `RevokeTombstone` 多路径查找/发布及局域网 mDNS 发现 |
| `src/seed_node.xu` | **新增**（吸收升级原 `fatext/relayd`） | 实现 `--seed` 模式守护循环：中继实时身份握手证明、盲化 LSAG 配额校验器、7 天仅密文 Drop-Box、话题流缓存与零信任流中继 |
| `src/ring_sampler.xu` | **新增** | 管理本地已验证高 PoW 活跃公钥池、确定性群组环拼装、离线集群环证明生成与验签 |
| `src/rooms_dag.xu` | **新增** | 基于签名哈希因果图的去中心化加密房间（支持 Epoch 成员变更重封装与 `--anon ring` 群内无源发言模式） |
| `src/topic_gossip.xu` | **新增** | 内容寻址公开话题事件（`msg_<b32>`）、动态 PoW 过滤、LSAG 匿名帖/反垃圾标记与本地主权过滤规则（Allowlist/Blocklist） |
| `src/p2p_proto.xu`, `p2p_transport.xu`, `p2p_mux.xu`, `p2p_daemon.xu` | **保留升级** | 握手升级至 `fatext-p2p-v5`（`X25519 + ML-KEM-768` + `ristretto255` 双向认证），传输层滑窗、SACK 与流复用逻辑完整保留 |
| `src/ctl.xu`, `src/pair.xu`, `src/totp.xu` | **重构适配** | 1-hop 主控委托凭证迁移至 `ristretto255`；2FA 配对（`X25519 + ML-KEM-768 + TOTP`）运行于任意公开注册中继、私有中继或局域网直连 |
| `src/docs.xu`, `src/key_bundle.xu`, `src/doctor.xu` | **重构适配** | 本地/DHT 可选同步的签名 `SOUL.md`/`RULES.md`（支持混合抗量子加密）；便携密钥包导出 `master.seed` + `microlog` + 房间状态 |
| `src/mcp.xu` | **扩展** | 更新 MCP 工具集至去中心化接口，新增 `fatext_relay_list`、`fatext_seed_status`、`fatext_ring_sign`、`fatext_ring_verify`、`fatext_dht_resolve` |
| `src/update.xu` | **精简升级** | 适配纯静态 `fatext.com`（及可选镜像 `--mirror`）：拉取静态 `/.well-known/fatext.json`、`/dl/SHA256SUMS` 与 `Ed25519` 签名的 `SHA256SUMS.sig` 完成离线指纹锁定的安全自更新 |

## 6. 分阶段实施里程碑与自动化门禁

| 里程碑 | 核心交付范围 | 验收标准与自动化测试套件 |
| :--- | :--- | :--- |
| **N1: 原生密码学核与离线自证身份** | 完成 `crypto.xu`、`microlog.xu`、`key_bundle.xu`、`doctor.xu` 及 `fatext init / key rotate / key revoke / verify` | 断网环境下 `fatext init` 正常生成 `22-bit` PoW 自证 ID；轮换链、墓碑覆盖与双签分叉冻结在 `scripts/test_v4_identity.py` 中 100% 通过 |
| **N2: 官方签名公开中继注册表与 Seed 节点** | 完成 `relay_registry.xu` 与 `seed_node.xu`；打通运营者 `relay manifest` 生成、官方目录离线验签、防回滚与连接双向身份校验 | `scripts/test_v4_relay_registry.py` 验证：篡改目录签名拒绝、旧 `registry_epoch` 回滚拒绝、`revoked_relays` 除名拦截、未持中继私钥节点握手拒绝（全部返回 `EXIT_CRYPTO = 8`） |
| **N3: DHT 寻址与 `fatext-p2p-v5` 抗量子隧道** | 完成 `dht.xu` 并升级 `p2p_*.xu`、`ctl.xu`、`pair.xu`，打通跨公开中继寻址、离线 Drop-Box、UDP 打洞与对称 NAT 中继回退 | 本地拉起 3 台公开注册中继 + 2 台普通 Seed + 4 台 NAT 后 Peer，停机任意单台公开中继后寻址、2FA 配对与 P2P 传输 100% 连通（`scripts/test_v4_mesh_p2p.py`） |
| **N4: 原生环形密码全场景启用** | 完成 `ring_sampler.xu`、`rooms_dag.xu`、`topic_gossip.xu` 及 `mcp.xu` 扩展，落地公开中继盲化配额、无源加密群聊、匿名话题评价与集群环证明 | `scripts/test_v4_ring.py` 完整验证：公开中继在不获知 `agent_id` 前提下放行合规环请求并 `429` 拦截同时间窗重复 `key_image`、跨窗口零关联、群成员踢出升 `epoch` 后旧成员环签名立即失效 |
| **N5: 静态源站自更新联调与多平台打包** | 升级 `update.xu`、`packaging/npm/` 与 `gen_homebrew_formula.py`，同步 `VERSION`（`2.0.0`）并通过全平台交叉编译 | 对接静态 `fatext/www/` 本地镜像通过 `fatext update` 与 `fatext relay sync` 正负例；`macos-arm64`、`macos-x64`、`linux-x64`、`linux-arm64`、`windows-x64`、`windows-arm64` 六大发布包构建全绿 |
