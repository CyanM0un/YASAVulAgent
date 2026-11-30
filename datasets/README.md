# 真实项目 CVE 漏洞评测基准集（`datasets/`）

本目录纳管 **20 个真实开源项目（Java 10 + PHP 10）** 的固定历史漏洞快照与经过上游 `fix_commit` 及源码树核验的 Ground Truth（共 **166 条共存第一方 CVE**），用于系统评估 YASAVulAgent 的 **TP / FP / FN、Recall、Precision、F1** 及跨语言、跨漏洞大类表现。

## 基准概览

- **项目规模**：20 个真实仓库（Java 10 + PHP 10），单项目 YASA 源文件数全部控制在 **212–2,112** 之间，避免巨型仓库索引超时。
- **CVE 总量**：**166 条**第一方源码 CVE（Java **54** 条、PHP **112** 条），已排除纯第三方依赖升级类（SCA）漏洞。
- **披露年份分布**：**2024**: 5, **2025**: 12, **2026**: 149。
- **三大漏洞类分布**：`injection` **63**（Java 20 / PHP 43）、`info_leak` **24**（Java 11 / PHP 13）、`logic_auth` **79**（Java 23 / PHP 56）。
- **高频 CWE（Top 12）**：`CWE-79` (34), `CWE-862` (14), `CWE-284` (13), `CWE-200` (12), `CWE-89` (12), `CWE-639` (12), `CWE-352` (11), `CWE-918` (9), `CWE-863` (9), `CWE-20` (6), `CWE-522` (5), `CWE-22` (4)。
- **内置子集（Subsets）**：`quick`（`traccar, moquette, freshrss, freescout`）、`java`（10 项）、`php`（10 项）、`full`（20 项）。

## 项目与快照总表

### Java（10 个项目）

| id | 仓库 | 框架 | 锁定 Tag | Pinned SHA | YASA 文件 | CVE 总数 | injection | info_leak | logic_auth | Dockerfile |
|---|---|---|---|---|---:|---:|---:|---:|---:|:---:|
| `halo` | [halo-dev/halo](https://github.com/halo-dev/halo) | Spring Boot | `v2.20.12` | `156a30496c` | 1851 | 2 | 1 | 0 | 1 | Yes |
| `traccar` | [traccar/traccar](https://github.com/traccar/traccar) | Jetty / Jersey | `v6.12.2` | `b4ebcde9ae` | 1439 | 4 | 1 | 1 | 2 | No |
| `kestra` | [kestra-io/kestra](https://github.com/kestra-io/kestra) | Micronaut | `v1.3.26` | `2edfe4bbdd` | 2112 | 5 | 1 | 1 | 3 | Yes |
| `a2a-java` | [a2aproject/a2a-java](https://github.com/a2aproject/a2a-java) | Quarkus / Jakarta | `v1.2.0.Final` | `0b5c1f8d39` | 1089 | 5 | 0 | 3 | 2 | Yes |
| `emissary` | [NationalSecurityAgency/emissary](https://github.com/NationalSecurityAgency/emissary) | Jetty / Jersey | `8.23.0` | `c77ede238f` | 641 | 6 | 4 | 1 | 1 | Yes |
| `mariadb-connector-j` | [mariadb-corporation/mariadb-connector-j](https://github.com/mariadb-corporation/mariadb-connector-j) | JDBC Driver | `3.5.8` | `26b34a2f06` | 379 | 10 | 3 | 2 | 5 | No |
| `async-http-client` | [AsyncHttpClient/async-http-client](https://github.com/AsyncHttpClient/async-http-client) | Netty HTTP Client | `async-http-client-project-3.0.12` | `c07038b44e` | 399 | 10 | 0 | 3 | 7 | Yes |
| `moquette` | [moquette-io/moquette](https://github.com/moquette-io/moquette) | Netty MQTT Broker | `v0.18.0` | `61aa85004e` | 212 | 2 | 0 | 0 | 2 | No |
| `dataease` | [dataease/dataease](https://github.com/dataease/dataease) | Spring Boot | `v2.10.25` | `6e7adfda3c` | 1324 | 6 | 6 | 0 | 0 | Yes |
| `openrefine` | [OpenRefine/OpenRefine](https://github.com/OpenRefine/OpenRefine) | Jetty / Butterfly | `3.8.2` | `965561ec0e` | 1248 | 4 | 4 | 0 | 0 | No |

### PHP（10 个项目）

| id | 仓库 | 框架 | 锁定 Tag | Pinned SHA | YASA 文件 | CVE 总数 | injection | info_leak | logic_auth | Dockerfile |
|---|---|---|---|---|---:|---:|---:|---:|---:|:---:|
| `kimai` | [kimai/kimai](https://github.com/kimai/kimai) | Symfony | `2.59.0` | `8ed666c0eb` | 1888 | 5 | 0 | 1 | 4 | Yes |
| `mantisbt` | [mantisbt/mantisbt](https://github.com/mantisbt/mantisbt) | Plain PHP | `release-2.27.3` | `c4270e146d` | 830 | 26 | 15 | 3 | 8 | Yes |
| `kanboard` | [kanboard/kanboard](https://github.com/kanboard/kanboard) | Pico / Plain PHP | `v1.2.49` | `f0f7d27007` | 1715 | 3 | 0 | 0 | 3 | Yes |
| `freshrss` | [FreshRSS/FreshRSS](https://github.com/FreshRSS/FreshRSS) | Minz / Plain PHP | `1.26.3` | `697f8f5811` | 477 | 9 | 2 | 1 | 6 | Yes |
| `freescout` | [freescout-help-desk/freescout](https://github.com/freescout-help-desk/freescout) | Laravel | `1.8.225` | `74fa4b7d4f` | 1057 | 9 | 2 | 3 | 4 | Yes |
| `invoiceplane` | [InvoicePlane/InvoicePlane](https://github.com/InvoicePlane/InvoicePlane) | CodeIgniter | `v1.6.5` | `af1cfd845a` | 376 | 16 | 9 | 1 | 6 | Yes |
| `yeswiki` | [YesWiki/yeswiki](https://github.com/YesWiki/yeswiki) | Custom PHP MVC | `v4.6.6` | `fa81922f41` | 821 | 25 | 7 | 1 | 17 | Yes |
| `fossbilling` | [FOSSBilling/FOSSBilling](https://github.com/FOSSBilling/FOSSBilling) | Symfony / Twig | `0.8.6` | `0da6368834` | 659 | 10 | 1 | 3 | 6 | Yes |
| `shaarli` | [shaarli/Shaarli](https://github.com/shaarli/Shaarli) | Slim / Plain PHP | `v0.14.0` | `4ce90ec205` | 305 | 6 | 6 | 0 | 0 | Yes |
| `flarum` | [flarum/framework](https://github.com/flarum/framework) | Laravel / Flarum | `v1.8.2` | `82e08e3fa5` | 1770 | 3 | 1 | 0 | 2 | No |

## 目录约定与防泄漏机制

```text
datasets/
├── README.md                  # 本文件（入库）
├── registry.json              # 20 个项目快照清单与子集定义（入库）
├── schema/
│   └── benchmark.schema.json  # 清单与 Ground Truth Schema（入库）
├── ground_truth/
│   └── <project_id>.json      # 每个项目的共存 CVE 标注与 fix_commit（入库）
├── triage/                    # Open-World 人工复核记录（按需入库）
├── repos/                     # 未来历史截断后的本地快照（.gitignore 忽略）
└── runs/                      # 评测运行产物与报告（.gitignore 忽略）
```

- **Git 未来历史截断（History Truncation）**：`scripts/fetch_dataset.py` 仅拉取 `pinned_sha` 及其祖先提交链（保留历史提交供 `init` 阶段 `security_history` 正常分析），剥离所有晚于 `pinned_sha` 的 commits、branches、tags 与 remote refs，执行 `git gc --prune=now`，并对 Ground Truth 中的全部 `fix_commits` 执行 `git cat-file -e` 断言物理不可达。
- **Open-World TP / FP / FN 口径**：
  - **Known-CVE Recall（FN）**：严格对照 `datasets/ground_truth/<id>.json` 中的共存 CVE 计算，漏报即计入 `CVE FN`。
  - **Finding Precision（FP）**：未自动命中已知 CVE 的 Finding 不直接武断判为 FP，而是导出至 `datasets/triage/<label>.json` 支持人工/实证归类为 `extra_true_positive`（额外真漏洞，不计入 FP）、`duplicate_of:<CVE-ID>`（同根因重复）或 `false_positive`（确认误报）；报告同时给出 **Triaged Precision** 与 **Strict Lower-Bound Precision**。

## 使用指南

```bash
# 1. 拉取并截断基准快照（可先跑 quick 子集，或 --subset java / php / full）
.venv/bin/python scripts/fetch_dataset.py --subset quick

# 2. 离线校验快照完整性与零未来补丁泄漏
.venv/bin/python scripts/fetch_dataset.py --check --verify-no-leak --subset quick

# 3. YASA G1 预检（验证目标可完成结构化索引与 MCP 探针）
.venv/bin/python scripts/preflight_dataset.py --subset quick

# 4. 运行 YASAVulAgent（示例：将运行记录输出到 datasets/runs/<project_id>/）
export HOME=$PWD/.yasa-home
.venv/bin/yasa-vulnagent run datasets/repos/traccar --output-dir datasets/runs/traccar

# 5. 计算 TP / FP / FN、Recall、Precision、F1 并生成待复核 triage 骨架
.venv/bin/python scripts/evaluate_dataset.py \
    --runs-root datasets/runs --subset quick \
    --stage-mode audit_all \
    --emit-triage-skeleton datasets/triage/run-01.json \
    --out-dir datasets/runs/eval-01

# 6. 填写 triage 复核结论后重算精确 Precision / F1
.venv/bin/python scripts/evaluate_dataset.py \
    --runs-root datasets/runs --subset quick \
    --stage-mode audit_all \
    --triage datasets/triage/run-01.json \
    --out-dir datasets/runs/eval-01-triaged
```

## 实测预检结果

本机实测（2026-11-30，`quick` 子集，冷启动）：

| id | 语言 | 截断快照 & 零泄漏校验 | YASA G1 + MCP 探针 | 耗时 |
|---|---|---|---|---:|
| `traccar` | Java | OK（9,522 历史提交 / 4 个修复 0 泄漏） | **OK**（`status_valid=true`, `mcp_result_count=1`） | 42.1s |
| `moquette` | Java | OK（1,459 历史提交 / 4 个修复 0 泄漏） | **OK**（`status_valid=true`, `mcp_result_count=1`） | 9.8s |
| `freshrss` | PHP | OK（6,554 历史提交 / 7 个修复 0 泄漏） | **OK**（`status_valid=true`, `mcp_result_count=0`） | 32.3s |
| `freescout` | PHP | OK（4,538 历史提交 / 16 个修复 0 泄漏） | **OK**（`status_valid=true`, `mcp_result_count=0`） | 352.9s |

## 持续维护与扩充

新增候选仓库时，可先用 `scripts/curate_candidates.py` 扫描 GHSA 共存窗口，再将核验后的条目加入 `datasets/registry.json` 与 `datasets/ground_truth/<id>.json`，并通过单元测试验证 Schema 与一致性：

```bash
.venv/bin/python scripts/curate_candidates.py --min-year 2025 owner/repo
.venv/bin/python -m unittest discover -s tests -p 'test_dataset_tools.py'
```
