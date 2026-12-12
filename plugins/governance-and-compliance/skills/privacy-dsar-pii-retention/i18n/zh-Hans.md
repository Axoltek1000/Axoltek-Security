<!-- translation: lang=zh-Hans source=plugins/governance-and-compliance/skills/privacy-dsar-pii-retention/SKILL.md source-sha256=946919c9a2dd status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 隐私：个人信息清单、数据主体请求与保留期限

> 机器翻译，待母语人士审校。以英文 `SKILL.md` 为准。命令、参数、文件名和技能名称保留英文。界面上的确切文字请以文末“界面标签”表为准。

一次评估会收集个人信息：主机名（例如以某人名字命名的笔记本电脑）、用户名、管理员组成员、电子邮件地址和 IP 地址。根据新西兰《2020 年隐私法》和 GDPR，这些都属于个人信息，进行评估的人员必须妥善保管。本技能**仅针对评估项目文件夹**协助完成三项工作：

1. **清单**：文件夹中有哪些个人信息，敏感程度如何。
2. **数据主体请求**：查找某个人的信息，并在被要求时删除。
3. **保留期限**：保留期结束时删除原始数据，并保留记录。

它不会判断某个组织是否遵守了某部隐私法，也不是法律意见。对于某个人提出的真实请求，由组织的隐私官决定公开或删除哪些内容以及期限（新西兰：通常在 20 个工作日内；GDPR：通常在一个月内）。

## 开始之前

- 确认是哪个评估项目文件夹，以及用户有权处理这些数据。
- 如果用户没有把握，请先在**副本**上操作。删除和保留期限处理会更改文件，且无法撤销。
- 这些命令打印的是数量和文件名，而不是个人数据本身。不要把原始个人信息值打印到聊天中。如果用户希望您完全看不到某人的标识符，请让他们在自己的终端中运行这些命令。

这些工作目前**还没有图形界面面板**，需要在命令行中运行。请在 `tools/` 文件夹（Python 导入根目录）中运行 Python 命令，或在仓库根目录中设置 `PYTHONPATH=tools`。

## 1. 个人信息清单（只读）

```
python -c "import json,sys; from axoltek.compliance import PiiClassifier; r=PiiClassifier().scan_engagement(sys.argv[1]); print(json.dumps({k: r[k] for k in ('total_pii_records','tier_counts','category_counts')}, indent=2))" <engagement>
```

| 级别 | 能找到什么 |
|---|---|
| `TIER_1_CRITICAL` | API 密钥和令牌、`password=` 形式的值、支付卡号 |
| `TIER_2_HIGH` | 电子邮件地址、类似新西兰国家健康索引（NHI）的号码 |
| `TIER_3_OPERATIONAL` | IP 地址、MAC 地址 |

请如实说明其局限：它只是模式匹配。它**找不到**人名、用户名或主机名，可能把其他代码误认为 NHI 号码或卡号，并且会跳过 `.log` 和 `.tsv` 文件。请把它当作起点，而不是证明文件夹干净的依据。任何 `TIER_1_CRITICAL` 命中都意味着可能有机密信息以明文形式存储：请告诉用户，并按照 `secrets-and-exposure-scanning` 技能处理。

## 2. 数据主体请求（DSAR）

**先搜索（只读）**。它会列出哪些文件提到了这个人，以及提到了多少次：

```
python -c "import json,sys; from axoltek.compliance import DsarManager; r=DsarManager(sys.argv[1]).search_subject(sys.argv[2]); print(json.dumps({'files_scanned': r.get('files_scanned'), 'total_matches': r.get('total_matches'), 'files': [[h['file'], h['match_count']] for h in r.get('hits', [])], 'error': r.get('error')}, indent=2))" <engagement> "<identifier>"
```

请使用您掌握的最精确的标识符（完整的电子邮件地址、完整的用户名）。搜索是不区分大小写、至少 3 个字符的文本匹配，因此简短或常见的词也会匹配到其他词的内部。它只读取文本文件（`.md`、`.json`、`.jsonl`、`.txt`、`.html`、`.xml`、`.yml`、`.yaml`、`.csv`、`.tsv`、`.log`）；数据包捕获文件和其他二进制文件不会被搜索，必须手工检查。

**只有在请求得到确认后才删除**。这会直接修改文件。请先向用户展示搜索结果，并取得明确的“可以执行”（第 2 级：会更改数据）。

```
python -c "import json,sys; from axoltek.compliance import DsarManager; r=DsarManager(sys.argv[1]).erase_subject(sys.argv[2], operator=sys.argv[3]); print(json.dumps({k: r.get(k) for k in ('ok','status','receipt_id','modified_files_count','total_redactions','failed_files','log_file','message')}, indent=2))" <engagement> "<identifier>" "<operator id>"
```

它的作用：把每个匹配项替换为 `[REDACTED-DSAR]`，并向 `assets/dsar-erasure-log.json` 追加一条回执（回执 ID、时间、操作员、原因、更改的文件、`complete` 或 `partial`）。回执保存的是标识符的 SHA-256 哈希，而不是标识符本身。该哈希使用固定的盐值，因此任何已经知道该标识符的人都能确认被删除的就是它；请把这份日志也当作个人数据处理。

删除之前请提醒用户：

- **它会破坏证据指纹**。被更改的证据文件在之后的审计证据包中会显示为 TAMPERED。请先生成仍需要的审计证据包，并在评估项目记录中注明这次删除（回执 ID）。
- **控制文件**。如果搜索命中了 `scope.json`、`approvals.json` 或 `activity-log.md`，删除操作会更改许可记录，并使操作员签名（`scope.json.sig`）失效。请停下来询问用户希望如何处理这些文件；通常正确的做法是保留许可记录并书面说明原因。**删除命令无法跳过文件。它会改写搜索找到的每一个文件**。如果搜索命中了 `scope.json`、`scope.json.sig`、`approvals.json` 或 `activity-log.md`，而用户希望保留许可记录，**不要**运行删除命令。请手工（或在副本上）对列出的其他文件进行涂黑处理，并在评估项目记录中写明这一决定以及更改了什么。
- **部分完成。**`status: partial` 会列出无法改写的文件（不是 UTF-8 / UTF-16 文本）。这些需要手工删除。
- **其他地方的副本**。已发送的报告、审计证据包、结项归档包、备份和云同步历史都在文件夹之外。请把它们列出来交给用户处理。

## 3. 执行保留期限

保留期限在创建评估项目时记录（`tools/new-engagement.ps1 -RetentionDays <n>`，默认 90，写入 `retention.json`）。

```powershell
# Dry run (the default): shows each engagement, days left, and what would be deleted
./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder with engagements>

# Enforce: only after the user confirms (Tier 2: it deletes files)
./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder> -DryRun:$false -Operator "<operator id>"
```

`-EngagementsDir` 可以是一个评估项目文件夹，也可以是存放多个评估项目的文件夹。该脚本需要 PATH 中有 `uv`（它通过项目的哈希锁定运行时运行 Python）。`-Operator` 和文件夹路径中不要包含撇号。

执行保留期限会做什么（以便您如实解释）：

- 它只删除 `evidence/` 和 `assets/` 中的原始捕获文件：`*.pcap`、`*.cap`、`*.dmp`、`*.raw` 以及名称中包含 `unmasked` 的文件。发现项、报告、活动日志和文件夹中的其余内容都会保留。要删除整个评估项目，请使用结项流程（`tools/new-engagement.ps1 -Archive ... -DestroyAfterArchive`，见数据处理指南）。
- 它会写出 `retention-destruction-record.json`：删除了什么、哪些文件无法删除，以及所保留的报告、证据清单和范围文件的 SHA-256 哈希。其中的 `tombstone_signature` 字段只是一个普通的 SHA-256 指纹，**不是**密码学签名；不要说它是经过签名的。
- 删除文件是逻辑删除。回收站、云端版本历史、SSD 残留和备份仍需要按数据处理指南中的手工步骤处理。

**已知限制（请告诉用户）**。脚本从 `scope.json` 读取销毁日期（`retention.destroyBy`、`retention.retentionDays` 或 `destroyBy`）。它**尚未**读取 `retention.json`，而 `new-engagement.ps1` 恰恰把日期写在那里。如果 `scope.json` 中没有日期，脚本会使用 `createdAt` / `startDate`，否则使用文件夹的最后修改时间，再加 90 天。使用文件夹时间作为后备时，每当评估项目顶层文件夹中有文件增加或删除，日期就会往后推，因此一个评估项目可能无限期地保持 ACTIVE（有效）状态，演练显示的日期也可能比昨天显示的更晚。在脚本能读取 `retention.json` 之前，可以把 `"retention": {"destroyBy": "<date from retention.json>"}` 加入 `scope.json`（这会更改 `scope.json`，因此必须重新进行操作员签名），或者手工跟踪日期。执行之前，务必把演练显示的日期与 `retention.json` 进行比较。要直接检查某个评估项目的日期：

```
python -c "import json,sys; from axoltek.compliance import check_engagement_expiry; print(json.dumps(check_engagement_expiry(sys.argv[1]), indent=2))" <engagement>
```

## 使用 Axoltek 运行

**图形界面路径**。目前没有；只能使用命令行（见上文）。图形界面的审计证据包（`auditor-evidence-pack` 技能）默认不包含证据文件，这样可以让个人数据不出现在您发送的内容中。

**命令行**。`./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder>` 运行保留期限检查。除非加上 `-DryRun:$false`，否则它只是演练：只列出每个评估项目、剩余天数和将会删除的文件数量，不会删除任何内容。该脚本需要 PowerShell 7 和 `uv`（见第 3 节）。

**输出位置**。清单和搜索只打印到屏幕上。删除操作写入 `<engagement>/assets/dsar-erasure-log.json`（如果旧日志无法读取，则写入一份带日期的新日志）。保留期限处理写入 `<engagement>/retention-destruction-record.json`。

**层级**。清单、搜索和保留期限演练属于第 1 级（只读、本地）。删除和执行保留期限会更改或删除本地数据，因此请视为第 2 级：准确展示将会更改的内容，并等待明确的“可以执行”。这些操作都不会接触网络或任何目标。

**如何检查结果**。删除之后，再次运行搜索：应该找不到任何结果。执行保留期限之后，打开 `retention-destruction-record.json`，确认 `purge_failures` 为空。

## 规则

- 只处理评估项目数据。绝不用这些工具搜索、复制或删除客户系统上的数据。
- 在聊天中只打印数量和文件名，绝不打印原始个人数据。
- 删除和执行保留期限都需要在搜索或演练之后取得明确确认。
- 绝不把输出说成是法律合规方面的决定。
- 文书工作的模板：`docs/templates/dpia_template.md`、`docs/templates/gdpr_art30_record.md` 和 `docs/templates/nz_privacy_act_breach_procedure.md`。

更多详情：[docs/DATA-HANDLING.md](../../../../../docs/DATA-HANDLING.md)（第 2、4 和 5 节）以及 [docs/LEGAL.md](../../../../../docs/LEGAL.md)。

---

**语言**。如果用户用中文书写，请用中文回答。本文件是 `SKILL.md` 的简体中文版：请使用这里的措辞以及下表中界面的确切标签。命令、参数、文件名和技能名称保留英文。

## 界面标签

下表列出 Axoltek 界面以简体中文显示的确切标签（尚未翻译的标签按英文显示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hans (do not edit by hand) -->
| Key | English | 简体中文 |
|---|---|---|
<!-- labels:end -->
