<!-- translation: lang=zh-Hans source=plugins/governance-and-compliance/skills/auditor-evidence-pack/SKILL.md source-sha256=b7fcf1caff08 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 审计证据包

> 机器翻译，待母语人士审校。以英文 `SKILL.md` 为准。命令、参数、文件名和技能名称保留英文。界面上的确切文字请以文末“界面标签”表为准。

证据包把审计人员通常要求的所有内容放进一个 zip 文件中，并为每个文件附上指纹（SHA-256），以便发现之后的任何改动。它是**可发现篡改的（tamper-evident）**，而不是“防篡改”“取证可靠”或“可作为法庭证据”。绝不要使用这些说法。

证据包帮助审计人员规划他们自己的工作。它**不是**审计意见、认证、鉴证、SOC 2 报告、ASV 扫描、QSA 评估或适用性声明（Statement of Applicability）。在用户发送之前，请明确告诉用户这一点。

## 生成之前

1. **先生成报告**。证据包使用 `report/report-model.json`。如果它不存在，证据包会自己生成模型，但先生成报告（见 `compliance-framework-mapping` 技能）可以让用户在任何内容离开其电脑之前审阅发现项。
2. **框架**。矩阵和就绪情况表涵盖为报告选择的框架。如果没有选择任何框架，证据包会退回到组织配置档案，或者使用 ISO 27001 + SOC 2 + PCI DSS + NIST CSF。
3. **个人数据**。请询问审计人员是否真的需要证据文件。证据中可能包含姓名、地址和账户名。默认情况下不包含它们；证据包仍会列出它们的指纹。只有在审计人员需要、并且用户有权分享时才包含。
4. **签名（可选）**。签名可以证明证据包是由哪个操作员密钥生成的。它需要操作员的 Ed25519 密钥。密码短语由用户在图形界面中输入，或通过 `AXOLTEK_KEY_PASSPHRASE` 环境变量或 `--passphrase-stdin` 提供给命令行。绝不要请用户在聊天中输入密码短语或密码，也绝不要把它们写在命令行上。

## 包含哪些内容

| 条目 | 是什么 |
|---|---|
| `README.html` / `README.md` | 证据包是什么、不是什么；语言说明（“English is the reference version”，以英文版为准） |
| `00-pack-manifest.json` | 每个文件及其 SHA-256 和大小、目录和映射的版本、情报源日期、语言、脱敏模式、`pack_sha256` |
| `00-pack-manifest.json.sig` | 仅在签名时存在：对清单的 Ed25519 签名 |
| `01-scope-and-authorization/` | 许可记录摘要、范围摘要、测试时间窗口和层级 |
| `02-methodology.html` / `.md` | 检查是如何进行的、情报源及其日期、AI 使用声明 |
| `03-limitations.md` | 扫描无法评估的内容、覆盖缺口、ASV / QSA / CPA 免责声明 |
| `04-control-evidence-matrix.csv` / `.json` / `.html` | 控制措施、状态、依据（直接或继承）、检查、发现项、证据指纹和验证结果 |
| `05-readiness/<framework>.csv` / `.html` | 适用性声明风格的就绪情况表，带有由组织自行填写的空白列 |
| `06-findings.csv`、`06-unmapped-findings.csv` | 发现项，以及没有对应控制措施的发现项 |
| `07-evidence-verification.json` | 对每个证据文件重新计算哈希的结果（VERIFIED、MISSING、TAMPERED 或 REJECTED）以及哈希链校验 |
| `08-chain-of-custody.md` / `.json` | 谁在何时生成了证据包，另附一份空白的移交记录 |
| `09-attributions-and-notices.md` | 框架和数据来源的出处说明、Apache-2.0 声明 |
| `report-model.json` | 报告数据，已脱敏 |
| `evidence/` | 仅在包含证据文件时存在 |

除非评估项目的 `reporting.credentialDisclosure` 为 `full`，否则身份信息都会脱敏。在脱敏模式下，原始证据清单不会包含在内，取而代之的是一份脱敏副本和哈希链检查结果；README 会对此加以说明。

## 使用 Axoltek 运行

**图形界面路径**。打开图形界面（Windows 上运行 `easy-gui.bat`，Linux/macOS 上运行 `./easy-gui.sh`），选择评估项目，进入**交付物**卡片（标签键 `gui.card_deliverables`，帮助 ID `deliverables`）。在 **“Auditor evidence pack”**（审计证据包；`wiz.pack_title`，帮助 ID `auditorpack`）下：

1. 选择 **“Language of the pack”**（证据包语言；`wiz.pack_lang`）。控制措施 ID 和出处说明行保留英文。
2. 只有在审计人员需要时才勾选 **“Include the evidence files”**（包含证据文件；`wiz.pack_evidence`）。勾选后会出现有关个人数据的警告。
3. 可选择勾选 **“Sign the pack with my operator key”**（用我的操作员密钥为证据包签名；`wiz.pack_sign`），如果密钥设有密码短语，请在输入框中输入。
4. 按 **“Build auditor evidence pack”**（生成审计证据包；`wiz.pack_build`），然后按 **“Download the pack”**（下载证据包；`wiz.pack_download`）。

**CLI**。在 `tools/` 文件夹（Python 导入根目录）中运行，或在仓库根目录中设置 `PYTHONPATH=tools`。

| 任务 | 命令 |
|---|---|
| 生成证据包 | `python -m axoltek.report.cli auditor-pack <engagement>` |
| 选择框架和语言 | 加上 `--frameworks ISO-27001-2022,SOC2-TSC --lang fr` |
| 同时写出未压缩的版本 | 加上 `--dir <engagement>/report/auditor-pack-review`（新的或空的文件夹） |
| 包含证据文件 | 加上 `--include-evidence`（注意上文的个人数据警告） |
| 包含已签署的许可文件 | 加上 `--include-authorization-doc` |
| 签名 | 加上 `--sign --signing-key <operator key PEM>`；密码短语来自 `AXOLTEK_KEY_PASSPHRASE` 或 `--passphrase-stdin` |

`python -m axoltek.report.auditor_pack <engagement>` 接受同样的选项。

**输出位置**。默认为 `<engagement>/report/auditor-evidence-pack.zip`（图形界面会把它命名为 `auditor-pack-<UTC time>.zip`）。在评估项目内部，zip 文件只能放在 `report/` 下，绝不能放在 `evidence/` 下。命令会打印证据包的 `pack_sha256`。

**层级**。第 1 级。生成过程只读取本地评估项目文件，并且只写出证据包。它绝不接触网络或任何目标。

## 验证证据包（发送之前，以及在审计人员一方）

目前还没有单独的命令；请使用 Python 辅助函数（在 `tools/` 中运行）：

```
python -c "import json,sys; from axoltek.report.auditor_pack import verify_pack; print(json.dumps(verify_pack(sys.argv[1]), indent=2))" <pack.zip or folder>
```

如果还要检查签名者，请把操作员的公钥文件作为第二个参数传入：

```
python -c "import json,sys; from axoltek.report.auditor_pack import verify_pack; print(json.dumps(verify_pack(sys.argv[1], public_key=sys.argv[2]), indent=2))" <pack.zip> <operator.pub>
```

用通俗的话解读结果：

- `ok: true` 且 `pack_sha256_ok: true`：列出的每个文件都匹配，没有增加或删除任何文件，清单中的声明也没有改变。
- `mismatched`、`missing` 或 `unlisted` 不为空：证据包在生成之后被改动过。不要依赖它；请重新生成。
- `signature: valid` 且 `key_trusted: true`：由您提供的密钥签名。
- `signature: valid-embedded-key-unverified`：清单与签名文件中内嵌的密钥匹配。这证明了完整性，但**不能**证明是谁签的名。请通过另一个渠道（电话、当面）与操作员核对 `key_fingerprint`。
- `signature: absent`：证据包生成时没有签名（默认情况）。这没有问题；完整性依靠您通过另一个渠道发给审计人员的 `pack_sha256` 来保证。
- `signature: missing` 或 `invalid`：把证据包视为不可信。

## 移交

1. 把 zip 文件交给审计人员，并通过**另一个渠道**告知其 `pack_sha256`（如果已签名，还要告知操作员密钥指纹）。
2. 以 `08-chain-of-custody.md` 中的空白移交记录为模板，记录这次移交（交出人、接收人、日期、方式、证据包 SHA-256）。请把这份记录保存在证据包**之外**：修改证据包内的任何文件都会改变其指纹，证据包随后就会验证失败。
3. zip 文件**没有加密**。如果它要离开组织，请先加密（例如使用 7-Zip AES-256 压缩包或审计人员的安全门户），并通过另一个渠道发送压缩包密码。
4. 提醒审计人员：就绪情况表中的适用性、理由和实施状态列由组织填写。

## 规则

- 只使用“可发现篡改（tamper-evident）”这一说法。绝不声称认证、合规或审计意见。
- 除非用户确认审计人员需要，否则不包含证据文件。
- 绝不在聊天中索要或处理密码短语或密码。
- 机器翻译的证据包会注明以英文版为准；您在做摘要时请保留这一说明。
- 矩阵中各状态的含义，请使用 `compliance-framework-mapping` 技能。

更多详情：[docs/COMPLIANCE.md](../../../../../docs/COMPLIANCE.md)（第 5 节）和 [docs/DATA-HANDLING.md](../../../../../docs/DATA-HANDLING.md)（第 6.4 节）。

---

**语言**。如果用户用中文书写，请用中文回答。本文件是 `SKILL.md` 的简体中文版：请使用这里的措辞以及下表中界面的确切标签。命令、参数、文件名和技能名称保留英文。

## 界面标签

下表列出 Axoltek 界面以简体中文显示的确切标签（尚未翻译的标签按英文显示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hans (do not edit by hand) -->
| Key | English | 简体中文 |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 交付物与管理层中心 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 交付物（报告） |
| `wiz.pack_title` | Findings pack for an auditor | 供审计人员的发现包 |
| `help.auditorpack.title` | Auditor evidence pack | 审计证据包 |
| `wiz.pack_lang` | Language of the pack | 证据包的语言 |
| `wiz.pack_evidence` | Include the evidence files | 包含证据文件 |
| `wiz.pack_sign` | Sign the pack with my operator key | 用我的操作员密钥签署证据包 |
| `wiz.pack_build` | Build auditor evidence pack | 生成审计证据包 |
| `wiz.pack_download` | Download the pack | 下载证据包 |
<!-- labels:end -->
