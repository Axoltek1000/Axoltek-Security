<!-- translation: lang=ja source=plugins/security-architecture/skills/cryptography-pki-and-pqc-readiness/SKILL.md source-sha256=d506f9386a84 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 暗号の俊敏性、内部 PKI、耐量子暗号（PQC）への備え（`cryptography-pki-and-pqc-readiness`）

> 機械翻訳です（ネイティブによるレビュー待ち）。正式な内容は英語の `SKILL.md` です。コマンド、フラグ、
> ファイル名、スキル名は英語のままにしています。GUI の正確な表示名は末尾の「GUI ラベル」の表を
> 参照してください。本文と表が異なる場合は表を優先してください。

攻撃者は、長期間価値を持つ知的財産、国家機密、財務記録、医療データに対して、**「今収集して、後で
解読する」（Harvest-Now, Decrypt-Later、HNDL）** 型の収集を実際に行っています。また内部の攻撃者は、
設定に誤りのある Active Directory 証明書サービス（ADCS）のテンプレートを悪用して、数秒でドメイン
ユーザーから Domain Admin へ権限昇格することがよくあります。

**前提条件：** `scope-and-authorization` が完了し、`safety-ruleset` の下で作業すること。

## Tier 1 — 自律的な読み取り専用の暗号・PKI 監査

1. **トランスポート層と暗号スイートの衛生（TLS / SSH / SMB）：**
   - 外部と内部のエンドポイントで、非推奨のプロトコルを監査します：SSLv2/v3、TLS 1.0、TLS 1.1、
     SSHv1、暗号化されていない SMB/HTTP/Telnet/FTP。
   - 弱い暗号スイート（RC4、3DES、NULL、EXPORT、EtM なしの CBC モード暗号、前方秘匿性のない RSA 鍵
     交換）と弱い DH グループ（2048 ビット未満）を指摘します。
   - 本番サービスの証明書の有効性、鍵長（RSA 2048 ビット未満、ECC P-256 未満を指摘）、弱い署名ハッシュ
     （MD5、SHA-1）、ワイルドカード証明書や自己署名証明書を確認します。
2. **Active Directory 証明書サービス（ADCS）と内部 PKI の衛生：**
   - `CN=Configuration,DC=...` の証明書テンプレート（`pKIExtendedKeyUsage`、
     `msPKI-Certificate-Name-Flag`、`msPKI-Enrollment-Flag`）を読み取り専用の LDAP で調べ、典型的な
     **ESC1〜ESC8** の弱点を特定します。
     - **ESC1：** 低い権限のユーザーが任意の `SubjectAltName` を指定できる（`ENROLLEE_SUPPLIES_SUBJECT`）
       クライアント認証テンプレート。すぐに Domain Admin になりすませてしまいます。
     - **ESC2 / ESC3：** 一般ユーザーに開放された Any Purpose EKU や Certificate Request Agent の
       テンプレート。
     - **ESC4：** 証明書テンプレートオブジェクトに対する緩い ACL（`WriteOwner`、`WriteDacl`、
       `WriteProperty`）。
     - **ESC8：** NTLM リレー（`MITRE T1557.001`）に弱い、平文 HTTP の Web 登録（`/certsrv/`）。
3. **耐量子暗号（PQC）の棚卸しと備え（CBOM）：**
   - 機密性を 5 年を超えて保つ必要があるデータを、量子計算に弱い非対称アルゴリズム（RSA、ECDH、
     ECDSA、Ed25519）で守っているシステムを特定する、暗号部品表（CBOM）を作成します。
   - 外部の Web ゲートウェイ、CDN、VPN、最新の TLS スタックが、ハイブリッドの耐量子鍵交換（例：NIST
     FIPS 203 に基づく `X25519MLKEM768` / `X25519Kyber768`）に対応しているかを確認します。

## Tier 2 — 運用者が承認した詳細な暗号・テンプレートの検証

`approvals.json` で運用者の明示的な承認が必要です。

1. **TLS/SSH ハンドシェイクの完全な列挙（`testssl.sh` / `nmap --script ssl-enum-ciphers`）：**
   - スコープ内のゲートウェイとアプリケーションロードバランサーに対して管理された暗号の列挙を行い、
     TLS 1.2/1.3 の暗号の優先順位が厳格であることと HSTS が強制されていることを確認します。

## Tier 3 — 厳しく制限された最終的な強化と PKI テレメトリの検証

Admin と CISO の二重承認、SOC への通知、変更実施時間帯が必要です。

1. **ADCS の登録と証明書の異常検知の検証：**
   - 特権の SAN を含まない無害なテスト証明書を要求し、異常な SAN や EKU がある場合に Windows の
     イベント ID `4886` / `4887`（証明書サービスが要求を受信／承認し、証明書を発行）で SIEM の
     アラートが出ることを確認します。

## フレームワーク参照

- **NIST の耐量子暗号標準：** FIPS 203（`ML-KEM`）、FIPS 204（`ML-DSA`）、FIPS 205（`SLH-DSA`）、
  NIST SP 800-52r2、CNSA 2.0
- **NZISM：** 第 17 章（暗号 — 承認されたアルゴリズム、TLS、証明書の管理）
- **CIS Controls v8 と ISO 27001：** CIS 3.10（機密データはネットワーク上を暗号化した状態でのみ送る）、ISO/IEC 27001:2022
  A.8.24（文書化したルールに沿った暗号技術の運用）
- **MITRE ATT&CK：** `T1649`（認証証明書の窃取または偽造）、`T1557`（Adversary-in-the-Middle）

## Axoltek で実行する

ここでの自動化は部分的です。実際に何が測定されたのかを、ユーザーにはっきり伝えてください。

| チェック | 現在の Axoltek の動作 |
|---|---|
| 古い TLS 1.0/1.1 と SMB の暗号化 | **評価用コンピューター自身の** Windows 設定から読み取ります（Tier 1）。スコープ外のホストは、顧客の指摘事項ではなくカバレッジのギャップとして報告されます。 |
| スコープ内エンドポイントの TLS/暗号スキャン | 自動では実行されません。チームが保護付きラッパー `tools/runner/Invoke-SafeScan.ps1` を通じて testssl.sh を実行し、その JSON を `<eng>/evidence/*testssl*.json` として保存すると、指摘事項の手順で取り込まれます（重大度 Low 以上、1 ファイルあたり最大 40 件）。 |
| リモートホストの設定（SMBv1、SMB 署名、NTLMv1/LM、WDigest、SSH のパスワード・root サインイン、平文のリモートアクセスサービス） | 認証付きの強化ルールで扱います。`host-hardening-benchmark` と `credentialed-host-collection` を参照してください。 |
| ADCS の ESC1〜ESC8 テンプレートのレビュー | 測定しません。レポートでは「未評価」と表示されます。上記のとおり、読み取り専用の LDAP で手作業で行ってください。 |
| 耐量子のハイブリッド鍵交換（ML-KEM） | 測定しません。レポートでは「未評価」と表示されます。 |
| Tier 2 タスク `T2-CRYPTO-CIPHERS-01` | 収集した暗号の状態ファイルを読み直し、判定を記録します。名前に反して、暗号の列挙そのものは **行いません**。 |
| Tier 3 タスク `T3-CRYPTO-CANARY-01` | 「未実行」と記録します。自動のカナリアはありません。承認された登録は運用者が行い、SIEM の結果を記録します。 |

**GUI での操作。** GUI を開きます（Windows では `easy-gui.bat`、Linux/macOS では `./easy-gui.sh`）。

1. 通常の Tier 1 の実行で、ローカルの暗号の状態が収集されます。**セキュリティ評価を実行**
   （`gui.btn_run`、help id `run.controls`）を押します。
2. Tier 2 タスクの場合：**02 · 実行 Tier & ガバナンス**（`gui.card_tier`、help id `tier`）で Tier 2 を
   選び、**承認する Tier-2 タスク**（`gui.legend_t2`、help id `tier.tasks`）で
   `T2-CRYPTO-CIPHERS-01` にチェックを入れます。
3. **04 · 成果物 & エグゼクティブハブ**（`gui.card_deliverables`、help id `deliverables`）で指摘事項を
   開きます。暗号の指摘事項は `crypto` のワークストリームを使い、「未評価」の項目はカバレッジの
   ギャップ一覧に表示されます。

**CLI。** リポジトリのルートから実行します。`python -m axoltek...` のコマンドの前に、PowerShell では
`$env:PYTHONPATH='tools'`、bash では `PYTHONPATH=tools` を設定してください。

| タスク | コマンド |
|---|---|
| Tier 1 の実行（暗号の状態モジュールを含む） | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 1` |
| 暗号タスクを承認した Tier 2 | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 2 -AdminName "<approver name>" -ApproveTasks T2-CRYPTO-CIPHERS-01` |
| レポートを作り直す | `python -m axoltek.report.cli render <eng>` |

**出力の保存先。** `<eng>/assets/crypto-pqc-posture.json`（測定した値。`null` は未評価を意味します）。
Tier 2 と Tier 3 のタスクの記録：`<eng>/assets/tier23-validation-results.json`。指摘事項：
`<eng>/findings/`。レポート：`<eng>/report/`。

**Tier。** ローカルの状態の読み取りは Tier 1 です。他のシステムへの能動的な暗号スキャンと暗号タスクは
Tier 2 です。ADCS 登録のカナリアは Tier 3 で、手作業です。

**確認方法。** `crypto-pqc-posture.json` を開き、各値を確認します。`true`/`false` は測定済み、`null`
は未測定です。すべての `null` がレポートで「未評価」と表示され、決して合格と表示されていないことを確認
してください。チームが手作業で行って証拠を記録しない限り、PQC への備えや ADCS の衛生を「確認済み」と
説明してはいけません。

---

**言語。** ユーザーが日本語で書いている場合は日本語で回答してください。このファイルは `SKILL.md` の
日本語版です。ここでの表現と、下の表にある GUI の正確なラベルを使ってください。コマンド、フラグ、
ファイル名、スキル名は英語のままにします。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ja (do not edit by hand) -->
| Key | English | 日本語 |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | セキュリティ評価を実行 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 実行、緊急停止、最初からやり直す |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 実行 Tier & ガバナンス |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | 承認する Tier-2 タスク（デフォルトでは何も承認されません） |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Tier 2 / Tier 3 タスクの承認 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 成果物 & エグゼクティブハブ |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 成果物（レポート） |
<!-- labels:end -->
