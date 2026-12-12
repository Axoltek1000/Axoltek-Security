<!-- translation: lang=ja source=plugins/reporting-and-benchmark/skills/maturity-benchmark/SKILL.md source-sha256=38bbe455a1bb status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 成熟度ベンチマーク（`maturity-benchmark`）

> 機械翻訳です（ネイティブによるレビュー待ち）。正式な内容は英語の `SKILL.md` です。コマンド、フラグ、
> ファイル名、スキル名は英語のままにしています。GUI の正確な表示名は末尾の「GUI ラベル」の表を
> 参照してください。本文と表が異なる場合は表を優先してください。

指摘事項の一覧は、何が壊れているかを教えてくれます。ベンチマークは、経営層に **組織が認知された基準に
対してどこに位置し、そのギャップを埋めるには何が必要か** を伝えます。これは、経営者が行動を起こし、
時間をかけて追跡できるものです。

## 対応付けるフレームワーク

組織に関係するフレームワークを使います。NZ の政府機関であれば、最初の 2 つを中心にします。

- **NZISM**（NZ Information Security Manual）：NZ 政府の情報セキュリティ管理策の基準です。
- **NZ PSR**（Protective Security Requirements）：ガバナンス、人員、物理、情報セキュリティに関する
  要求事項です。
- **CIS Controls v8**：18 の管理策で、具体的で優先順位の付いた技術的な基準に適しています
  （Implementation Groups IG1〜IG3）。
- **ASD Essential Eight**：0〜3 の成熟度モデルを持つ 8 つの緩和策です。取締役会にもわかりやすい、
  率直で優れたスコアカードになります（パッチ適用、MFA、アプリケーション制御、管理者権限の制限、
  マクロ／Office の堅牢化、バックアップ）。
- **NIST CSF 2.0**：管理層向けの説明のための 6 つの機能（Govern、Identify、Protect、Detect、
  Respond、Recover）です。

すべての指摘事項を、使用しているフレームワークの少なくとも 1 つの管理策 ID に対応付けます（指摘事項の
`framework_refs` に記録します）。存在しないことも重要です。基準が求めているのに証拠が見つからなかった
管理策は、それ自体がギャップです。

### フレームワークのギャップビュー（整合の目安であり、認証ではありません）

ドメインの成熟度スコアのほかに、Axoltek は指摘事項とチェックの結果をフレームワークの管理策に対応付け、
フレームワークごとに **ギャップビュー** を表示できます。正確なフレームワークのキーは次のとおりです。

| キー | フレームワーク |
|---|---|
| `ISO-27001-2022` | ISO/IEC 27001:2022（附属書 A と箇条 4〜10） |

| `SOC2-TSC` | SOC 2 Trust Services Criteria |

| `PCI-DSS-4.0.1` | PCI DSS v4.0.1 |

| `NIST-CSF-2.0` | NIST CSF 2.0（他のフレームワークが経由する「ハブ」でもあります） |

| `NZ-Privacy-Act-2020` | NZ Privacy Act 2020（プライバシー原則は `NZISM-NZPA` からここに移りました） |

| `GDPR` | EU GDPR |

| `MX-LFPDPPP-2025` | メキシコ LFPDPPP 2025 |

| `NZISM-NZPA` | NZISM |

| `HIPAA-Security` | HIPAA Security Rule |

| `ASD-Essential-Eight` | ASD Essential Eight |

| `CIS-Controls-v8` | CIS Controls v8 |

| `NZ-PSR` | NZ Protective Security Requirements |

管理策の各行には、ステータスがちょうど 1 つ付きます。ユーザーにはわかりやすい言葉で説明してください。

- **ギャップを確認**：指摘事項または失敗したチェックが、この管理策を直接指しています。
- **テスト範囲ではギャップを確認せず**：対応付けられたチェックが実行され、合格しました。組織全体で
  管理策が「満たされている」という意味ではありません。
- **技術的な証拠のみ**：管理策の一部はテストでき、その部分は合格しました。残りは人、ポリシー、書類が
  必要です。
- **指摘事項の記録なし（カバー状況不明）**：チェックは対応付けられていますが、実行された記録が
  ありません。
- **未評価**：今回の実行では、何もこれをテストしていません。
- **技術的スキャンの対象外 - 組織による証拠の提示が必要**：スキャナーではテストできません（たとえば
  ポリシーや物理的な鍵）。
- **未評価：スコープ内のどのホストにもカード会員データ環境のタグがありません**（PCI のみ）：スコープ内の
  どのホストも、カード会員データ環境（`scope.json` の `reporting.cde`）の一部としてタグ付けされて
  いません。

ツールが守らせる誠実さのルールです。あなた自身の言葉でも守ってください。

- ステータスを決めるのは **直接の** 証拠だけです。「関連している可能性あり（NIST CSF ハブ経由）」の行は
  参考として表示されるだけで、ステータスを変えることはありません。
- **コンプライアンスの割合はありません**。唯一の数値は *技術的なカバー率*、つまり技術的にテスト可能な
  管理策のうち実際にテストされたものの割合です。
- 「準拠している」「認証済み」「証明（attestation）」「SOC 2 報告書」「ASV スキャン」「SoA（適用宣言書）」
  とは決して書かないでください。ギャップビューは整合の目安であり、監査、認証、コンプライアンスの判定では
  ありません。PCI のビューには、ASV スキャンや QSA による評価ではないことも記載されます。
- 管理策のタイトルとルールのテキストは、現時点では英語のデータです。管理策ごとの翻訳タイトルはデータ
  ファイルで予定されています。それまでは、レポートは翻訳された画面要素の横に英語のタイトルを表示します。

## ドメインの成熟度の採点

各ドメインを、シンプルで根拠を説明できる 0〜5 の尺度で採点します（合う場合は Essential Eight の 0〜3 を
使っても構いません）。スコアを再現できるよう、評価基準をレポートに残してください。

| レベル | 意味 |
|---|---|
| 0 | 不在：管理策が存在しません。 |
| 1 | 初期：場当たり的で、一貫性がなく、文書化されていません。 |
| 2 | 発展途上：部分的に導入されていますが、ギャップが残っています。 |
| 3 | 定義済み：環境の大部分で導入され、文書化されています。 |
| 4 | 管理済み：一貫して適用され、測定され、例外が追跡されています。 |
| 5 | 最適化：継続的に改善され、テストされ（例：レッド／パープルチーム）、自動化されています。 |

推奨ドメイン：ID とアクセス、ネットワークとセグメンテーション、脆弱性とパッチの管理、エンドポイントと
デバイス、クラウドと SaaS、外部への露出と DDoS／ボットへの耐性、ログ／検知と対応、バックアップと復旧、
ガバナンスとポリシー。各ドメインのスコアは、その指摘事項（Critical があるとドメインのスコアは低く抑え
られます）と、機能している管理策の肯定的な証拠から導きます。

## 出力

1. **スコアカード**：ドメイン × 現在のレベル × 目標レベルの表に、Essential Eight の 0〜3 の行と CIS IG の
   カバー状況を加えたものです。経営層が四半期ごとに追跡するベンチマークになります。
2. **エンタープライズ水準に達するための主なギャップ**：最も低いドメインを引き上げる、具体的で優先順位の
   付いた対策です。根拠となる指摘事項とフレームワークの管理策に結び付けます。「ID を 2→3 に上げるには、
   X、Y、Z を行う」という形で示します。
3. **あるべき姿**：弱いドメインごとに、目標とする状態を短く示します。チームが次の一歩だけでなく、
   目的地もわかるようにするためです。

## ルール

- カバー範囲について正直に伝えてください。エンゲージメントで実際に評価したドメインだけを採点し、
  それ以外は「未評価」とします。裏付けられないスコアをほのめかさないでください。
- ベンチマークはある時点のスナップショットです。次の評価で公平に比較できるよう、日付と、反映している
  スコープを記録してください。
- 推奨するすべての改善を、管理策と指摘事項に結び付けてください。チームが証拠までたどれない一般的な
  助言は避けます。
- 認証付きの結果（Tier 2、WinRM または SSH のログインで収集）は、バナーからの推測よりも強い証拠と
  みなします。*確認済み（認証付き）* の指摘事項はドメインのスコアを抑えることがあります。*潜在的*
  （バージョンバナー）な一致は、確認されるか否定されるまで「可能性がある」と説明してください。

## Axoltek で実行する

- **GUI：** 成熟度のスコアカードはすべてのレポートに含まれます。評価を実行し（`gui.btn_run`、
  「セキュリティ評価を実行」、help id `run.controls`）、カード `gui.card_deliverables`（「04 · 成果物 &
  エグゼクティブハブ」、help id `deliverables`）を開きます。どのフレームワークのギャップビューを作るか
  選ぶには、同じカードのセクション `wiz.fw_title`（「レポートに含めるフレームワーク」、help id
  `frameworks`）でフレームワークにチェックを入れ、`wiz.fw_save`（「フレームワークの選択を保存」）を
  押してから、レポートを実行するか作り直します。選択は `scope.json` に `reporting.frameworks` として
  保存されます。スコープに署名した後は GUI では変更できません。署名の前にフレームワークを選ぶか、
  コマンドラインで `--frameworks` を指定してください。
- **CLI**（PowerShell で、リポジトリのルートから、`$env:PYTHONPATH = 'tools'` を設定した後に実行）：

  ```powershell
  # Rebuild the report with gap views for chosen frameworks (keys from the table above)
  python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,NIST-CSF-2.0,ASD-Essential-Eight
  # Or the PowerShell wrapper (uses scope.json reporting.frameworks)
  ./tools/build-report.ps1 -EngagementDir ./engagement
  # Facts only, no HTML: writes report/report-model.json
  python -m axoltek.report.cli model ./engagement
  ```

  不明なフレームワークのキーを指定すると、コマンドは終了コード 2 で停止し、そのキーを表示します。
- **結果の保存先：** `report/posture-report.html` と `.md`（スコアカード、Essential Eight の行、
  フレームワークごとのギャップビュー）、`report/report-model.json`（`maturity_scorecard`、
  `gap_views`、`selected_frameworks`）。
- **Tier：** 不要です。採点はエンゲージメントフォルダにすでにあるファイルを読むだけで、対象に接続する
  ことはありません。
- **結果の確認：** `report/report-model.json` を開き、実行でテストしなかったドメインのスコアが null
  （「未評価」）であること、各ギャップビューに「整合の目安であり、認証ではありません」のラベルが付いて
  いること、`selected_frameworks` に指定したものが並んでいることを確認します。
- **既知の制限：** `tools/Compare-Engagement.ps1` はまだ `report/maturity.json` から成熟度を読み
  ますが、現在のレポート作成ツールはこのファイルを書き出しません。修正されるまで、比較における四半期
  ごとの成熟度の行は「n/a」と表示されます。代わりに `report/report-model.json` の成熟度を引用して
  ください。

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
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 成果物 & エグゼクティブハブ |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 成果物（レポート） |
| `wiz.fw_title` | Frameworks in the report | レポートに含めるフレームワーク |
| `help.frameworks.title` | Frameworks in the report | レポートに含めるフレームワーク |
| `wiz.fw_save` | Save framework choice | フレームワークの選択を保存 |
<!-- labels:end -->
