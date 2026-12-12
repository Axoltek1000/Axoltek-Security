<!-- translation: lang=pt source=plugins/cloud-assessment/skills/email-and-domain-security/SKILL.md source-sha256=37324d2552a8 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Segurança de e-mail e de domínios

> Tradução automática para português; revisão nativa pendente. A versão de referência é o `SKILL.md` em inglês. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês. O texto exato de cada rótulo da GUI citado aqui está na tabela "Rótulos da GUI" no final deste arquivo.

Os atacantes se fazem passar por órgãos públicos para aplicar golpes de phishing no público e em outros departamentos, por isso um domínio que qualquer pessoa consegue falsificar é um risco direto para os cidadãos e os parceiros. Esta skill avalia a postura de autenticação de e-mail e de higiene de domínios da própria organização usando consultas de DNS e de registros verificáveis externamente — nenhum e-mail é enviado e nada é falsificado.

**Pré-requisitos:** escopo aprovado, domínios e serviços de envio de e-mail no escopo listados em `engagement/scope.md` e trabalho sob o `safety-ruleset`. Ler registros DNS públicos e analisar as políticas publicadas (SPF, DKIM, DMARC, MTA-STS, TLS-RPT, DNSSEC, BIMI) não é intrusivo e é Nível 1 (somente leitura, autônomo). Enviar e-mails de teste, falsificar remetentes ou qualquer teste do tipo phishing contra terceiros ou funcionários é, no mínimo, Nível 2 e fica fora do escopo desta skill — coordene separadamente. Nunca falsifique nem teste domínios que não são seus (proibido em todos os níveis).

## Avaliar a autenticação de e-mail (SPF, DKIM, DMARC)

- **SPF.** Presente, sintaticamente válido e terminando em falha rígida/suave — nunca `+all`. Verifique se o registro não ultrapassa o limite de 10 consultas DNS e se todos os remetentes legítimos estão incluídos.
- **DKIM.** Assinatura configurada para cada serviço de envio, com tamanho de chave adequado (RSA de 2048 bits é preferível a 1024) e chaves trocadas periodicamente em vez de antigas.
- **DMARC.** O núcleo da proteção contra falsificação. Avalie a política com honestidade e incentive a evolução: `p=none` é apenas monitoramento, e o objetivo é a aplicação com `p=quarantine` e depois `p=reject`. Confirme se os relatórios agregados e forenses `rua`/`ruf` estão configurados e são acompanhados, e se o alinhamento SPF/DKIM se mantém.

## Avaliar o transporte e a higiene do domínio

- **MTA-STS + TLS-RPT.** Política MTA-STS presente e em modo de aplicação para exigir TLS no e-mail recebido, com TLS-RPT para que as falhas de entrega sejam relatadas.
- **DNSSEC.** Zonas assinadas para que a resolução não possa ser adulterada facilmente; verifique se a cadeia de confiança é validada.
- **BIMI (opcional).** Quando houver indicadores de marca, confirme que eles dependem de um domínio com DMARC aplicado — BIMI sem aplicação não tem valor.
- **Atenção a domínios parecidos / typosquatting.** Anote se a organização monitora domínios parecidos e homóglifos registrados que poderiam se passar por ela. Apenas observação passiva — não sonde nem interaja com domínios de terceiros.

## Ferramentas

Executadas pela equipe, exemplos e não intrusivas: `dig` / `nslookup` para consultar registros, templates DNS e de e-mail do `nuclei` para verificações de postura repetíveis e analisadores públicos de DMARC/SPF/MX. Registre a ferramenta e a versão. Elas leem registros publicados; não enviam e-mails, não falsificam remetentes nem testam terceiros.

## Registrar os achados

Escreva cada um em `engagement/findings/` no esquema do `risk-scoring`: o quê, onde (domínio mascarado), evidência (o registro DNS publicado ou a saída do analisador, nunca a saída de e-mails enviados), impacto no negócio (é possível se passar pela organização para aplicar phishing em cidadãos ou funcionários), correção (por exemplo, restringir o SPF, adicionar DKIM, levar o DMARC até reject) e referências de frameworks — NZISM (e-mail); NZ PSR; CIS Control 9 (Email and Web Browser Protections); NIST CSF 2.0 Protect. Elimine duplicados pela causa raiz e marque os itens não verificados como `candidate` (plausível).

## Salvaguardas

- Não intrusivo por padrão: leia apenas registros e DNS públicos. Nesta skill não se enviam e-mails de teste, não se falsificam remetentes e não há testes do tipo phishing contra funcionários ou terceiros.
- Nunca sonde, registre ou interaja com domínios parecidos/de terceiros — apenas anote que existem. Não envie dados para nenhum endpoint descoberto.
- Registre as consultas feitas em `activity-log.md` e trate qualquer informação sensível conforme o `safety-ruleset` (mascare, nunca cole).
- Complementa `external-exposure-and-ddos-resilience` (que também trata da postura de e-mail no perímetro); pontue com `risk-scoring`, compare com `maturity-benchmark` e informe ao `engagement-orchestrator`.

## Execute com o Axoltek

O Axoltek executa a parte de DNS desta skill automaticamente em cada avaliação, no **Nível 1** (consultas somente leitura ao DNS público; nenhum e-mail é enviado e nada é falsificado).

**O que é verificado.** Para cada domínio em `inScopeDomains` no `scope.json`: MX, SPF (analisado por partes, segue `redirect=`, sinaliza `+all`, `?all`, neutro e registros múltiplos), DMARC (política, `pct` abaixo de 100 como aplicação parcial, política de subdomínios `sp=`), DKIM em uma lista fixa de seletores comuns (`selector1`, `selector2`, `s1`, `s2`, `google`, `default`, `k1`, `mail`, `mandrill`, `smtp`, `dkim`), o registro TXT do MTA-STS e o DNSSEC (DNSKEY na zona **e** um registro DS no nível superior).

**Não automatizado (faça manualmente, como acima).** TLS-RPT, o arquivo de política MTA-STS via HTTPS, BIMI, o tamanho das chaves DKIM, DKIM em seletores personalizados, STARTTLS do SMTP e comportamento de relay aberto, e a atenção a domínios parecidos. "DKIM não detectado" pode significar simplesmente que o domínio usa um seletor fora da lista: confirme com o administrador de e-mail antes de informá-lo como ausente.

**Caminho na GUI.** Abra a GUI (`easy-gui.bat` no Windows, `./easy-gui.sh` no Linux/macOS).

1. Em **01 · Escopo & Engajamento** (`gui.card_scope`, id de ajuda `scope`), escolha o engajamento. Os seus domínios vêm de `inScopeDomains` no `scope.json` (definidos por um perfil de escopo predefinido ou editando o arquivo). O resumo da execução os lista como **Domínios Públicos (E-mail/DNS)** (`js.kv_domains`).
2. Pressione **Executar Avaliação de Segurança** (`gui.btn_run`). A verificação de e-mail é executada na fase "Expanded Posture Discovery".
3. Opcional, Nível 2: em **02 · Nível de Execução & Governança** (`gui.card_tier`, id de ajuda `tier`; ajuda sobre aprovação de tarefas: id de ajuda `tier.tasks`), aprove a tarefa `T2-EMAIL-SPOOFCHECK-01`. Ela verifica novamente a aplicação de DMARC e SPF a partir da mesma evidência DNS e registra um resultado de validação. **Não** envia e-mails e **não** testa STARTTLS nem relay aberto; o seu resumo diz isso.
4. Leia os resultados em **04 · Entregáveis & Central Executiva** (`gui.card_deliverables`, id de ajuda `deliverables`). Relacione-os com **Frameworks no relatório** (`wiz.fw_title`, id de ajuda `frameworks`).

**CLI.** Execute a partir da pasta `tools`.

| Tarefa | Comando |
|---|---|
| Execução guiada completa (inclui a verificação de e-mail) | `./easy-run.ps1 -Tier 1` |
| Apenas a descoberta ampliada (e-mail e os outros módulos de postura no escopo) | `./Invoke-ExpandedDiscovery.ps1 -ScopePath <engagement>/scope.json -EngagementDir <engagement>` |
| Validação DMARC/SPF de Nível 2 | `./easy-run.ps1 -Tier 2 -NonInteractive -AdminName "<approver>" -ApproveTasks "T2-EMAIL-SPOOFCHECK-01"` |
| Gerar novamente o relatório | `./build-report.ps1 -EngagementDir <engagement>` |

**Onde ficam os resultados** (dentro da pasta do engajamento):

- `assets/email-domain-posture.json`: um registro por domínio avaliado.
- `assets/email-domain-unassessed.json`: domínios cuja consulta de SPF ou DMARC **falhou**. Esses domínios estão "não avaliados", nunca aprovados, e o relatório os lista como uma lacuna de cobertura.
- `findings/F-NNNN.md`: achados como DMARC ausente ou apenas em monitoramento e SPF permissivo, escritos por `ConvertTo-Findings.ps1`.
- `assets/tier23-validation-results.json`: o resultado de `T2-EMAIL-SPOOFCHECK-01`, se tiver sido executado.
- `report/posture-report.html`: o relatório gerado.

**Como verificar.** Abra `assets/email-domain-posture.json` e compare o `spfRecord` e o `dmarcRecord` de um domínio com um `nslookup -type=TXT _dmarc.<domain>` manual. Consulte `assets/email-domain-unassessed.json` antes de dizer que um domínio está bem. As consultas usam o `Resolve-DnsName` do Windows; no Linux ou no macOS, espere que os domínios acabem no arquivo "unassessed" e faça as verificações manualmente com `dig`.

---

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela abaixo. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

## Rótulos da GUI

A tabela a seguir mostra os rótulos exatos que a interface do Axoltek exibe em português.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Escopo & Engajamento |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Escopo & Engajamento |
| `js.kv_domains` | Public Domains (Email/DNS) | Domínios Públicos (E-mail/DNS) |
| `gui.btn_run` | Run Security Assessment | Executar Avaliação de Segurança |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nível de Execução & Governança |
| `help.tier.title` | 02 · Execution Tier | 02 · Nível de Execução |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Aprovação de tarefas de Nível 2 / Nível 3 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregáveis (relatórios) |
| `wiz.fw_title` | Frameworks in the report | Frameworks no relatório |
| `help.frameworks.title` | Frameworks in the report | Frameworks no relatório |
<!-- labels:end -->
