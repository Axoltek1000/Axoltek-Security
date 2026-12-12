<!-- translation: lang=pt source=plugins/network-assessment/skills/remote-patch-and-rollout-rings/SKILL.md source-sha256=769266c94f31 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Atualização remota e anéis de implantação

> Tradução automática para português; revisão nativa pendente. A versão de referência é o `SKILL.md` em inglês. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês. O texto exato de cada rótulo da GUI citado aqui está na tabela "Rótulos da GUI" no final deste arquivo.

Saber o que falta é metade do trabalho. A outra metade é aplicar as atualizações sem parar o negócio: primeiro um grupo pequeno, esperar, verificar e depois alargar, dentro de janelas de manutenção acordadas e com um caminho de volta. Esta skill monta esse plano. Nunca o executa.

**Pré-requisitos:** escopo aprovado, achados de atualizações existentes (de `patch-and-eol-review`, `vulnerability-scanning` ou `credentialed-host-collection`) e trabalho sob o `safety-ruleset`. O planejamento é Nível 1. Qualquer alteração em um sistema é Nível 2 (Nível 3 para ativos que nunca devem ser tocados automaticamente) e passa pelo caminho de aprovação humana.

## Medir

1. **Este computador:** nível de atualização do sistema operacional local, dias desde a última atualização, atualizações pendentes.
2. **Outros hosts Windows:** a coleta WinRM com credenciais lê o build, o último hotfix e as atualizações do Windows pendentes (o Windows Update é apenas *consultado*, nunca instala nada). Nível 2; consulte `credentialed-host-collection`. Os hosts Linux informam as versões dos pacotes da mesma forma via SSH.

## Priorizar com a via rápida do KEV

- Os CVE explorados conhecidos (CISA KEV) em ativos no escopo tornam-se itens de emergência com um prazo de SLA: 24 horas se houver uso conhecido por ransomware, 48 horas se estiver exposto à internet, 7 dias se for interno (aplica-se o mais curto; o proprietário pode alterá-los). O prazo começa quando o item é visto pela primeira vez e mantém-se entre execuções.
- Uma prova de conceito pública nunca aumenta a prioridade por si só.
- Os ativos que nunca devem ser tocados automaticamente (controladores de domínio, servidores de backup, hipervisores, OT) são sinalizados em cada item.

## Planejar a implantação

- **Anéis.** Os anéis padrão são `pilot` (24 h de observação, nenhuma falha permitida), `broad` (48 h de observação, 95% de sucesso) e `prod`. Um ativo entra em um anel por escolha explícita, por tag, pela classe de ativo ou, na falta disso, no último anel.
- **Janelas de manutenção.** Cada anel tem uma janela (por padrão, todos os dias às 02:00 UTC durante 3 horas). Um fuso horário ausente ou desconhecido conta como janela fechada.
- **Decisão por item.**
  - `auto_eligible` apenas quando **todas** estas condições se verificam: KEV ou crítico, a classe do ativo está na lista de permissões do operador (vazia por padrão, por isso nada é elegível para automação até que alguém indique classes de baixo risco), a janela está aberta e o ativo não é do tipo "nunca tocar automaticamente". Mesmo assim, só é executado através do runner de Nível 2 com uma aprovação de política assinada, nunca por decisão de uma IA.
  - `approval_required`: todo o resto; uma pessoa nomeada aprova no Nível 2, ou no Nível 3 com um ticket de mudança e uma segunda assinatura para os ativos que nunca devem ser tocados automaticamente.
  - `blocked`: o comando do catálogo escolhido não pode ser usado com segurança (o catálogo não está assinado ou foi alterado, um parâmetro é inválido ou a etapa de reversão não pode ser preparada); o motivo é listado. Os itens sem comando de catálogo recebem, em vez disso, orientações escritas baseadas nos avisos do fabricante.
- **Cada etapa é escrita antecipadamente.** Snapshot ou ponto de restauração, verificação prévia, simulação, comando, verificação posterior e reversão vêm do catálogo de correções assinado. Uma verificação posterior que falha significa reverter; um anel só é promovido depois do seu tempo de observação e da sua taxa de sucesso.

## Registrar os achados e entregar

As lacunas de atualização continuam a ser achados no formato do `risk-scoring`. O plano de implantação é um anexo que o processo de mudanças do proprietário usa: indique o anel, a janela e o aprovador de cada item e diga claramente que nada foi instalado. Passe as alterações aprovadas para `remediation-plans-and-change-tickets`; relacione-as com o Essential Eight "Patch Applications" e "Patch Operating Systems" e com o CIS Control 7.

## Salvaguardas

- O planejamento nunca altera um sistema. Instalar, reiniciar ou reverter é Nível 2, com uma aprovação nomeada vinculada ao comando exato; os ativos que nunca devem ser tocados automaticamente exigem Nível 3.
- As aprovações expiram (24 horas; 4 horas no Nível 3) e deixam de valer se o comando ou o catálogo mudarem depois da aprovação.
- Um catálogo não assinado ou alterado continua a dar orientações escritas, mas todos os caminhos de execução recusam.

## Execute com o Axoltek

**Caminho na GUI.** Abra a GUI (`easy-gui.bat` no Windows, `./easy-gui.sh` no Linux/macOS).

- **Status de Correções e Atualizações** (chave de rótulo `gui.patch_title`, id de ajuda `patch`): **Verificar meu status de atualizações agora** (`gui.patch_check`) para este computador.
- **Olhar dentro dos seus computadores (verificações com credenciais)** (`wiz.cw_title`, id de ajuda `cred.wizard`) para os outros hosts (Nível 2).
- **04 · Entregáveis & Central Executiva** (`gui.card_deliverables`, id de ajuda `deliverables`): **Plano de Correção (Níveis 1 e 2)** (`gui.deliv_remediation`) mostra as etapas de correção.
- **Ainda não há botão na GUI para o plano de anéis.** O servidor da GUI tem um endpoint somente leitura para ele, mas nenhum cartão o usa; use a CLI abaixo.

**CLI.** Execute a partir da raiz do repositório; os módulos `python -m` são executados a partir da pasta `tools`.

| Tarefa | Comando |
|---|---|
| Postura de atualizações deste computador | `python -m axoltek.patch.os_patch --engagement ../engagement` |
| Hosts Windows via WinRM (Nível 2, login pelo caminho de execução da GUI) | `python -m axoltek.patch.remote_patch ../engagement --tier 2` |
| Atualizar o CISA KEV e outras informações de ameaças | `./tools/Update-Utilities.ps1 -UpdateThreatIntel` |
| Itens de emergência do KEV com prazos de SLA (offline) | `python -m axoltek.intel.kev_fastlane ../engagement` (adicione `--delta-only` para as entradas do KEV adicionadas recentemente) |
| Pré-visualizar o plano de anéis (mostra JSON, não escreve arquivo de plano) | `python -c "import json; from axoltek.patch.rings import plan_from_engagement; from axoltek.remediation.catalogue import load_catalogue; e='../engagement'; print(json.dumps(plan_from_engagement(e, catalogue=load_catalogue(engagement_dir=e), write=False), indent=2))"` |
| Listar os comandos de correção assinados | `python -m axoltek.remediation list` |
| Verificar a assinatura do catálogo | `python -m axoltek.remediation verify --engagement ../engagement` |

Para alterar os anéis, as janelas ou a lista de permissões de atualização automática, escreva `patch/rings.json` na pasta do engajamento, por exemplo `{"windows": [{"name": "default", "timezone": "Pacific/Auckland", "days": ["sat"], "start": "22:00", "duration_minutes": 240}], "auto_patch": {"allowed_asset_classes": []}}`. Um arquivo mal formado faz voltar aos valores padrão seguros, e o plano diz isso.

**Onde ficam os resultados (pasta do engajamento).**

- `assets/patch-posture.json`, `assets/remote-patch-results.json`, `findings/F-PATCH-*.md`, `findings/f-patch-remote-*.md`.
- `intel/kev-emergency.json` (itens de emergência e prazos de SLA) e `intel/kev-version-checks.json`.
- `patch/rings.json` (as suas configurações), `patch/remediation-map.json` (opcional: que comando do catálogo corrige que CVE, escolhido por uma pessoa), `patch/rollout-plan.json` (apenas quando um plano é salvo) e `patch/rings-audit.jsonl` (log encadeado por hash). Observação: uma pré-visualização também acrescenta uma linha `plan_generated` a este log.
- `approvals.json`: aprovações de Nível 2 e Nível 3.

**Nível.** Medir este computador, a via rápida do KEV e o planejamento são Nível 1. A coleta com credenciais é Nível 2. Executar qualquer atualização, reinício ou reversão é Nível 2 com uma aprovação nomeada, e Nível 3 para os ativos que nunca devem ser tocados automaticamente. Nunca peça ao usuário para digitar uma senha no chat.

**Como verificar.** O plano começa com um aviso `REVIEW-BEFORE-RUN` e um resumo (`auto_eligible`, `approval_required`, `blocked`, `never_auto_touch`). Verifique se cada ativo do tipo "nunca tocar automaticamente" mostra `required_tier: 3`, se `catalogue_signed` é verdadeiro antes de alguém aprovar uma alteração e se `patch/rings-audit.jsonl` registra cada plano.

---

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela abaixo. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

## Rótulos da GUI

A tabela a seguir mostra os rótulos exatos que a interface do Axoltek exibe em português.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.patch_title` | Patch & Update Status | Status de Correções e Atualizações |
| `help.patch.title` | Patch & Update Status | Status de Correções e Atualizações |
| `gui.patch_check` | Check my patch status now | Verificar meu status de atualizações agora |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Olhar dentro dos seus computadores (verificações com credenciais) |
| `help.cred.wizard.title` | Look inside your computers | Olhar dentro dos seus computadores |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregáveis (relatórios) |
| `gui.deliv_remediation` | Remediation Plan (Tier 1 & 2) | Plano de Correção (Níveis 1 e 2) |
<!-- labels:end -->
