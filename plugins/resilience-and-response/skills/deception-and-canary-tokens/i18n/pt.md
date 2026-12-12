<!-- translation: lang=pt source=plugins/resilience-and-response/skills/deception-and-canary-tokens/SKILL.md source-sha256=ab34fa08c965 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Iscas e tokens canário

> Tradução para português de `SKILL.md` (skill `deception-and-canary-tokens`). A versão em inglês é a de referência. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês.

Uma isca que nenhum usuário legítimo usa é um dos alarmes mais baratos e confiáveis que existem: se ela for tocada, algo está errado. As iscas também são fáceis de esquecer, e uma conta falsa de administrador esquecida é um risco real. Esta skill mantém cada isca sob controle rigoroso: planejada com um responsável, aprovada, com o alerta verificado e removida no prazo, com prova.

**Pré-requisitos:** o escopo foi aprovado, os locais das iscas estão indicados em `engagement/scope.md`, e você trabalha sob `safety-ruleset`. Planejar, ler o registro e verificar as expirações são Nível 1 (apenas arquivos). Implantar uma isca em um diretório, conta de nuvem, base de dados ou compartilhamento de arquivos reais altera o ambiente; por isso, é Nível 3: `scope.tier3Governance` ativado e uma aprovação com dupla assinatura (duas pessoas identificadas e diferentes) para a tarefa.

## Tipos de token

| Tipo | O que é | Alerta que você deve ver |
|---|---|---|
| `canary_cloud_key` | uma chave de acesso com um limite que nega tudo (AWS ou Azure) | qualquer uso da chave nos logs do CloudTrail / de login |
| `honey_spn` | uma conta de serviço com um SPN que ninguém usa | uma solicitação de ticket Kerberos para ela (evento 4769) |
| `decoy_tier0_account` | uma conta falsa com aparência privilegiada, à qual todo tipo de logon é negado | qualquer consulta ou tentativa de logon |
| `canary_file` | um arquivo tentador, só com um marcador dentro | um evento de auditoria de leitura (4663 no Windows) |
| `canary_db_row` | um registro falso em uma tabela real | qualquer consulta que o retorne |
| `decoy_url` | um caminho para o qual nenhum link aponta | qualquer requisição a ele |

Os parâmetros são verificados com padrões rígidos antes de entrarem em um plano; assim, um valor hostil não consegue introduzir comandos extras. Locais em hospedagem pública (repositórios públicos, sites de paste, índices de pacotes) são recusados.

## Ciclo de vida

1. **Planejar:** tipo, parâmetros, responsável, aprovador, rota do alerta, tempo de vida (por padrão 90 dias, limite rígido de 180 dias). O Axoltek grava um plano com os passos de implantação, monitoramento, verificação, desativação e verificação da desativação, para revisão por uma pessoa.
2. **Implantar (Nível 3):** uma pessoa executa os passos de implantação e depois os registra. O registro é recusado sem a governança de Nível 3 e uma aprovação válida com dupla assinatura.
3. **Verificar:** acione a isca com segurança, como o plano descreve, e registre o alerta como evidência. Uma isca que não gerou alerta é um achado sobre a detecção, não um sucesso.
4. **Varredura:** tudo o que passou da expiração é marcado como `expired`, com avisos bem visíveis. A expiração nunca pode ser prorrogada no próprio registro; iscas expiradas não podem ser implantadas nem verificadas de novo.
5. **Desativar:** uma pessoa executa os passos de desativação e depois confirma, com evidência, que o objeto já não existe.

Os segredos (material das chaves canário, senhas dos honey SPNs) são criados na própria máquina do operador quando ele executa o plano e nunca são gravados no plano nem no registro. Nunca peça ao usuário que os cole no chat.

## Registrar os achados

Registre em `engagement/findings/` (esquema de `risk-scoring`): iscas que não geraram alerta (lacuna de detecção), iscas vencidas que continuam presentes e iscas sem responsável. Referências de frameworks: técnicas de iscas do MITRE D3FEND, NIST CSF 2.0 DE.CM, CIS Control 13. Um alerta que você viu disparar é confirmado; "o SIEM deve detectar" é `candidate`.

## Salvaguardas

- Nunca implante uma isca sem a aprovação de Nível 3, nem em um local que o escopo não cubra. Nunca use a conta de uma pessoa real como isca.
- Cada isca tem uma expiração, um responsável e um passo de desativação. Faça a varredura em cada ponto de controle.
- As iscas não devem conceder acesso real. Uma chave canário recebe um limite que nega tudo; a uma conta-isca é negado todo tipo de logon pela política de grupo do Tier 0.
- A resposta automática quando uma isca é tocada fica desativada, a menos que uma pessoa identificada a tenha ativado (consulte `alerting-and-approved-auto-response`).
- Combine com `detection-and-logging-coverage` (o alerta chega a uma pessoa?) e `incident-response-readiness`.

## Execute com o Axoltek

**Caminho na GUI.** Abra a GUI (`easy-gui.bat` no Windows, `./easy-gui.sh` no Linux/macOS).

- As tarefas canário de Nível 3 (por exemplo, os canários de identidade, nuvem, base de dados e web) são escolhidas em **02 · Nível de Execução & Governança** (`gui.card_tier`, id de ajuda `tier.tier3`), que pede a aprovação das duas pessoas. Quando uma dessas tarefas é executada, o Axoltek apenas planeja o honeytoken correspondente; nunca o implanta.
- O painel **LAN Tripwire (armadilha de rede)** (`dev28.trip_title`, id de ajuda `rf.tripwire`) no cartão **Ferramentas de Wi-Fi, rede e rádio** (`dev28.card_title`, id de ajuda `rf.v28`) ativa portas-isca no dispositivo portátil Axoltek pareado. Ele apenas escuta e registra quem se conecta.
- **Resposta automática quando uma isca é tocada** é mostrada em modo somente leitura no painel **Alertas e aprovações** (`dev28.alert_title`, id de ajuda `rf.alerting`).

Ainda não há um cartão para o registro; use a CLI.

**CLI.** Execute a partir da pasta `tools`. Observe que `--engagement` vem **antes** do comando:

| Tarefa | Comando |
|---|---|
| Planejar um token | `python -m axoltek.deception --engagement ../engagement plan --type canary_file --params "{\"os\": \"linux\", \"path\": \"/srv/finance/old-credentials.txt\"}" --owner "<owner full name>" --approver "<approver full name>" --alert-route "siem:soc" --days 60` |
| Registrar que uma pessoa o implantou (Nível 3) | `python -m axoltek.deception --engagement ../engagement deployed --id DC-XXXXXXXX --by "<name>" --task T3-IAM-CANARY-01` |
| Registrar que o alerta disparou | `python -m axoltek.deception --engagement ../engagement verify --id DC-XXXXXXXX --evidence alert-evidence.json --by "<name>"` |
| Encontrar tokens expirados | `python -m axoltek.deception --engagement ../engagement sweep` |
| Iniciar a desativação e depois confirmar que ele não existe mais | `... retire --id DC-XXXXXXXX --by "<name>"` e depois `... confirm-retired --id DC-XXXXXXXX --evidence gone-evidence.json --by "<name>"` |
| Mostrar o registro | `python -m axoltek.deception --engagement ../engagement status` |
| Resumir o token por trás de uma tarefa de Nível 3 | `python -m axoltek.deception --engagement ../engagement task-hook --task T3-CLOUD-CANARY-01` |

Tipos: `canary_cloud_key`, `honey_spn`, `decoy_tier0_account`, `canary_file`, `canary_db_row`, `decoy_url`. Em `--params`, os caminhos do Windows precisam de barras invertidas duplicadas dentro do JSON. Os arquivos de evidência são pequenos objetos JSON escritos por você (o que fez, quando, o que viu). O código de saída 3 significa que um passo do ciclo de vida foi recusado; o motivo está na saída.

**Onde ficam os resultados.** `engagement/deception/deception-register.json` (cada token e o seu histórico), `engagement/deception/plans/<id>.md` e `.json` (os passos revisados) e `engagement/deception/engagement-canary.json` (o valor canário do próprio trabalho).

**Nível.** Nível 1 para planejar, varrer e ler. Nível 3, com uma aprovação com dupla assinatura, para implantar.

**Como verificar.** `status` mostra cada token como `planned`, `deployed`, `verified`, `verification_failed`, `expired`, `retire_pending` ou `retired`. No fim do trabalho, cada token deve estar `retired`, e `sweep` não deve informar nenhum aviso.

---

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela a seguir. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nível de Execução & Governança |
| `help.tier.tier3.title` | Tier 3 dual approval | Aprovação dupla de Nível 3 |
| `dev28.trip_title` | LAN Tripwire (network canary) | LAN Tripwire (armadilha de rede) |
| `help.rf.tripwire.title` | Network tripwire | Armadilha de rede |
| `dev28.card_title` | Wi-Fi, network & radio tools | Ferramentas de Wi-Fi, rede e rádio |
| `help.rf.v28.title` | Wi-Fi, network and radio tools | Ferramentas de Wi-Fi, rede e rádio |
| `dev28.alert_title` | Alerts and approvals | Alertas e aprovações |
| `help.rf.alerting.title` | Alerts and approvals | Alertas e aprovações |
<!-- labels:end -->
