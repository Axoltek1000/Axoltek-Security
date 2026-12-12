<!-- translation: lang=pt source=plugins/security-architecture/skills/host-hardening-benchmark/SKILL.md source-sha256=fd8f0caa4d72 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Benchmark de reforço (hardening) de hosts

> Tradução para português de `SKILL.md` (skill `host-hardening-benchmark`). A versão em inglês é a de referência. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês.

Estar atualizado e com suporte não é o mesmo que estar reforçado. Um host com todas as atualizações ainda pode vir com padrões inseguros: serviços desnecessários, protocolos fracos, direitos amplos de administrador local, registro de logs insuficiente. Esta skill mede a configuração em relação a benchmarks reconhecidos e transforma a diferença em achados pontuados, complementando `patch-and-eol-review` (que cobre a atualidade das versões, não as configurações).

**Pré-requisitos:** o escopo foi aprovado, os hosts-alvo e as linhas de base estão em `engagement/scope.md`, há acesso com credenciais ou configuração exportada disponível, e você trabalha sob `safety-ruleset`. Pontuar uma configuração que a organização já exportou e reavaliar evidências já coletadas é Nível 1. Iniciar sessão nos hosts para ler as suas configurações (a coleta com credenciais via WinRM/SSH do Axoltek) é **Nível 2**: exige o registro de autorização por escrito e uma execução de Nível 2 aprovada (consulte `credentialed-host-collection`). Qualquer coisa que altere uma configuração está fora do escopo desta skill.

## Pontuar em relação a um benchmark

1. **Escolha a linha de base de referência por plataforma.** CIS Benchmarks ou DISA STIGs para o sistema operacional/função; a imagem padrão (gold image) da própria organização, quando existir. Registre o benchmark, a versão e o perfil (por exemplo, CIS Level 1 ou Level 2) usados na pontuação.
2. **Execute a avaliação em modo somente leitura.** Ferramentas (executadas pela equipe, ilustrativas): CIS-CAT (Lite gratuito / Pro com assinatura), Lynis para Unix/Linux, OpenSCAP com conteúdo SCAP e o Microsoft Security Compliance Toolkit + Policy Analyzer para comparar as GPOs do Windows com as linhas de base da Microsoft.
3. **Relate uma pontuação de benchmark, e não apenas uma lista de aprovado/reprovado.** Porcentagem de conformidade por classe de host, com os controles reprovados agrupados pela causa raiz.

## Procurar as configurações fracas mais comuns

- Serviços desnecessários e protocolos legados ativados (SMBv1, TLS 1.0/1.1, LLMNR/NBT-NS).
- Direitos de administrador local excessivos ou sem gestão; sem gestão das senhas de administrador local no estilo LAPS.
- Política de logs/auditoria fraca ou ausente; sem registro de linha de comando/PowerShell.
- Bloqueio de tela e tempo de inatividade não aplicados; Secure Boot / inicialização medida desativados.
- Lacunas de reforço de aplicações e do sistema operacional: hosts de scripts sem restrição e macros do Office não bloqueadas ou não restritas a fontes confiáveis/assinadas.

## Registrar os achados

Escreva cada um em `engagement/findings/` no esquema de `risk-scoring`: o quê, onde (contagens mascaradas por classe de host), evidência (ID do controle do benchmark + valor medido), impacto no negócio, remediação (a mudança de configuração específica ou a linha de base a aplicar) e referências de frameworks (corresponde aos CIS Benchmarks e ao CIS Control 4 "Secure Configuration", DISA STIGs, ASD Essential Eight "User Application Hardening" / "Configure Microsoft Office Macro Settings" / reforço do sistema operacional, reforço de sistemas do NZISM, NIST CSF Protect). Envie as pontuações de conformidade para `maturity-benchmark`; pontue via `risk-scoring`.

## Salvaguardas

- Esta skill avalia apenas a configuração; não aplica, não reverte nem testa o efeito de nenhuma configuração. Avaliar evidências coletadas é Nível 1; coletá-las iniciando sessão nos hosts é Nível 2. A remediação passa pelo processo de mudanças da organização, sobre a sua própria linha de base.
- Prefira leituras locais com credenciais a inferências remotas; anote quando não foi possível confirmar uma configuração, em vez de adivinhar.
- A saída do benchmark identifica hosts fracos específicos: trate-a conforme `safety-ruleset` e registre cada varredura em `activity-log.md`.

## Execute com o Axoltek

O Axoltek inclui as suas próprias regras de reforço somente leitura (21 para Windows, 16 para Linux, com redação própria do Axoltek) em `data/hardening/windows.json` e `data/hardening/linux.json`. Elas são avaliadas sobre as configurações que os coletores com credenciais leem. As referências a benchmarks nas regras (`refs`) são apenas identificadores e vêm sem verificação: os achados as mostram como "(unverified cross-reference)" até que alguém as confira com uma cópia licenciada do benchmark. Não apresente o resultado como uma pontuação do CIS-CAT nem como um resultado de benchmark certificado.

**Caminho na GUI.** Abra a GUI (`easy-gui.bat` no Windows, `./easy-gui.sh` no Linux/macOS).

1. **02 · Nível de Execução & Governança** (`gui.card_tier`, id de ajuda `tier`): escolha o Nível 2. Iniciar sessão em hosts é uma ação de Nível 2.
2. **Olhar dentro dos seus computadores (verificações com credenciais)** (`wiz.cw_title`, id de ajuda `cred.wizard`): siga os cinco passos. O passo 1 registra a permissão por escrito (`cred.permission`, `cred.authrecord`). O passo 2 define a profundidade no Windows (`cred.windows_depth`) e o login no Linux (`cred.linux`). O passo 3 pede ao usuário que confirme a impressão digital da identidade de cada servidor Linux (`cred.hostkeys`). O passo 4 é a lista de permissões de sudo, opcional e desativada por padrão (`cred.sudo`). O passo 5 revisa a execução (`cred.review`).
3. Clique em **Executar Avaliação de Segurança** (`gui.btn_run`, id de ajuda `run.controls`).
4. Leia o resultado por computador em **Resultados com credenciais** (`wiz.cw_res_title`, id de ajuda `cred.results`). **Verificar novamente com os dados de vulnerabilidade mais recentes** (`wiz.cw_rematch_btn`) executa de novo as regras de reforço offline, sem novo login.

Os dados de login são digitados apenas nos campos da GUI. Nunca peça ao usuário que digite ou cole uma senha, chave ou frase-senha no chat. No Linux, o login por chave é o preferido e não existe nenhuma opção de senha.

**CLI.** Execute a partir da raiz do repositório. Antes dos comandos `python -m axoltek...`, defina `$env:PYTHONPATH='tools'` no PowerShell ou `PYTHONPATH=tools` no bash.

| Tarefa | Comando |
|---|---|
| Coletar configurações durante uma execução de Nível 2 | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 2 -AdminName "<approver name>"` (uma execução de Nível 2 ativa os coletores com credenciais; os dados de login vêm de variáveis de ambiente que o operador define no seu próprio terminal, nunca do chat nem da linha de comando) |
| Reavaliar as regras offline (sem contato com o alvo) | `python -m axoltek.patch.hardening_rules <eng>` |
| Usar outra pasta de regras | `python -m axoltek.patch.hardening_rules <eng> --rules-dir <folder>` |
| Verificar apenas os arquivos de regras | `python -m axoltek.patch.hardening_rules --validate-only` |
| Nova correspondência offline de tudo (vulnerabilidades, fim de vida, reforço); a forma do runner também gera o relatório de novo | `./tools/runner/run-engagement.ps1 -EngagementDir <eng> -ScopePath <eng>/scope.json -RematchOnly` ou `python -m axoltek.intel.host_vuln_match <eng> --rematch` |
| Gerar o relatório | `python -m axoltek.report.cli render <eng>` |

**Onde ficam os resultados.** Configurações coletadas: `<eng>/assets/host-config.json`. Cada comando remoto que o coletor executou: `<eng>/evidence/credentialed/<run_id>/commands.jsonl`. Um achado agrupado por regra reprovada: `<eng>/findings/f-harden-NN-*.md` (`F-HARDEN-NN`, `confidence: confirmed (credentialed)`). Um resultado por regra, incluindo as aprovadas: `<eng>/evidence/check-results.jsonl`. O relatório os mostra na frente de trabalho de endpoints em `<eng>/report/`.

**Nível.** A coleta é Nível 2 (autorização por escrito, execução aprovada, aprovação da chave do host no Linux, sudo apenas com a dupla adesão). A avaliação das regras é Nível 1 e offline.

**Como verificar.** O comando mostra `hardening: N finding(s)`. Abra `evidence/check-results.jsonl` e confirme que cada regra tem um resultado. Uma regra mostra `not_evaluated` quando não foi possível ler a configuração: informe isso como "não verificado", nunca como aprovado. Se um host não aparece em `host-config.json`, o login nele falhou; o motivo está em **Resultados com credenciais**.

---

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela a seguir. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nível de Execução & Governança |
| `help.tier.title` | 02 · Execution Tier | 02 · Nível de Execução |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Olhar dentro dos seus computadores (verificações com credenciais) |
| `help.cred.wizard.title` | Look inside your computers | Olhar dentro dos seus computadores |
| `gui.btn_run` | Run Security Assessment | Executar Avaliação de Segurança |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Executar, Parada de Emergência e Começar do Zero |
| `wiz.cw_res_title` | Credentialed results | Resultados com credenciais |
| `help.cred.results.title` | Credentialed results | Resultados com credenciais |
| `wiz.cw_rematch_btn` | Re-check with latest vulnerability data | Verificar novamente com os dados de vulnerabilidade mais recentes |
<!-- labels:end -->
