<!-- translation: lang=pt source=plugins/resilience-and-response/skills/backup-and-ransomware-resilience/SKILL.md source-sha256=65c4762fe0c4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Backups e resiliência a ransomware

> Tradução para português de `SKILL.md` (skill `backup-and-ransomware-resilience`). A versão em inglês é a de referência. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês.

A única medida honesta da resiliência a ransomware é saber se a organização consegue restaurar, com rapidez suficiente, a partir de cópias que o atacante não alcança. Esta skill avalia essa capacidade de recuperação revisando o desenho dos backups, a cobertura e, acima de tudo, as evidências de que as restaurações foram realmente testadas. Um backup que nunca foi restaurado é uma esperança, não um controle.

**Pré-requisitos:** o escopo foi aprovado, os sistemas de backup, o inventário de sistemas críticos e os registros de testes de restauração dentro do escopo estão indicados em `engagement/scope.md`, e você trabalha sob `safety-ruleset`. Revisar a configuração dos backups, a documentação e as evidências de testes de restauração é Nível 1 (somente leitura, autônomo). **A resiliência é avaliada APENAS por revisão.** Simular ransomware, criptografar ou apagar dados reais, implantar malware de teste ou provocar um evento destrutivo no ambiente é Proibido em qualquer nível, sem exceções.

## Avaliar o desenho dos backups segundo a regra 3-2-1-1-0

Revise o desenho, com base na configuração e na documentação:

- **3 cópias, 2 mídias, 1 fora do local**: pelo menos três cópias dos dados, em dois tipos de mídia diferentes, com uma salva fora do local. Confirme isso pela configuração, não pelo folheto do fornecedor.
- **1 offline/imutável**: pelo menos uma cópia fisicamente isolada (air-gapped) ou imutável (WORM / object-lock), para que um atacante com acesso ao domínio não consiga criptografá-la nem apagá-la.
- **0 erros de restauração**: as restaurações foram testadas e terminam sem erros. Este é o número que mais importa e o que mais falta.

## Avaliar a cobertura, os objetivos e a proteção do próprio sistema de backup

- **Cobertura.** Confirme que os backups incluem de fato os sistemas e os dados críticos de que o negócio depende (identidade, aplicações principais, bases de dados, configuração e dados na nuvem), e não apenas os servidores de arquivos mais fáceis.
- **RPO/RTO em relação à necessidade.** Compare os objetivos de ponto de recuperação e de tempo de recuperação com a tolerância declarada pelo negócio. Um RPO de 24 horas em um sistema que não pode perder uma hora é um achado, por melhores que sejam os backups em outros aspectos.
- **Proteger o próprio sistema de backup.** Os backups são um alvo prioritário do ransomware: verifique credenciais separadas, se a infraestrutura de backup não está associada ao mesmo AD que protege, MFA nos consoles de backup e alcance de rede restrito. Os atacantes apagam os backups antes de criptografar.

## Avaliar as restaurações testadas (a evidência decisiva)

- Exija evidências de restaurações efetivamente realizadas: datas, escopo, quem as executou, tempo gasto e se cumpriram o RTO. Prefira exercícios de recuperação completa de sistemas em ambiente isolado a verificações pontuais de um único arquivo.
- Confirme que o procedimento testado corresponde ao que o plano de resposta a incidentes pressupõe; isso se liga diretamente a `incident-response-readiness`, onde a recuperação é uma fase do ciclo de vida.
- Abordagem ilustrativa, executada pela equipe: revisar os relatórios do produto de backup, as configurações de imutabilidade e de object-lock e os registros dos exercícios de restauração. Nenhuma ferramenta detona nem criptografa nada; as conclusões sobre a resiliência vêm da configuração e das evidências.

## Registrar os achados

Escreva cada um em `engagement/findings/` no esquema de `risk-scoring`: o quê, onde (referência mascarada de sistema/repositório), evidência (trecho de configuração, configuração de imutabilidade ou registro de teste de restauração; nunca a saída de um ataque simulado), impacto no negócio (dados irrecuperáveis, RTO descumprido, backups que um intruso pode apagar), remediação e referências de frameworks: ASD Essential Eight "Regular Backups" (nível de maturidade 0-3); NIST CSF 2.0 Recover; CIS Control 11 (Data Recovery); NZISM; NZ PSR. Elimine duplicidades pela causa raiz e marque os itens não verificados como `candidate` (plausível).

## Salvaguardas

- Nunca simule ransomware, nunca criptografe nem apague dados reais e nunca provoque um evento destrutivo (Proibido em qualquer nível). A resiliência é julgada pelo desenho, pela configuração e pelas evidências de testes de restauração: nada aqui detona coisa alguma.
- Somente leitura do início ao fim: não inicie restaurações que sobrescrevam a produção, não altere agendamentos de backup nem a retenção durante a avaliação.
- Não exporte dados de backup para fora do local; trabalhe a partir de relatórios e de amostras mascaradas combinadas, e trate qualquer segredo capturado conforme `safety-ruleset`. Registre os passos da revisão em `activity-log.md`.
- Liga-se a `incident-response-readiness` para a fase de recuperação; pontue via `risk-scoring`, compare via `maturity-benchmark` e informe `engagement-orchestrator`.

## Execute com o Axoltek

**Somente metodologia, sem automação integrada para a própria revisão dos backups.** Hoje, nenhum coletor do Axoltek lê produtos de backup, configurações de imutabilidade ou de object-lock nem registros de testes de restauração. As verificações com credenciais de Nível 2 (`credentialed-host-collection`) leem as configurações de atualização e de segurança em computadores Windows e Linux; não inspecionam as tarefas de backup. Faça esta revisão manualmente com os passos acima e depois use o Axoltek para registrar, mapear e entregar os resultados.

**Obter as evidências.** Peça ao usuário que abra ele mesmo o console de backup e exporte para um arquivo os relatórios de tarefas, de cobertura, de imutabilidade e de exercícios de restauração. Nunca peça que ele compartilhe uma senha do console de backup ou de uma conta de serviço, e nunca digite uma senha em um comando. Se um relatório mostrar segredos ou dados pessoais, mascare-os antes de colocá-los em `engagement/evidence/`.

**Caminho na GUI.** Abra a GUI (`easy-gui.bat` no Windows, `./easy-gui.sh` no Linux/macOS) e vá até o cartão **04 · Entregáveis & Central Executiva** (chave de rótulo `gui.card_deliverables`, id de ajuda `deliverables`).

1. Em **Frameworks no relatório** (`wiz.fw_title`, id de ajuda `frameworks`), marque os frameworks que cobrem backups, por exemplo ASD Essential Eight (Regular backups), NIST CSF 2.0 (Recover) e CIS Controls v8 (Control 11), e clique em **Salvar a escolha de frameworks** (`wiz.fw_save`). Isso mapeia os achados para controles. Não é uma certificação nem um parecer de conformidade.
2. Em **Pacote de evidências para auditor** (`wiz.pack_title`, id de ajuda `auditorpack`), clique em **Gerar pacote de evidências para auditor** (`wiz.pack_build`) para entregar a um auditor as suas evidências de testes de restauração, com impressões digitais que revelam qualquer adulteração. Marque **Incluir os arquivos de evidência** apenas se o auditor precisar deles e se você tiver permissão para compartilhá-los.

**CLI.** Execute a partir da pasta `tools`:

| Tarefa | Comando |
|---|---|
| Relatório com frameworks de backup | `python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,NIST-CSF-2.0,CIS-Controls-v8` |
| Versão para a diretoria ou para a seguradora | acrescente `--variant board` ou `--variant insurer` (as seguradoras perguntam sobre restaurações testadas) |
| Pacote de evidências para o auditor | `python -m axoltek.report.cli auditor-pack ../engagement --frameworks ASD-Essential-Eight,NIST-CSF-2.0 --lang en` |
| Checklist de retenção de logs (compartilhado com a resposta a incidentes) | `python -m axoltek.response dfir --engagement ../engagement --os windows,linux` |

**Onde ficam os resultados.** Os seus achados vão para `engagement/findings/` e as exportações de apoio para `engagement/evidence/`. O relatório é gravado em `engagement/report/posture-report.html` (e `.md`), o pacote em `engagement/report/auditor-evidence-pack.zip` e o checklist de retenção em `engagement/response/log-retention-assessment.json`.

**Nível.** Nível 1: apenas revisão de configuração e de documentos. Nada aqui restaura, criptografa, apaga ou simula um ataque.

**Como verificar.** Abra o relatório e confira se cada achado de backup aparece com o seu mapeamento Essential Eight / CSF / CIS e o grau de confiança correto (uma restauração cuja evidência você viu é confirmada; uma afirmação sem registro de restauração continua `candidate`). Abra o pacote de evidências e confirme que o manifesto lista os arquivos de testes de restauração que você acrescentou.

---

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela a seguir. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregáveis (relatórios) |
| `wiz.fw_title` | Frameworks in the report | Frameworks no relatório |
| `help.frameworks.title` | Frameworks in the report | Frameworks no relatório |
| `wiz.fw_save` | Save framework choice | Salvar a escolha de frameworks |
| `wiz.pack_title` | Findings pack for an auditor | Pacote de achados para auditor |
| `help.auditorpack.title` | Auditor evidence pack | Pacote de evidências para auditor |
| `wiz.pack_build` | Build auditor evidence pack | Gerar pacote de evidências para auditor |
<!-- labels:end -->
