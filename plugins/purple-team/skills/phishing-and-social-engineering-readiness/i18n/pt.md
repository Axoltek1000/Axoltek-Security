<!-- translation: lang=pt source=plugins/purple-team/skills/phishing-and-social-engineering-readiness/SKILL.md source-sha256=4bca49188b2b status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Preparação contra phishing e engenharia social

> Tradução para português de `SKILL.md` (skill `phishing-and-social-engineering-readiness`). A versão em inglês é a de referência. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês.

O phishing é o principal vetor real de acesso inicial contra o governo; por isso, a camada humana precisa ser medida como qualquer outro controle. Esta skill executa simulações de phishing autorizadas e medições de conscientização para entender como as pessoas reagem (quantas clicam, quantas denunciam, com que rapidez) e transforma isso em melhor treinamento e melhores processos, tratando os funcionários como a defesa da organização, e não como o seu alvo.

**Pré-requisitos:** o escopo foi aprovado, a população-alvo, as exclusões e as aprovações formais estão registradas em `engagement/scope.md`, e você trabalha sob `safety-ruleset`. Desenhar campanhas e analisar resultados agregados é trabalho preparatório. **Enviar qualquer coisa a funcionários reais é Nível 2**: aprovação explícita antes do lançamento, com aprovação formal da diretoria, do RH e da comunicação (e conhecimento do sindicato/comissão de trabalhadores, quando aplicável). As páginas de destino nunca devem capturar senhas reais: colete apenas o evento de clique/envio, nunca guarde credenciais (Proibido). Nada de direcionamento punitivo a pessoas identificadas; relate de forma agregada.

## Desenhar a campanha de forma ética

- Obtenha primeiro as aprovações formais: o patrocinador executivo, o RH e a comunicação interna devem aprovar o escopo, o calendário e as mensagens; informe o sindicato/comissão de trabalhadores quando aplicável.
- Desenhe cenários com dificuldade realista e ligados a ameaças reais, e evite iscas nocivas (demissões, bônus, luto, saúde) que prejudicam a confiança e o bem-estar.
- Combine de antemão o plano de bem-estar: nenhuma exposição pública, resultados mantidos em privado e uma mensagem clara de que o exercício mede o sistema, e não o valor de cada pessoa.

## Executar simulações autorizadas com segurança

- Ferramentas executadas pela equipe: Gophish para o envio autorizado das campanhas e o acompanhamento dos eventos. Registre a ferramenta + versão e o cenário usado.
- As páginas de destino capturam apenas o evento comportamental (visita à página, clique no link e "teria enviado") e não devem aceitar, transmitir nem guardar nenhuma credencial real. Remova e descarte tudo o que for digitado em um campo.
- Mantenha o treinamento imediato: ao clicar, redirecione para uma página curta, acolhedora e educativa, em vez de um beco sem saída.

## Medir e orientar o treinamento, não a punição

- Meça a taxa de cliques, a taxa de denúncia (a métrica mais importante: as pessoas usam o botão de denúncia?) e a taxa de envio simulado de credenciais, além do tempo até a denúncia.
- Relate por equipe/de forma agregada; nunca classifique nem nomeie pessoas. Use os resultados para direcionar o treinamento de conscientização, ajustar o fluxo de denúncia e justificar controles técnicos (MFA, filtragem de e-mail), e não para punir alguém.

## Registrar os achados

Escreva cada um em `engagement/findings/` no esquema de `risk-scoring`: o quê, onde (população agregada e faixas por departamento, sem pessoas identificadas), evidência (taxas de clique/denúncia/envio, tempo até a denúncia; nunca credenciais capturadas), impacto no negócio (probabilidade de acesso inicial), remediação (treinamento de conscientização, adoção do botão de denúncia, MFA e filtragem de e-mail) e referências de frameworks (NIST CSF 2.0 Protect, conscientização e treinamento; CIS Control 14 "Security Awareness and Skills Training"; segurança de pessoal do NZISM; NZ PSR).

## Execute com o Axoltek

Somente metodologia, sem automação integrada. O Axoltek não envia, não acompanha e não pontua campanhas de phishing, e não tem tarefa de Nível 2 para esta skill.

O que ele oferece:

- O cartão **"Ferramentas de Segurança"** (rótulo `gui.card_tools`, ajuda `tools`; inicie o painel com `tools/easy-run.ps1 -Gui`) pode instalar o Gophish. Ele é oferecido com um aviso de uso autorizado. Executar uma campanha continua sendo um passo de Nível 2 da equipe, com as aprovações formais descritas acima.
- Registre manualmente os resultados da campanha como achados agregados em `engagement/findings/` (sem nomes, sem credenciais capturadas). Depois, gere o relatório de novo com `./tools/build-report.ps1 -EngagementDir ./engagement`; os relatórios gerados ficam em `report/`.
- Para verificar se a proteção contra falsificação de e-mail funciona (SPF, DKIM, DMARC), o que reduz a chance de um phishing real chegar, use `email-and-domain-security`. A tarefa de Nível 2 do Axoltek `T2-EMAIL-SPOOFCHECK-01` pertence a essa skill.

**Como verificar o resultado:** o relatório mostra os seus achados agregados exatamente como você os registrou. O Axoltek não verifica os números da campanha; por isso, indique a origem deles (ferramenta, versão, datas da campanha) no campo de evidência.

## Salvaguardas

- Não envie nada a funcionários reais sem aprovação de Nível 2 e sem a aprovação formal da diretoria/RH/comunicação; respeite as exclusões e o calendário combinados.
- Nunca capture, transmita nem guarde credenciais reais: registre apenas o evento; nada de iscas nocivas ou enganosas que prejudiquem o bem-estar.
- Nenhum relatório punitivo ou individual; apenas agregado. Registre cada campanha em `activity-log.md`; escale os passos duvidosos via `engagement-orchestrator`.

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela a seguir. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.card_tools` | Security Tools | Ferramentas de Segurança |
<!-- labels:end -->
