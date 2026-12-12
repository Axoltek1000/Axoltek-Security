<!-- translation: lang=pt source=docs/user/en/reports.md source-sha256=8c11038bc3da status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Ler os seus relatórios

[Voltar ao índice do guia](index.md)

*As capturas de tela estão sendo adicionadas. Até lá, as imagens desta página podem não aparecer.*

<!-- section: where -->
## Onde encontrá-los

Depois de uma execução, abra o cartão **04 · Entregáveis & Central Executiva**. A data do
relatório mais recente aparece no topo do cartão. Cada botão abre um relatório em uma nova aba do
navegador. Os arquivos também ficam na pasta `report` do engajamento.

![O cartão Entregáveis com os seus botões de relatório](../../../tools/axoltek/tutorial/img/pt/deliverables-card.png)

<!-- section: dashboard -->
## Painel HTML Interativo

Comece por aqui. O painel tem uma visão **Executivo** para gestores e uma visão **Técnico** para a
equipe de TI. Ele mostra:

- o nível de maturidade da sua segurança, área por área, comparado com frameworks comuns;
- os achados mais importantes primeiro, cada um em um cartão com a sua gravidade, o que significa e
  como corrigir;
- um grafo de ataque: como um atacante poderia passar de um ponto fraco para o seguinte.

<!-- section: technical -->
## Relatório Técnico em Markdown

O relatório escrito completo: todos os achados, a lista de dispositivos e serviços encontrados, os
possíveis caminhos de ataque e regras de detecção para o seu monitoramento de segurança. É longo.
Entregue-o à pessoa que vai fazer as correções.

<!-- section: remediation -->
## Plano de Correção

O **Plano de Correção (Níveis 1 e 2)** lista as correções por ordem de prioridade. Cada correção
tem passos em linguagem simples. Algumas correções também oferecem um comando assistido que você
revisa antes de ele ser executado; nada é executado sem a sua aprovação.

![O Plano de Correção com as correções por ordem de prioridade](../../../tools/axoltek/tutorial/img/pt/report-remediation.png)

<!-- section: badges -->
## Achados confirmados, prováveis e potenciais

Se você usou [verificações com credenciais](credentialed-collection.md), os achados de vulnerabilidade
têm um selo:

- **Confirmado (com credenciais)**: o Axoltek leu os programas instalados e falta uma correção. Corrija
  estes primeiro.
- **Provável (versão com credenciais)**: o Axoltek leu a versão instalada, mas não conseguiu ter
  certeza.
- **Potencial (banner de versão)**: uma suposição feita de fora. Verifique-a ou execute uma
  verificação com credenciais para confirmá-la.

O resumo **Verificado por dentro** informa quantos computadores foram verificados, a quantos faltam
atualizações de segurança e quantos alertas anteriores foram descartados.

![Cartões de achados com os selos Confirmado e Potencial](../../../tools/axoltek/tutorial/img/pt/report-badges.png)

<!-- section: ruled-out -->
## Descartados pela verificação com credenciais

Esta parte do relatório lista os alertas da verificação externa que uma verificação com login
provou estarem errados: o fornecedor já os corrigiu naquele computador. Para cada um, mostra o
computador, o número da vulnerabilidade (CVE), o que a verificação externa sugeriu, a versão
instalada, a versão que contém a correção e a fonte de dados com a respectiva data. Nada fica
escondido; apenas é movido para cá.

![A tabela Descartados pela verificação com credenciais](../../../tools/axoltek/tutorial/img/pt/report-ruled-out.png)

<!-- section: frameworks -->
## Seções de frameworks

Se você escolheu frameworks, o relatório tem uma seção para cada um deles. Veja
[Frameworks no relatório](compliance-frameworks.md). Lembre-se: ela mostra como os achados se
relacionam com cada framework. Não é uma certificação.

![Uma seção de framework do relatório](../../../tools/axoltek/tutorial/img/pt/report-framework.png)

<!-- section: audience -->
## Versões para outros leitores

O cartão **Defesa contra Adversários com IA** tem **Versões do relatório por público**. Marque as
versões de que precisa e clique em **Gerar versões selecionadas**:

- **Diretoria**: um resumo de uma página;
- **Regulador / auditor**: os fatos que um auditor pede;
- **Seguradora**: respostas para um questionário de seguro cibernético;
- **Administrador de TI**: uma lista de tarefas para segunda-feira de manhã.

Elas são geradas a partir do relatório existente, por isso execute primeiro uma avaliação. Para
um pacote completo para um auditor, veja
[O pacote de evidências para auditoria](auditor-evidence-pack.md).

![As opções de Versões do relatório por público](../../../tools/axoltek/tutorial/img/pt/audience-versions.png)

<!-- section: language -->
## Idioma do relatório

O relatório usa o idioma selecionado no topo da janela quando você iniciou a execução. Os títulos,
os rótulos e as explicações são traduzidos. Os detalhes dos achados (títulos, descrições e passos de
correção) são mostrados em inglês, exceto em algumas verificações padrão que têm uma tradução
preparada, e o relatório avisa isso logo no início. O texto traduzido é uma tradução automática: em
caso de dúvida, o texto em inglês é a referência. Para ter o relatório em outro idioma, escolha esse
idioma e execute a avaliação de novo.

<!-- section: compare -->
## Comparar duas execuções

Depois de fazer as correções, execute a avaliação de novo e abra **Diferença de Linha de Base &
Validação**. Mostra como comparar as duas execuções: o que foi corrigido, o que é novo e quais
portas abertas mudaram.

<!-- section: sharing -->
## Compartilhar relatórios com segurança

- Os relatórios descrevem pontos fracos da sua rede. Compartilhe-os apenas com quem precisa deles,
  por um canal seguro.
- Se você usou um serviço de IA em nuvem, os achados foram enviados para essa empresa.
- Os resultados são um retrato do dia da execução. Não são aconselhamento jurídico nem uma
  certificação.
