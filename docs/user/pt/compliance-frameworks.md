<!-- translation: lang=pt source=docs/user/en/compliance-frameworks.md source-sha256=8cae0a8dfc37 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Frameworks no relatório

[Voltar ao índice do guia](index.md)

*As capturas de tela estão sendo adicionadas. Até lá, as imagens desta página podem não aparecer.*

<!-- section: what-it-is -->
## O que faz

Muitas organizações seguem um framework de segurança ou de privacidade, como a ISO 27001, o SOC 2,
o PCI DSS ou uma lei de privacidade. Um framework é uma lista de "controles": coisas que uma
organização deve fazer, como manter os programas atualizados.

O Axoltek pode mostrar como os seus achados se relacionam com os controles dos frameworks que você
escolher. Por exemplo, uma atualização do Windows faltante relaciona-se com os controles sobre a
gestão de vulnerabilidades técnicas. Isso ajuda você a explicar os resultados a um auditor, a um
cliente ou à sua diretoria.

<!-- section: not-certification -->
## O que não significa

Esta correspondência **não** é uma certificação, uma auditoria, um atestado nem um parecer de
conformidade. Uma verificação só consegue ver fatos técnicos. Muitos controles tratam de
políticas, treinamento, contratos ou segurança física, que uma verificação não consegue ver.
Somente um auditor acreditado pode certificar uma organização.

Os nomes dos controles no Axoltek são descrições curtas com as nossas próprias palavras, ao lado
do número oficial do controle. Não são o texto oficial da norma. Para ler o texto oficial, use a
sua própria cópia da norma.

<!-- section: choose -->
## Escolher os frameworks

1. Abra o cartão **04 · Entregáveis & Central Executiva**.
2. Encontre **Frameworks no relatório**. Em **Frameworks a incluir**, marque os frameworks de que
   precisa. Se escolheu um perfil de organização, alguns frameworks já vêm sugeridos.
3. Pressione **Salvar escolha de frameworks**. A escolha é salva no arquivo de escopo do
   engajamento.
4. Execute a avaliação ou gere os relatórios novamente. O relatório passa a ter uma seção para
   cada framework escolhido.

Se a lista estiver vazia, pressione **Recarregar lista**.

![A lista de frameworks no cartão Entregáveis](../../../tools/axoltek/tutorial/img/pt/frameworks-selector.png)

<!-- section: which -->
## Quais frameworks estão disponíveis

A lista na janela mostra todos os frameworks que esta versão conhece. Ela inclui:

- **ISO/IEC 27001:2022**: os 93 controles do Anexo A, além de referências às cláusulas de gestão
  4 a 10;
- **SOC 2 Trust Services Criteria**: os 61 critérios;
- **PCI DSS v4.0.1**: os 12 requisitos e os seus sub-requisitos, para organizações que aceitam
  pagamentos com cartão;
- **leis de privacidade**: por exemplo, a Privacy Act 2020 da Nova Zelândia, o RGPD da UE e a lei
  mexicana de proteção de dados (LFPDPPP);
- outros frameworks, como o NIST Cybersecurity Framework 2.0, os CIS Controls e o Essential Eight.

<!-- section: read-section -->
## Ler uma seção de framework

Cada seção de framework começa com **Leia isto primeiro**, que explica os limites da
correspondência. Depois, para cada controle, ela mostra:

- o número do controle e a nossa descrição curta;
- se a verificação encontrou problemas relacionados a ele, e a gravidade mais alta;
- os achados e as verificações por trás desse resultado.

Só a evidência direta de uma verificação define o status de um controle. Quando nada foi
verificado, o relatório diz isso em vez de adivinhar.

<!-- section: outside-scan -->
## Controles fora da verificação técnica

A parte **Controles fora da varredura técnica** lista os controles que uma verificação não
consegue mostrar, como o treinamento da equipe ou os contratos com fornecedores. A sua organização
demonstra esses controles com documentos, registros ou entrevistas. Não são falhas; apenas
precisam de outro tipo de evidência.

A parte **Pontos desta lista de referência ainda a verificar** marca as referências que ainda
precisamos confirmar com a versão oficial mais recente, por exemplo alterações recentes em uma lei.

<!-- section: translations -->
## Idiomas

Os títulos das seções e as explicações seguem o idioma do relatório. Os números dos controles
ficam como estão. Nesta versão, as nossas descrições curtas dos controles estão em inglês em todos
os idiomas; descrições traduzidas estão previstas. Quando uma tradução e o texto em inglês
divergirem, o texto em inglês é a referência.
