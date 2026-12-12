<!-- translation: lang=pt source=docs/user/en/auditor-evidence-pack.md source-sha256=11594c482f8e status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# O pacote de evidências para auditoria

[Voltar ao índice do guia](index.md)

*As capturas de tela estão sendo adicionadas. Até lá, as imagens desta página podem não aparecer.*

<!-- section: what-it-is -->
## O que é

O pacote de evidências para auditoria é um único arquivo zip que você pode entregar a um auditor, a
um cliente ou a uma seguradora. Ele contém:

- o escopo e o registro de permissão por escrito;
- como as verificações foram feitas, e os seus limites;
- os achados, relacionados aos frameworks que você escolheu;
- planilhas de preparação para você preencher;
- uma impressão digital (SHA-256) de cada arquivo de evidência, para que qualquer alteração
  posterior possa ser detectada.

O pacote torna as adulterações detectáveis: as alterações podem ser detectadas, mas o pacote não
consegue impedi-las. Não é um parecer de auditoria, uma certificação nem uma Declaração
de Aplicabilidade.

<!-- section: before-you-build -->
## Antes de gerá-lo

1. Execute uma avaliação, para que haja um relatório a empacotar.
2. Escolha os frameworks que interessam ao seu auditor em **Frameworks no relatório**. Veja
   [Frameworks no relatório](compliance-frameworks.md).
3. Se usou verificações com credenciais, certifique-se de que o registro de permissão por escrito
   está completo.

<!-- section: build -->
## Gerar o pacote

1. Abra o cartão **04 · Entregáveis & Central Executiva** e encontre **Pacote de evidências para
   auditoria**.
2. Escolha o **Idioma do pacote**.
3. Decida se vai marcar **Incluir os arquivos de evidência** (veja a próxima seção). Essa opção vem
   desativada por padrão.
4. Opcional: marque **Assinar o pacote com a minha chave de operador**. Se a sua chave tiver uma
   frase secreta, digite-a em **Frase secreta da chave de assinatura (somente se a sua chave tiver
   uma)**.
5. Pressione **Gerar pacote de evidências para auditor**. A geração pode levar um minuto.
6. Quando o pacote estiver pronto, a página mostra o nome do arquivo, o número de arquivos e a
   impressão digital SHA-256. Pressione **Baixar o pacote**.

O pacote também é salvo na pasta `report` do engajamento, como
`auditor-evidence-pack.zip`.

![As opções do Pacote de evidências para auditoria no cartão Entregáveis](../../../tools/axoltek/tutorial/img/pt/auditor-pack.png)

<!-- section: evidence-files -->
## Arquivos de evidência e dados pessoais

Os arquivos brutos de evidência podem conter dados pessoais: nomes, endereços e nomes de contas.
Deixe **Incluir os arquivos de evidência** desmarcado, a menos que o seu auditor precise deles e
você tenha permissão para compartilhá-los. Se marcar essa opção, a página pede que você confirme.

Sem os arquivos de evidência, o pacote ainda lista cada arquivo com a sua impressão digital e o
resultado da verificação de integridade, para que o auditor possa ver que a evidência existe e não
foi alterada.

<!-- section: inside -->
## O que há dentro

| Parte | Para que serve |
|---|---|
| `README` | O que o pacote é e não é, e qual idioma é a referência. |
| `00-pack-manifest.json` | Cada arquivo do pacote com a sua impressão digital SHA-256. |
| `01-scope-and-authorization` | O escopo e o registro de permissão por escrito. |
| `02-methodology` | Como as verificações foram feitas e quais fontes de dados foram usadas. |
| `03-limitations.md` | O que a avaliação não conseguiu ver. |
| `04-control-evidence-matrix` | Cada controle, o seu status, e os achados e evidências por trás dele. |
| `05-readiness` | Planilhas de preparação por framework, com colunas em branco para você preencher. |
| `06-findings.csv` | Todos os achados, em uma planilha. |
| `07-evidence-verification.json` | O resultado da nova verificação de cada arquivo de evidência. |
| `08-chain-of-custody` | Quem gerou o pacote e quando, e uma tabela para registrar cada entrega. |
| `09-attributions-and-notices.md` | Fontes, licenças e atribuições. |

As planilhas de preparação parecem uma Declaração de Aplicabilidade, mas não são. Se um controle se
aplica, por que se aplica e como é implementado são decisões da sua organização.

<!-- section: signing -->
## Assinatura

A assinatura acrescenta uma assinatura digital feita com a sua chave de operador. Qualquer pessoa
com a sua chave pública pode então confirmar que o pacote veio de você e não foi alterado. Sem
assinatura, a impressão digital SHA-256 mostrada depois da geração ainda permite que você e o seu
auditor comparem as cópias.

<!-- section: hand-over -->
## Entregar o pacote

1. Envie ao seu auditor a impressão digital mostrada depois da geração por um caminho diferente do
   pacote, por exemplo por telefone ou em uma mensagem separada.
2. Envie o pacote por um canal seguro. Ele descreve pontos fracos da sua rede.
3. Preencha uma linha da tabela de entregas no registro de cadeia de custódia cada vez que o pacote
   mudar de mãos.

<!-- section: limits -->
## Limites

- O pacote mostra o que o Axoltek verificou, nas datas em que verificou. Não mostra nada que não
  tenha sido verificado.
- Os títulos e os nomes das colunas seguem o idioma escolhido. Os números dos controles, as
  atribuições e o aviso de licença ficam em inglês. A versão em inglês é a referência.
- As células das planilhas são protegidas contra fórmulas, para que os arquivos abram com
  segurança no Excel e em programas semelhantes.
