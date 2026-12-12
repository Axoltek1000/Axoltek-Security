<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

> **Aviso de tradução.** Esta é uma tradução assistida por máquina e um **resumo**, oferecido para sua
> conveniência. A versão em inglês do [`CONTRIBUTING.md`](../../../CONTRIBUTING.md) é a que prevalece. Os termos da
> licença, do CLA e das marcas valem somente em inglês. Encontrou um erro? Correções de falantes nativos são muito
> bem-vindas: consulte [`TRANSLATING.md`](../TRANSLATING.md).

# Como contribuir com o Axoltek (resumo)

Contribuições para o Axoltek são bem-vindas. Como se trata de uma ferramenta de segurança, cada contribuição precisa
respeitar as regras de segurança, passar nos testes automáticos e chegar com uma licença clara. Este resumo não
substitui o texto completo em inglês: [`CONTRIBUTING.md`](../../../CONTRIBUTING.md).

## Como as contribuições são aceitas (sob controle dos mantenedores)

O repositório oficial é gerido pelos mantenedores do Axoltek. A forma como as decisões são tomadas está em
[`GOVERNANCE.md`](../../../GOVERNANCE.md).

- **Pull requests são bem-vindos, e só os mantenedores os mesclam**, a critério deles. Eles podem recusar ou fechar
  qualquer pull request sem precisar dar explicações.
- **Converse antes sobre mudanças grandes.** Para um novo recurso, uma nova dependência, uma mudança num controle de
  segurança ou qualquer mudança grande, abra antes uma issue ou uma discussão. Correções pequenas, documentação e
  traduções podem ir direto para um pull request.
- **Sem mesclagem automática.** Colaboradores não podem ativar a mesclagem automática nem uma fila de mesclagem. Cada
  mesclagem é uma decisão de um mantenedor, após a revisão e com a integração contínua (CI) aprovada.
- **Sem automação sem supervisão.** Pull requests automatizados ou gerados por bots são fechados sem revisão:
  sincronizações de espelhos ou forks, refatorações em massa, bots de dependências diferentes da configuração do
  Dependabot do próprio projeto e agentes de IA que abrem pull requests sem supervisão. Trabalho assistido por IA
  que uma pessoa revisou e envia em seu próprio nome é aceito.
- **Os mantenedores podem reescrever.** Eles podem editar, combinar, dividir ou refazer o commit do trabalho aceito.
  A sua autoria é preservada com uma linha `Co-authored-by:`.
- **Forks.** Você pode fazer um fork sob a Apache License 2.0 (consulte [`LICENSE`](../../../LICENSE)). Se você distribuir
  ou publicar uma versão alterada, ela deve usar um nome próprio e remover ou substituir os materiais de marca
  ([`TRADEMARKS.md`](../../../TRADEMARKS.md)). Nenhum fork, espelho ou
  sincronização é uma fonte oficial do Axoltek. As alterações de um fork só voltam por meio de um pull request normal
  e revisado.

## Licença da sua contribuição: Apache-2.0, CLA simples e assinatura DCO

O Axoltek é licenciado sob a Apache License 2.0 (`Apache-2.0`, consulte [`LICENSE`](../../../LICENSE)): qualquer pessoa
pode usá-lo, alterá-lo e compartilhá-lo, inclusive para fins comerciais. Antes de começar, leia o
[`DISCLAIMER.md`](../../../DISCLAIMER.md) (status do projeto e limitações conhecidas). Cada contribuição precisa de duas
coisas:

1. **Contributor License Agreement (CLA), versão 2.0.** Leia o [`CLA.md`](../../../CLA.md) (em inglês); ele é curto. Você
   mantém os direitos autorais do seu trabalho e concede ao Axoltek uma licença ampla e permanente, incluindo o
   direito de conceder sublicenças e de publicar a contribuição sob outras condições em versões futuras. O que foi
   publicado sob Apache-2.0 continua disponível sob Apache-2.0. Aceite-o marcando a caixa do CLA no modelo do pull
   request. Sem a aceitação do CLA, não é possível mesclar.
2. **Assinatura DCO (Developer Certificate of Origin).** Cada commit precisa ter uma linha `Signed-off-by:`, que
   certifica o Developer Certificate of Origin 1.1 (que você escreveu a mudança ou tem o direito de enviá-la):

   ```
   git commit -s -m "Fix scope guard edge case"
   ```

   Use um nome e um e-mail que você não se importe de tornar públicos. O DCO sozinho não basta: o CLA continua sendo
   necessário.

## Regras de segurança (o essencial)

- A IA nunca autoriza: ela não pode conceder escopo, aprovar nem executar nada.
- Não enfraqueça nenhum controle humano, aprovação por duas pessoas nem comportamento de falha segura.
- Não copie texto de normas (ISO, PCI DSS, SOC 2, CIS e similares); use só identificadores e títulos curtos, com
  suas próprias palavras.
- Nunca exagere o que os resultados mostram nem diga que algo passa numa auditoria ou atende a uma norma: use "mapeia
  para", "apoia", "alinhado com" ou "preparação" (consulte a seção 2 do texto em inglês).
- Nunca inclua dados reais de avaliações, credenciais nem detalhes que identifiquem um cliente.

As regras completas, os testes e o estilo de código estão no [`CONTRIBUTING.md`](../../../CONTRIBUTING.md) (em
inglês). Código de conduta: [`CODE_OF_CONDUCT.md`](../../../CODE_OF_CONDUCT.md).
