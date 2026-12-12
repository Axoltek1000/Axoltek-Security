<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

> **Aviso de tradução.** Esta é uma tradução assistida por máquina e um **resumo**, oferecido para sua
> conveniência. A versão em inglês do [`SECURITY.md`](../../../SECURITY.md) é a que prevalece. Encontrou um erro?
> Correções de falantes nativos são muito bem-vindas: consulte [`TRANSLATING.md`](../TRANSLATING.md).

# Política de segurança (resumo)

## Como relatar uma vulnerabilidade

Se você encontrar um problema de segurança no Axoltek (por exemplo, uma forma de contornar a proteção de escopo, uma
fraqueza de autenticação na interface gráfica local ou no serviço de alertas, um caminho para executar ações não
autorizadas ou uma forma de burlar um controle de aprovação), relate-o **de forma privada**. Nunca abra uma issue
pública.

- **Canal preferido:** o relato privado de vulnerabilidades do GitHub neste repositório (aba "Security" > "Report a
  vulnerability").
- **E-mail:** `security@axoltek.net`.
- Informe o arquivo afetado e a versão ou o commit, os passos para reproduzir e o impacto. Se puder, sugira uma
  correção.
- **Não** inclua dados reais de avaliações, credenciais nem detalhes que identifiquem um cliente; use exemplos
  sintéticos ou anonimizados.
- Há um arquivo de contato legível por máquina, no formato RFC 9116, em [`docs/security.txt`](../../security.txt).

## O que acontece depois (metas, não garantias)

| Etapa | Meta |
|---|---|
| Confirmação do recebimento do seu relato | em até 5 dias úteis |
| Triagem e gravidade (CVSS v3.1) | em até 10 dias úteis |
| Publicação de uma correção ou mitigação | em até 90 dias, ou numa data combinada com você |
| Aviso público | quando a correção é publicada, por meio de um GitHub Security Advisory (GHSA); um CVE é solicitado pela CNA do GitHub quando o problema justifica |

Se não formos cumprir uma meta, avisaremos você. Damos crédito a quem relata no aviso,
a menos que você peça o contrário. Somente a versão mais recente do branch padrão recebe correções de segurança. O
firmware do dispositivo não faz parte deste repositório nem desta política.

## Porto seguro (safe harbour)

Não tomaremos nem apoiaremos medidas legais contra você por uma pesquisa de segurança de boa-fé que:

- seja feita na **sua própria instalação** do Axoltek (seu próprio computador, laboratório ou dispositivo);
- siga esta política e nos dê um prazo razoável para corrigir o problema antes de divulgá-lo;
- evite violar a privacidade, destruir dados ou interromper serviços.

Só podemos falar em nome deste projeto. **Não podemos autorizar você a testar nenhum sistema que pertença a outra
pessoa**, incluindo instalações do Axoltek de outras pessoas, o site axoltek.net, o GitHub ou qualquer serviço de
terceiros. Para testá-los, você precisa da permissão dos respectivos proprietários.

*Este resumo não constitui aconselhamento jurídico; prevalece o texto em inglês do
[`SECURITY.md`](../../../SECURITY.md) e do [`LICENSE`](../../../LICENSE).*
