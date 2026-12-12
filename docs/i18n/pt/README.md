<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

> **Aviso de tradução.** Esta é uma tradução automática, oferecida para sua conveniência, e ainda não foi revisada
> por falantes nativos. A versão em inglês do [`README.md`](../../../README.md) é a que prevalece. Os termos da licença,
> do CLA e das marcas valem somente em inglês. Encontrou um erro? Correções são muito bem-vindas: consulte
> [`TRANSLATING.md`](../TRANSLATING.md).

<p align="center">
  <a href="../../../README.md">English</a> ·
  <a href="../es/README.md">Español</a> ·
  <a href="../fr/README.md">Français</a> ·
  <a href="../de/README.md">Deutsch</a> ·
  <a href="../it/README.md">Italiano</a> ·
  <strong>Português</strong> ·
  <a href="../ja/README.md">日本語</a> ·
  <a href="../ko/README.md">한국어</a> ·
  <a href="../zh-Hans/README.md">简体中文</a> ·
  <a href="../zh-Hant/README.md">繁體中文</a>
</p>

<p align="center">
  <img src="../../assets/brand/hero-banner.webp" alt="O emblema do axolote do Axoltek brilha no centro de um escudo protetor, ligado por linhas de circuito a um servidor, um notebook, um roteador, um telefone, um tablet e uma caixa de som inteligente, enquanto fragmentos vermelhos se quebram na borda do escudo" width="100%">
</p>

# Axoltek

<p align="center">Encontrar. Conter com pessoas no comando. Desfazer o que pode ser desfeito.</p>

<p align="center">🌐 <a href="https://www.axoltek.net">www.axoltek.net</a></p>

Axoltek é uma plataforma de segurança local para as redes, os computadores e as contas na nuvem que você possui ou
está autorizado a avaliar. Ele verifica sua postura de segurança, vigia padrões de ataque conhecidos e, quando algo
parece errado, pede a aprovação de duas pessoas antes de qualquer ação de alto impacto. Funciona no seu próprio
computador, explica-se em linguagem simples e mantém um registro com detecção de adulteração do que foi decidido e
feito.

<p align="center">Local em primeiro lugar · Pessoas no circuito (HITL) · Aprovação por duas pessoas · 10 idiomas · Apache-2.0</p>

> [!IMPORTANT]
> **Status do projeto: edição comunitária em versão preliminar.** O Axoltek ainda não foi usado em produção nem para
> fins comerciais, e ainda não passou por uma auditoria de segurança independente nem por um teste de invasão.
> Experimente-o primeiro em um laboratório ou em outro ambiente não crítico e use-o junto com as suas ferramentas de
> segurança atuais, não no lugar delas. As ações reais ficam em modo de simulação até que você as ative, e aprovar
> uma delas é decisão sua. Antes de confiar no Axoltek, leia o [`DISCLAIMER.md`](../../../DISCLAIMER.md) (em inglês),
> incluindo as suas [limitações conhecidas](../../../DISCLAIMER.md#known-limitations).

<p align="center">
  <a href="../../assets/brand/teaser.mp4"><img src="../../assets/brand/teaser-preview.webp" alt="Prévia animada do vídeo de apresentação do Axoltek. Selecione-a para abrir o vídeo de 10 segundos." width="720"></a>
  <br>
  <sub>Vídeo de apresentação de 10 segundos (sem áudio)</sub>
</p>

## Veja um relatório de exemplo

<p align="center">
  <a href="../../samples/axoltek-sample-posture-report.html"><img src="../../samples/sample-report-preview.webp" alt="Topo de um relatório de segurança de exemplo do Axoltek: números principais, como uma pontuação de risco de 81 em 100 e o número de constatações altas e médias, e um gráfico em anel das constatações por gravidade" width="720"></a>
</p>

É assim que fica um relatório Axoltek pronto. Ele foi gerado a partir de uma organização fictícia, por isso todos os nomes, endereços e constatações são inventados. Mostra números principais e gráficos para a liderança, um mapa-múndi dos serviços expostos à internet, como um atacante poderia encadear os problemas, um roteiro de correções e todo o detalhe técnico.

- [Abrir o relatório de exemplo (HTML)](../../samples/axoltek-sample-posture-report.html) (em inglês). O GitHub mostra arquivos HTML como código, então baixe o arquivo e abra-o no seu navegador.
- [Baixar o relatório de exemplo em PDF](../../samples/axoltek-sample-posture-report.pdf) (cerca de 2 MB, em inglês).

---

## Por que Axoltek

O axolote regenera o que perde. Axoltek é construído sobre a mesma ideia: um problema é encontrado, só é contido
quando pessoas aprovam, e a maioria das mudanças pode ser desfeita; o cartão avisa quando uma não pode. O software
vigia e cuida da papelada. As pessoas tomam as decisões.

Para conhecer em detalhe cada função, comando e regra de segurança, leia o [guia completo](../../GUIDE.md) (em
inglês), o [`QUICKSTART.md`](../../../QUICKSTART.md) (em inglês) e os guias do usuário em
[`docs/user/`](../../user/README.md).

## Principais funções

<p align="center">
  <img src="../../assets/brand/capabilities-grid.webp" alt="Nove blocos ilustrados, cada um com o mascote axolote: um cérebro de IA brilhante dentro de um pequeno computador em forma de casa; duas mãos girando duas chaves ao mesmo tempo; um telefone, uma caixa de som inteligente e um relógio sob uma cúpula numa rede doméstica; uma varredura de radar encontrando um ponto vermelho num mapa de rede; uma ameaça selada dentro de um cubo de vidro; o axolote regenerando o braço; uma corrente de blocos de vidro selados; uma mão estendida para um baú do tesouro que é uma isca; e balões de fala em muitas cores" width="100%">
</p>

| | | |
|---|---|---|
| **1. IA local adequada ao seu hardware.** O aplicativo lê a memória e o hardware gráfico deste computador e sugere um tamanho de modelo aberto que caiba, dentro da sua política de IA. | **2. Pessoas aprovam.** Ações de alto impacto precisam de duas pessoas diferentes, identificadas pelo nome, cada uma no seu próprio dispositivo registrado. | **3. Aprove pelo celular ou tablet.** Cada aprovador registra o próprio celular ou tablet por meio de um link de uso único enviado ao seu próprio canal de alertas. Ações reais também exigem um código do aplicativo autenticador desse celular. O celular usa o navegador, um aplicativo autenticador e um aplicativo de alertas como o ntfy: não há aplicativo Axoltek para instalar. |
| **4. Detecção ao vivo.** Nove verificações de alerta (D1-D9) examinam logs importados e alertas recebidos em busca de padrões de ataque conhecidos. | **5. Contenção.** Planos gerados por código agem por meio de conectores como Microsoft Entra ID, Microsoft Defender, AWS IAM, Active Directory, OPNsense e firewalls dos computadores. Simulação por padrão. Por enquanto, o modo real precisa do Windows, onde funciona o cofre de segredos dos conectores. | **6. Desfazer e restaurar.** Os passos que podem ser desfeitos têm o próprio desfazer, e o cartão diz claramente quando um passo não pode ser desfeito. Todo bloqueio tem hora para terminar. Uma reversão é um novo plano que duas pessoas aprovam. |
| **7. Registro com detecção de adulteração.** Os tópicos de incidentes, as execuções e os logs de auditoria são encadeados por hash e selados neste computador. Quando um registro não corresponde mais ao seu selo, a sala de crise interrompe as atualizações e avisa. Isso detecta alterações; não impede que alguém com a mesma conta do computador as faça. | **8. Iscas e armadilhas.** Axoltek sugere onde uma isca detectaria cedo um intruso. Duas pessoas a aprovam e uma pessoa a coloca. | **9. Linguagem simples, 10 idiomas.** Os cartões vêm com ajuda em palavras simples. O aplicativo, seus textos de ajuda e a estrutura dos relatórios estão disponíveis em 10 idiomas. |

## Como funciona a sala de crise

<p align="center">
  <img src="../../assets/brand/war-room-story.webp" alt="Quatro quadros: o axolote nota um alerta vermelho num mapa de rede no monitor de uma mesa; uma pessoa avalia três opções mostradas como um escudo, um cadeado e uma seta de desfazer; uma segunda pessoa aprova num tablet, do sofá; as duas pessoas observam a ameaça selada num hexágono ao lado de uma corrente de blocos de registro selados" width="100%">
</p>

1. **Sinal.** Uma verificação de alerta encontra um padrão de ataque conhecido nos logs ou alertas que recebeu. Ela
   só propõe contenção quando duas fontes independentes concordam; caso contrário, vigia ou dá conselhos.
2. **Proposta.** Axoltek abre um incidente e mostra um cartão de decisão em palavras simples: o que está
   acontecendo, o que a aprovação faria, o risco de agir e o de esperar, e se pode ser desfeito. O plano é montado
   pelo código a partir de um mapa fixo. A IA local opcional pode reescrever o cartão, mas nunca escolhe a ação.
3. **Segunda aprovação.** A primeira pessoa aprova no seu dispositivo. Nada é executado até que uma segunda pessoa,
   diferente, aprove em um segundo dispositivo, diferente, como o próprio celular ou tablet registrado.
4. **Executar e verificar.** Cada passo é verificado antes e depois de ser executado. Se um passo falhar, o próprio
   desfazer dele é executado uma vez (quando existe e é seguro executá-lo sozinho) e o cartão volta para as pessoas.
   Tudo fica escrito no registro encadeado por hash.

## O que ele faz bem

- **Análise de postura e relatórios.** Descoberta somente leitura em 12 domínios, da rede e identidade até a nuvem e
  os serviços de IA, com níveis mais rígidos que dependem de aprovação humana. Relatórios em HTML (escuro ou claro),
  impressão em PDF e Markdown.
- **Verificações com credenciais.** Com uma conta que você fornece e um registro de autorização por escrito, lê o
  software instalado, as atualizações e as configurações de computadores Windows (WinRM) e Linux (OpenSSH), sem
  alterar nada.
- **Correspondência de vulnerabilidades offline.** Baixe os dados de vulnerabilidades uma vez (Microsoft, OSV.dev,
  endoflife.date) e faça a correspondência no seu próprio computador, para que um achado possa indicar Confirmado em
  vez de Potencial.
- **Correção guiada.** Orientação de correção para cada achado, um catálogo de comandos assinado e exportações para
  revisar antes de executar. Nada é aplicado sozinho: executar uma correção segue o caminho aprovado por pessoas.
- **Mapeamento para frameworks e pacotes de evidências.** Os achados são mapeados para frameworks como
  ISO/IEC 27001, SOC 2, PCI DSS, NIST CSF 2.0 e CIS Controls v8, e um pacote de evidências para o auditor reúne as
  evidências. Isso apoia o seu trabalho de preparação; não é uma auditoria.
- **Dados prontos para uso offline.** Os catálogos de ameaças e os dados de vulnerabilidades baixados continuam
  funcionando sem conexão com a internet.
- **Interface gráfica em primeiro lugar.** Depois da inicialização, o uso normal não exige editar arquivos, nem
  variáveis de ambiente, nem console.
- **Privacidade.** Nenhuma telemetria é enviada ao projeto. A IA na nuvem fica desativada por padrão.

## Segurança desde a concepção

- **A IA nunca autoriza.** A IA pode sugerir ou reescrever. Não pode conceder escopo, aprovar nem executar nada.
- **Controles humanos.** Verificações intrusivas precisam da aprovação de uma pessoa identificada; o nível mais
  rígido e a contenção real precisam de duas pessoas diferentes.
- **Falha segura.** Uma configuração ou um registro ausente, ilegível ou adulterado significa "não": o modo real
  volta para a simulação, e um registro que não corresponde mais ao seu selo interrompe as atualizações da sala de
  crise.
- **Uma única ação automática, bem limitada.** Somente se você ativar: quando alguém usa uma isca registrada,
  Axoltek pode desativar essa isca e bloquear por pouco tempo o endereço externo que a usou. Qualquer outra ação
  espera pelas pessoas.
- **Sem telemetria.** Axoltek não envia nada ao projeto. Além dos sistemas que você analisa e dos conectores que
  configura, os dados só saem do seu computador por canais que você ativa: a IA na nuvem (desativada por padrão),
  seus próprios canais de alerta (por exemplo, ntfy) e os downloads de inteligência de ameaças, de dados de
  vulnerabilidades e de modelos de IA.
- **Política de segurança de conteúdo (CSP) rígida.** O aplicativo e os relatórios não carregam scripts, fontes nem
  CDNs externos.
- **Parada de emergência.** Um botão interrompe uma execução e recusa novas até que uma pessoa o libere.

Como relatar uma vulnerabilidade: [`SECURITY.md`](SECURITY.md) (resumo em português) e
[`SECURITY.md`](../../../SECURITY.md) (versão em inglês, que prevalece).

## Início rápido

Use Axoltek somente em sistemas que são seus ou que você tem permissão por escrito para avaliar.

Você precisa do Python 3.11 ou posterior. Veja [`INSTALL.md`](../../../INSTALL.md) para a configuração inicial, feita
uma única vez.

**Windows:** clique duas vezes em `easy-gui.bat`.

**macOS / Linux:**

```bash
bash easy-gui.sh
```

O aplicativo abre no seu navegador por meio de um link de acesso privado que funciona uma única vez. Todo o resto
(escopo, aprovadores, janela de testes, aprovações) acontece dentro do aplicativo. Celulares e tablets acessam o
Axoltek em um endereço que você configura no aplicativo. Por padrão, o serviço de alertas escuta apenas neste
computador; leia as [limitações conhecidas](../../../DISCLAIMER.md#known-limitations) antes de torná-lo acessível a partir de um celular.

A análise de postura e os relatórios funcionam no Windows, macOS e Linux. Por enquanto, a contenção real precisa do
Windows, porque o cofre de segredos dos conectores só funciona no Windows.

- Instalar e verificar as ferramentas: [`INSTALL.md`](../../../INSTALL.md)
- Sua primeira avaliação, passo a passo: [`QUICKSTART.md`](../../../QUICKSTART.md)
- Guias do usuário em linguagem simples: [`docs/user/`](../../user/README.md)
- O guia completo (arquitetura, modelos de escopo, modelo de segurança, uso pelo console; em inglês): [`docs/GUIDE.md`](../../GUIDE.md)

## Conformidade

Axoltek ajuda sua organização a reunir evidências e encontrar lacunas no caminho para a sua própria auditoria. Ele
mapeia os achados para os controles dos frameworks e reúne as evidências para um auditor. Não é uma opinião de
auditoria, nem uma atestação, nem uma certificação, e usá-lo não faz ninguém atender a uma norma. A posição honesta,
esquema por esquema (em inglês):
[`docs/COMPLIANCE-AND-CERTIFICATIONS.md`](../../COMPLIANCE-AND-CERTIFICATIONS.md).

## Licenças em resumo

O código, a documentação e os dados próprios do Axoltek são licenciados sob a
[Apache License 2.0](../../../LICENSE) (`Apache-2.0`).

| Tema | O que se aplica |
|---|---|
| Usar, alterar e compartilhar o código | Permitido para qualquer finalidade, inclusive uso comercial, gratuitamente, sob a [Apache License 2.0](../../../LICENSE) |
| Ao compartilhar cópias ou versões alteradas | Inclua o [`LICENSE`](../../../LICENSE), mantenha os avisos de direitos autorais, patentes, marcas e atribuição e o arquivo [`NOTICE`](../../../NOTICE), e marque os arquivos que você alterou |
| O nome, o logotipo e o mascote do Axoltek | Reservados: são marcas da Axoltek, e todos os direitos sobre elas são reservados. A Apache License não concede nenhum direito de usá-las (seção 6), exceto para descrever a origem da obra e reproduzir o arquivo `NOTICE`. Consulte o [`TRADEMARKS.md`](../../../TRADEMARKS.md) |
| Materiais de marca (banner, ilustrações, vídeo de apresentação, arquivos do logotipo) | Reservados (todos os direitos reservados): [`LICENSES/LicenseRef-Axoltek-Brand-Assets.txt`](../../../LICENSES/LicenseRef-Axoltek-Brand-Assets.txt). Você pode exibi-los sem alterações em uma cópia não alterada deste repositório, ou em notícias, resenhas, educação ou pesquisa, e pode exibir e compartilhar o logotipo tal como o Axoltek sem alterações o mostra no aplicativo e nos seus relatórios. Para qualquer outro uso, escreva para `brand@axoltek.net` |
| Componentes e dados de terceiros | Cada um mantém a sua própria licença: [`THIRD-PARTY-NOTICES.md`](../../../THIRD-PARTY-NOTICES.md) |
| Firmware do dispositivo portátil Axoltek | Não está neste repositório e não é coberto pela Apache License 2.0: é proprietário e não publicado |

O Axoltek é fornecido "no estado em que se encontra" ("AS IS"), sem garantia, conforme as seções 7 e 8 da licença;
consulte o [`DISCLAIMER.md`](../../../DISCLAIMER.md). Para dúvidas sobre uso empresarial, suporte ou parcerias, consulte o
[`SUPPORT.md`](../../../SUPPORT.md) (`licensing@axoltek.net`).

*Este resumo não é aconselhamento jurídico; prevalece o texto em inglês do [`LICENSE`](../../../LICENSE).*

## Contribuir

Contribuições são bem-vindas, e o repositório oficial é mantido com curadoria pelos mantenedores do Axoltek.

- Somente os mantenedores fazem merge das pull requests, a seu critério; eles podem recusar ou fechar qualquer pull
  request.
- Abra primeiro uma issue para novas funções, novas dependências, mudanças em um controle de segurança ou outras
  mudanças grandes. Correções pequenas, documentação e traduções podem ir direto para uma pull request.
- As contribuições são aceitas sob a Apache License 2.0 e um
  [Contributor License Agreement](../../../CLA.md) (CLA, versão 2.0) curto e simples: você mantém os direitos autorais do
  seu trabalho e concede ao Axoltek uma licença ampla para usá-lo, inclusive em versões futuras. Aceite-o marcando a
  caixa no modelo do pull request. Cada commit também precisa de uma linha DCO `Signed-off-by:`.
- Pull requests automatizadas ou sem supervisão (sincronizações de espelhos, refatorações por bots, agentes de IA sem
  supervisão) são fechadas sem revisão. A única exceção são as atualizações do Dependabot do próprio projeto.
- Você pode fazer um fork do repositório sob a Apache License 2.0. Se você distribuir ou publicar
  uma versão alterada, ela deve usar um nome próprio e remover ou substituir os materiais de marca. Nenhum fork, espelho ou sincronização é uma fonte oficial do Axoltek, e as alterações só voltam
  por meio de um pull request normal e revisado.

Ajuda com as [limitações conhecidas](../../../DISCLAIMER.md#known-limitations) é especialmente bem-vinda.

Leia o resumo em português [`CONTRIBUTING.md`](CONTRIBUTING.md) e, em inglês,
[`CONTRIBUTING.md`](../../../CONTRIBUTING.md), [`GOVERNANCE.md`](../../../GOVERNANCE.md) e o
[`CODE_OF_CONDUCT.md`](../../../CODE_OF_CONDUCT.md). Dúvidas e ajuda: [`SUPPORT.md`](../../../SUPPORT.md).

## Segurança

Relate vulnerabilidades de forma privada, pelo relato privado de vulnerabilidades do GitHub ou em
`security@axoltek.net`, nunca em uma issue pública. Detalhes e prazos de resposta: [`SECURITY.md`](SECURITY.md)
(resumo) e [`SECURITY.md`](../../../SECURITY.md) (inglês).

## Traduções

O texto em inglês é o que prevalece. Os outros nove idiomas são traduções automáticas que ainda não foram revisadas
por falantes nativos; correções são muito bem-vindas. Somente as versões em inglês de [`LICENSE`](../../../LICENSE),
[`NOTICE`](../../../NOTICE), [`CLA.md`](../../../CLA.md), [`TRADEMARKS.md`](../../../TRADEMARKS.md), [`DISCLAIMER.md`](../../../DISCLAIMER.md) e dos
textos de licença em [`LICENSES/`](../../../LICENSES/) são vinculantes; os resumos
traduzidos são oferecidos por conveniência e, se houver diferença, prevalece o texto em inglês. Como ajudar:
[`TRANSLATING.md`](../TRANSLATING.md).

## Marcas

Axoltek(TM), o logotipo e o mascote axolote são marcas não registradas do Axoltek. A Apache License 2.0 não concede
direitos de marca. Você pode fazer um fork deste repositório; se distribuir uma versão alterada, marque os arquivos
alterados, dê a ela um nome diferente que não cause confusão, remova ou substitua os materiais de marca e mantenha o
arquivo [`NOTICE`](../../../NOTICE). Os demais nomes de produtos são marcas de seus proprietários, usados apenas para
indicar com o que o Axoltek funciona; nenhuma afiliação ou endosso está implícito. Consulte o
[`TRADEMARKS.md`](../../../TRADEMARKS.md).

---

<p align="center"><sub>© 2026 Axoltek (axoltek.net) e colaboradores · <a href="https://www.axoltek.net">www.axoltek.net</a> · Licenciado sob a <a href="../../../LICENSE">Apache License 2.0</a>. Fornecido "no estado em que se encontra" ("AS IS"), sem garantia; consulte <a href="../../../DISCLAIMER.md">DISCLAIMER.md</a>. Nada aqui é aconselhamento jurídico.</sub></p>
