<!-- translation: lang=pt source=plugins/assessment-orchestrator/skills/distributed-scanning/SKILL.md source-sha256=a98bcdb3ebbb status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Varredura distribuída (vários locais, um relatório)

> Tradução automática para português; revisão nativa pendente. A versão de referência é o `SKILL.md` em inglês. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês. O texto exato de cada rótulo da GUI citado aqui está na tabela "Rótulos da GUI" no final deste arquivo.

Algumas redes não podem ser vistas a partir de um único lugar: uma sede, uma VLAN do data center e uma filial, cada uma atrás do seu próprio firewall. A varredura distribuída coloca um pequeno computador **coletor** dentro de cada segmento e mantém um **agregador** no centro. Cada coletor executa o engajamento normal e protegido para a sua parte do escopo. O agregador apenas lê o que os coletores enviam, verifica que nada foi alterado pelo caminho e monta um único relatório.

**Pré-requisitos:** `scope-and-authorization` foi aprovado para **todo** o ambiente e o escopo mestre está assinado por uma pessoa. Cada coletor obedece ao `safety-ruleset` exatamente como em uma execução local.

## A ideia de segurança em uma linha

A distribuição **divide** o escopo autorizado; nunca o **alarga**. Uma fatia que indique qualquer endereço fora do escopo mestre faz recusar toda a divisão, sem saída parcial. Depois, o guard de cada coletor aplica a sua fatia como qualquer escopo local.

O que passa sem alterações para cada coletor: a lista de exclusões do escopo, o limite de taxa, a janela de testes e os períodos de bloqueio, a retenção, a governança de Nível 3, o sinalizador `STOP` (por coletor), o controle da coleta com credenciais (`credentialedScope`, o registro `authorization` e a escolha de frameworks) e o log de evidências apenas de acréscimo e encadeado por hash.

O que nunca viaja em uma fatia nem em um pacote: senhas, chaves ou frases secretas. O operador de cada coletor introduz os dados de login para a sua própria execução, na GUI ou no seu próprio terminal. Nunca os peça no chat.

## Como funciona

1. **Planeje a divisão.** Escreva `scope.master.json` (esquema `axoltek.distributed-scope/1`): todo o ambiente autorizado mais uma lista `collectors` que dá a cada coletor um `id`, uma etiqueta `site` e os seus `inScopeCidrs` / `inScopeHosts`. Uma pessoa o revisa.
2. **Aprove as identidades dos servidores uma vez, centralmente (apenas verificações Linux com credenciais).** As chaves de host SSH são aprovadas no engajamento mestre. A divisão entrega a cada coletor apenas as chaves aprovadas dos seus próprios hosts e vincula esse arquivo à fatia assinada, por isso um arquivo de chaves trocado pelo caminho interrompe o coletor SSH. Um coletor cuja fatia veio com chaves não pode aprovar chaves novas localmente: aprove no mestre e divida de novo.
3. **Divida e assine.** `New-CollectorScope.ps1` escreve um `<id>/scope.json` por coletor e, com `-SignWith`, assina cada um com a chave do operador, para que o guard do coletor verifique a assinatura antes de executar. Assine sempre: uma pasta de fatia não assinada pode ser adulterada pelo caminho.
4. **Execute cada coletor.** Copie a fatia para o coletor e execute lá o engajamento normal (GUI ou `run-engagement.ps1`). As regras de nível aplicam-se por coletor: as tarefas de Nível 2 precisam da aprovação humana do próprio coletor.
5. **Exporte um pacote assinado.** `Export-CollectorBundle.ps1` empacota o engajamento concluído (fatia do escopo, cadeia e arquivos de evidência, ativos, achados, log de atividade) em um único `.tgz` e assina o seu manifesto com a chave do coletor. Recusa-se a escrever em uma pasta sincronizada com a nuvem.
6. **Mova os pacotes offline.** Copie os arquivos `.tgz` para o agregador em mídia removível ou por outra transferência de arquivos aprovada. Ainda não existe um transporte de rede entre os coletores e o agregador.
7. **Agregue.** `Invoke-Aggregator.ps1` verifica a assinatura de cada pacote com a chave pública fixada desse coletor, verifica de novo o hash do conteúdo, percorre a cadeia de hash das evidências e calcula de novo o hash de cada arquivo. Um pacote que falhe qualquer verificação é **posto em quarentena** e deixado fora do relatório, e o código de saída é diferente de zero. Os pacotes bons são combinados por coletor (`evidence/collectors/<id>/`, `assets/<id>/` e arquivos `findings/<id>__<name>`), a cadeia de cada coletor é mantida byte a byte e o agregador escreve por cima a sua própria cadeia de ponteiros. Depois executa a correspondência de vulnerabilidades offline sobre os dados combinados (sem contatar alvos) e monta um único relatório com uma seção de cobertura por coletor.

## Relatório honesto

- Diga que coletores foram aceitos e quais foram postos em quarentena, e porquê. Um local em quarentena **não foi avaliado** neste relatório; não está "limpo".
- As "faixas avaliadas" combinadas são a união do que os coletores realmente executaram, nunca o escopo mestre por padrão.
- Os hosts que um coletor encontrou fora da sua fatia ficam como **propostas** nesse coletor. Para cobri-los, uma pessoa alarga o mestre e divide de novo.
- Uma assinatura mostra que um pacote veio de quem tem a chave desse coletor e que não foi alterado depois. Não prova que o próprio computador coletor era confiável.

## Execute com o Axoltek

**Caminho na GUI.** Ainda não há cartão de varredura distribuída na GUI. Cada coletor usa a GUI normal para a sua própria execução (**01 · Escopo & Engajamento**, `gui.card_scope`, id de ajuda `scope`; **Executar Avaliação de Segurança**, `gui.btn_run`, id de ajuda `run.controls`), com a sua fatia copiada como o `scope.json` do engajamento. Hoje, a divisão, a exportação e a agregação são etapas de linha de comando.

**CLI.** Execute a partir da raiz do repositório (os comandos `python -m` a partir de `tools/`):

| Etapa | Comando |
|---|---|
| Dividir o escopo mestre (falha de forma segura) e assinar cada fatia | `./tools/runner/New-CollectorScope.ps1 -MasterPath <master>/scope.master.json -OutDir <slices folder> -SignWith <operator key PEM> -PromptPassphrase` |
| A mesma divisão sem assinatura (apenas laboratório) | `python -m axoltek.distributed.scope_split <master>/scope.master.json <slices folder>` |
| Executar em cada coletor: planejar e depois executar | `./tools/runner/run-engagement.ps1 -EngagementDir <folder> -ScopePath <folder>/scope.json`, depois adicione `-Execute` |
| Exportar o pacote assinado em cada coletor | `./tools/runner/Export-CollectorBundle.ps1 -EngagementDir <folder> -CollectorId <id> -OutDir <bundle folder> -Site <site label> -KeyPath <collector key PEM> -PromptPassphrase` |
| Verificar um pacote antes de enviá-lo | `python -m axoltek.distributed.bundle verify --bundle <file>.tgz --collector-id <id> --pubkey <collector public key PEM>` |
| Agregar e montar um relatório | `./tools/aggregator/Invoke-Aggregator.ps1 -TrustFile <collectors.trust.json> -MergedDir <merged folder> -RenderHtml <bundle1>.tgz <bundle2>.tgz` |
| Verificar qualquer cadeia de evidências | `python -m axoltek.distributed.chain_verify <folder>/evidence/evidence-manifest.jsonl` |
| Execução de treino com dados fictícios (sem varreduras, não é um entregável) | `python -m axoltek.distributed.demo <empty practice folder>` |

O arquivo de confiança lista a chave pública de cada coletor: `{"schema": "axoltek.collector-trust/1", "collectors": [{"id": "<id>", "pubkey": "<path to .pem>"}]}`. Ainda não existe um comando para gerar chaves: crie as chaves Ed25519 do coletor e do operador com as ferramentas de chaves habituais da sua organização e mantenha as chaves privadas fora de pastas compartilhadas ou sincronizadas. Nunca use `-AllowUnsigned` nem `-DemoMode` em um engajamento real.

**Onde as coisas ficam.** Fatias: `<slices folder>/<id>/scope.json` (mais `scope.json.sig` e, quando as chaves foram aprovadas no mestre, o `credentialed/ssh-host-keys.json` filtrado). Pacotes: `<bundle folder>/collector-<id>-<engagement>-<time>.tgz`. Engajamento combinado: `<merged folder>/evidence/collectors/<id>/evidence-manifest.jsonl` (cada cadeia original), `<merged folder>/evidence/evidence-manifest.jsonl` (a cadeia de ponteiros do agregador) e o relatório em `<merged folder>/report/`.

**Nível.** Dividir, exportar, verificar e agregar não tocam em nenhum alvo e não precisam de nível. Cada execução de coletor é de Nível 1, 2 ou 3, sob a sua própria fatia e as suas aprovações.

**Como verificar.** `New-CollectorScope.ps1` recusa, sem nenhuma saída, quando alguma fatia vai além do mestre. `Invoke-Aggregator.ps1` termina com código diferente de zero quando algum pacote foi posto em quarentena; leia a sua saída JSON (`accepted` e `quarantined`; cada entrada em quarentena lista os seus `errors`). A seção de integridade das evidências do relatório mostra a cadeia de cada coletor aceito como intacta. `chain_verify` e `bundle verify` só terminam com `0` quando tudo está correto.

---

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela abaixo. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

## Rótulos da GUI

A tabela a seguir mostra os rótulos exatos que a interface do Axoltek exibe em português.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Escopo & Engajamento |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Escopo & Engajamento |
| `gui.btn_run` | Run Security Assessment | Executar Avaliação de Segurança |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Executar, Parada de Emergência e Começar do Zero |
<!-- labels:end -->
