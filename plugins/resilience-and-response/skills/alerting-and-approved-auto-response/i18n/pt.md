<!-- translation: lang=pt source=plugins/resilience-and-response/skills/alerting-and-approved-auto-response/SKILL.md source-sha256=1cf5dd0ef97b status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Alertas e resposta automática aprovada

> Tradução para português de `SKILL.md` (skill `alerting-and-approved-auto-response`). A versão em inglês é a de referência. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês.

Um alerta que ninguém vê é desperdiçado, e um bloqueio automático que derruba o gateway do escritório é pior do que o ataque. Esta skill configura um pequeno serviço de alertas que avisa rapidamente as pessoas certas, permite que duas delas aprovem uma resposta pelo celular e só age sozinho em um único caso, restrito e reversível, que uma pessoa identificada ativou.

**Pré-requisitos:** o escopo foi aprovado, a pasta do trabalho existe e você trabalha sob `safety-ruleset`. Ler o status, verificar o log de auditoria e enviar uma notificação de teste são Nível 1. Executar o serviço para que ele receba alertas é Nível 2 (ele escuta na rede e envia mensagens). Qualquer contenção de um ativo real é Nível 3 e passa por `containment-and-dfir`.

## Como funciona

- **Recepção.** As fontes de SIEM e de canários assinam cada requisição (HMAC com data/hora e nonce); o dispositivo portátil assina com a sua própria chave de dispositivo. Requisições sem assinatura, repetidas, grandes demais ou malformadas são rejeitadas. Há limites de taxa.
- **As notificações** levam exatamente cinco campos: o id curto do trabalho, a gravidade, a classe do evento, o id do pacote e um link. Nomes de host, nomes de usuário, endereços IP e valores de iscas nunca podem chegar a um canal de terceiros. O SMTP usa sempre STARTTLS.
- **Aprovações.** Uma proposta de contenção vira um pacote com um SHA-256. Cada aprovador recebe o seu próprio link de uso único (por padrão, 2 horas, nunca mais do que o pacote de 4 horas). Abrir o link apenas mostra uma página de confirmação; aprovar exige que o aprovador digite o seu nome e um motivo, e três tentativas erradas invalidam o link. Duas pessoas identificadas e diferentes tornam o pacote APPROVED; em seguida, os controles de contenção decidem e, no máximo, é gravado um pacote de execução para que uma pessoa o despache.
- **Regra das duas pessoas na inicialização.** O serviço se recusa a iniciar se os aprovadores não forem duas pessoas reais diferentes ou se compartilharem um canal.
- **Resposta automática de iscas (desativada por padrão).** Apenas quando uma pessoa identificada a ativou, com o seu nome e a data, em `scope.json` ou `alerting.json`. Ela pode fazer apenas duas coisas: desativar o objeto-isca indicado no registro de iscas (nunca uma conta ou um host citado no alerta) e bloquear um endereço de origem externo por 1 hora, renovável uma vez, nunca além de 2 horas. Gateways, servidores DNS, controladores de domínio, hosts que nunca devem ser tocados, redes dos aprovadores, endereços privados e de loopback nunca são bloqueados. Os bloqueios vencidos são removidos e a remoção é verificada; uma remoção não verificada gera um alerta urgente até que uma pessoa a confirme.
- **Auditoria.** Cada evento vai para um log encadeado por hash, cuja cabeça fica ancorada no manifesto de evidências; assim, edições ou exclusões são detectadas.

## Registrar os achados

Registre as lacunas de preparação em `engagement/findings/` (esquema de `risk-scoring`): alertas sem caminho até uma pessoa, apenas um aprovador, aprovadores que compartilham um celular ou um canal, nenhuma notificação de teste no último exercício. Referências de frameworks: NIST CSF 2.0 DE.AE / RS.CO, CIS Control 17. Uma notificação que você viu chegar é confirmada; uma que se supõe funcionar é `candidate`.

## Salvaguardas

- Nunca ative por conta própria a execução real (`execution.live`) nem a resposta automática de iscas. Ambas exigem a decisão de uma pessoa identificada, registrada com o seu nome e a data.
- Nunca invente nomes de aprovadores e nunca deixe uma mesma pessoa ocupar as duas vagas de aprovador.
- Os segredos (segredos HMAC do SIEM, tokens do ntfy, URLs de webhook, a chave do dispositivo) ficam em variáveis de ambiente indicadas pelas chaves `*Env` ou na pasta do trabalho ignorada pelo git. Nunca peça ao usuário que os cole no chat e nunca repita uma chave de dispositivo que a ferramenta mostrou.
- Vincule o serviço ao loopback, a menos que o usuário precise explicitamente de um vínculo à LAN e tenha definido `service.allowNonLoopbackBind` como true.
- Combine com `deception-and-canary-tokens` (o que são as iscas) e `containment-and-dfir` (o que faz um pacote aprovado).

## Execute com o Axoltek

**Caminho na GUI.** Abra a GUI (`easy-gui.bat` no Windows, `./easy-gui.sh` no Linux/macOS) e abra o painel **Alertas e aprovações** (`dev28.alert_title`, id de ajuda `rf.alerting`) no cartão **Ferramentas de Wi-Fi, rede e rádio** (`dev28.card_title`, id de ajuda `rf.v28`).

1. Clique em **Atualizar** (`dev28.refresh`). O painel mostra se o serviço está em execução, o seu endereço, os dispositivos vinculados, os aprovadores e se está em simulação (dry run) ou em modo real.
2. A plataforma nunca inicia o serviço por você. Copie o comando de inicialização que o painel mostra (**Copiar**, `dev28.copy`) e execute-o em um terminal.
3. Com o dispositivo portátil pareado por USB, **Vincular o dispositivo ao serviço de alertas** (`dev28.alert_link`) cria a chave do dispositivo e a entrega ao dispositivo pelo cabo. **Enviar evento de teste** (`dev28.alert_test`) verifica o caminho de ponta a ponta.
4. **Pedidos de contenção aguardando duas pessoas aprovarem** (`dev28.alert_pending`) lista os pacotes abertos. Os links de aprovação nunca são mostrados aqui; vão apenas para o celular de cada aprovador.
5. **Resposta automática quando uma isca é tocada** (`dev28.alert_decoy`) é somente leitura.

**CLI.** Primeiro copie `data/alerting/alerting.template.json` para `engagement/alerting.json` e substitua cada valor `REPLACE` por nomes reais e tópicos aleatórios longos. Depois, a partir da pasta `tools`:

| Tarefa | Comando |
|---|---|
| Verificar a configuração, as adesões, os bloqueios e os pacotes | `python -m axoltek.alerting status --engagement ../engagement` |
| Enviar uma notificação de teste para todos os canais (ou para um) | `python -m axoltek.alerting test-notify --engagement ../engagement --channel ntfy-approver-1` |
| Iniciar o serviço (loopback por padrão) | `python -m axoltek.alerting serve --engagement ../engagement` |
| Vínculo à LAN (também exige a adesão na configuração) | acrescente `--bind <address> --port 8711` |
| Remover agora os bloqueios vencidos | `python -m axoltek.alerting sweep --engagement ../engagement` |
| Verificar o log de auditoria | `python -m axoltek.alerting verify --engagement ../engagement` |
| Uma pessoa confirma uma remoção de bloqueio não verificada | `python -m axoltek.alerting confirm-removal --engagement ../engagement --block-id <id> --by "<full name>" --note "<what you checked>"` |
| Criar uma chave de dispositivo sem a GUI | `python -m axoltek.alerting provision-device --engagement ../engagement --label handheld` |

`provision-device` mostra a chave uma única vez. Prefira o botão da GUI, que entrega a chave diretamente ao dispositivo. Se usar o comando, o usuário passa a chave ao dispositivo pelo link serial pareado; ela não deve ser colada no chat nem salva em nenhum outro lugar.

**Onde ficam os resultados.** `engagement/alerting.json` (configuração e chaves de dispositivo, ignorado pelo git), `engagement/alerts/packages/<PKG-ID>.json`, `engagement/alerts/approvals/tokens.json` (apenas hashes dos links), `engagement/alerts/state/blocks.json`, `engagement/alerts/audit.jsonl` e âncoras de auditoria em `engagement/evidence/evidence-manifest.jsonl`.

**Nível.** Nível 1 para `status`, `verify` e `test-notify`. Nível 2 para executar o serviço. Nível 3, com dois aprovadores identificados, para qualquer coisa que contenha um ativo real. A resposta automática de iscas é a única ação automática, e apenas depois da adesão de uma pessoa identificada.

**Como verificar.** `status` mostra `execution_live: false` e `decoy_auto_response: false`, a menos que alguém os tenha alterado deliberadamente, com os motivos listados. `serve` termina com o código 2 e explica o motivo se a regra das duas pessoas não for cumprida. `verify` retorna `"ok": true`. `test-notify` retorna `ok` para cada canal, e os aprovadores confirmam que a mensagem chegou.

---

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela a seguir. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `dev28.alert_title` | Alerts and approvals | Alertas e aprovações |
| `help.rf.alerting.title` | Alerts and approvals | Alertas e aprovações |
| `dev28.card_title` | Wi-Fi, network & radio tools | Ferramentas de Wi-Fi, rede e rádio |
| `help.rf.v28.title` | Wi-Fi, network and radio tools | Ferramentas de Wi-Fi, rede e rádio |
| `dev28.refresh` | Refresh | Atualizar |
| `dev28.copy` | Copy | Copiar |
| `dev28.alert_link` | Link device to alert service | Vincular o dispositivo ao serviço de alertas |
| `dev28.alert_test` | Send test event | Enviar evento de teste |
| `dev28.alert_pending` | Containment requests waiting for two approvers | Pedidos de contenção aguardando duas pessoas aprovarem |
| `dev28.alert_decoy` | Automatic response when a decoy is touched | Resposta automática quando uma isca é tocada |
<!-- labels:end -->
