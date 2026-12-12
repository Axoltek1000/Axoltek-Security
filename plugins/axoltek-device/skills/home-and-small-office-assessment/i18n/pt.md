<!-- translation: lang=pt source=plugins/axoltek-device/skills/home-and-small-office-assessment/SKILL.md source-sha256=22dc27fe1604 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Avaliação de casa e pequeno escritório (`home-and-small-office-assessment`)

> Tradução automática para português de `SKILL.md`, pendente de revisão nativa. A versão em inglês é a de referência. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês.

Esta skill cobre duas tarefas:

1. **Uma verificação de segurança à medida de uma casa ou de um pequeno escritório.** Curta, de Nível 1 (somente leitura), explicada em palavras do dia a dia, com algumas correções claras em vez de uma longa lista técnica.
2. **Smart Home Assist.** O dispositivo portátil Axoltek pode funcionar como controle remoto da TV, do projetor, do ventilador, das luzes e da bomba de calor do próprio usuário. Esta skill explica como isso funciona e, acima de tudo, as regras de segurança para o envio de sinais.

**Pré-requisitos:** `scope-and-authorization` aprovado (o usuário é dono da casa ou do escritório, ou tem autorização por escrito) e trabalho sob `safety-ruleset`. Nunca peça nem guarde dados sobre as pessoas que moram ou trabalham no local. Em tudo o que escrever (achados, exemplos, testes, documentação), use nomes genéricos como "Casa 1", "Sala", "TV 1"; nunca nomes reais, endereços, nomes de redes nem uma descrição da família de alguém.

## Parte 1: a verificação da casa ou do pequeno escritório

### Passo 1: escolher o perfil

Use `tools/axoltek/profiles.py` (`recommend_profile(seats, ...)`) com `data/org-profiles.json` e confirme a escolha com o usuário:

| Perfil | Quando | Variantes de relatório | Frameworks | Varredura |
|---|---|---|---|---|
| `home` | Uma casa de família | `home-plain-language`, `it-admin-monday` | NIST CSF 2.0 | Rápida |
| `small-office` | Cerca de 1 a 20 postos | `executive`, `it-admin-monday` | NIST CSF 2.0, ASD Essential Eight, CIS Controls v8 | Rápida |

Os dois perfis têm todos os conectores externos desligados (sem SIEM, EDR, sistema de tickets ou notificações) e ficam no Nível 1 por padrão. A aplicação automática de atualizações limita-se a estações de trabalho e notebooks, dentro de uma janela aprovada; a contenção e a dissimulação (deception) não estão disponíveis.

### Passo 2: executar as verificações (encaminhar para as skills especializadas)

| Área | Encaminhar para | Casa | Pequeno escritório |
|---|---|---|---|
| O que está na rede (incluindo aparelhos de casa inteligente) | `asset-discovery` | Sim | Sim |
| Configurações do Wi-Fi e do roteador | `wifi-assessment`; com o dispositivo, `axoltek-device-and-rf-assessment` | Sim | Sim |
| Fraquezas conhecidas e atualizações faltantes | `vulnerability-scanning`, `patch-and-eol-review` | Sim | Sim |
| Smart TVs, câmeras, tomadas e outros aparelhos IoT | `ot-ics-and-iot-security` (parte de IoT) | Sim | Sim |
| Domínio de e-mail (SPF, DKIM, DMARC) | `email-and-domain-security` | Se a casa tiver um domínio próprio | Sim |
| Segredos e senhas vazados | `secrets-and-exposure-scanning`, `password-and-credential-audit` | Sim | Sim |
| Ferramentas e agentes de IA em uso | `ai-llm-and-agentic-posture` | Sim | Sim |
| Contas Microsoft 365 / Google | `entra-m365-review` | Opcional | Sim |
| O que a internet consegue ver | `external-exposure-and-ddos-resilience` | Opcional | Sim |
| Backups e ransomware | `backup-and-ransomware-resilience` | Opcional | Sim |
| Prestadores de TI externos e aplicativos | `third-party-and-saas-risk` | Não | Sim |

Tudo o que não for verificado é indicado como **"Não avaliado"**, nunca como aprovado.

### Passo 3: relatar em palavras simples

Gere a variante `home-plain-language` para uma casa e `executive` para um pequeno escritório, cada uma com `it-admin-monday` para quem fizer as correções (`report-cli-and-variants`, `posture-report-generator`). Comece pelas três a cinco correções mais importantes, diga quanto tempo leva cada uma e evite jargão. Se o usuário tiver usado o dispositivo, o relatório inclui também a seção Smart Home Assist (Parte 2, passo 5).

## Parte 2: Smart Home Assist (controles remotos da casa)

O firmware do dispositivo é proprietário e não está neste repositório (não é publicado e não é coberto pela Apache License 2.0). Tudo o que segue diz respeito ao lado aberto da plataforma, em `tools/axoltek/home/`, e à página do guia do dispositivo `docs/axoltek-tutorial/<lang>/infrared.md`. O lado do PC nunca envia um sinal: ele verifica, prepara e carrega por USB, e **cada envio é um clique físico na roda do dispositivo**.

### Passo 1: as regras de segurança (diga-as sempre ao usuário)

Estas regras são impostas no dispositivo e replicadas no PC por `home/txgate.py` (`policy`, `pair_gate`), `home/region.py` e `home/raw_policy.py`. Nunca ofereça uma forma de as contornar e nunca descreva uma solução alternativa.

- **Nunca: segurança e acesso.** Alarmes, equipamentos de segurança de vida, portões, portas de garagem, fechaduras e veículos nunca transmitem e nunca são emparelhados. Os seus controles remotos são classificados como de segurança, e os seus sinais brutos nunca são salvos nem compartilhados.
- **Aquecedores: só DESLIGAR, a partir de qualquer lugar que não seja a página do aparelho.** A partir da GUI, de cenas, de varreduras e de qualquer outro caminho, aquecedores, lareiras a gás, cobertores elétricos, aparelhos de cozinha, chaleiras, secadoras de roupa e ferros de passar só podem ser **desligados**, com um código OFF discreto verificado. Para ligar um deles é preciso um clique físico na roda, na página desse aparelho no dispositivo, feito por alguém que consiga ver o aparelho. Aquecedores de água, carregadores de veículos elétricos e bombas exigem esse clique físico em cada envio.
- **Bombas de calor / ar-condicionado** são a classe "clima": o estado completo (modo, temperatura de 16 a 31 C) só a partir do tela do controle da bomba de calor no dispositivo, com um clique físico. Varreduras e cenas continuam só para DESLIGAR. Não existe temporizador para LIGAR nem agendamento; apenas o temporizador de desligar do próprio aparelho.
- **Clicar para enviar.** Nesta versão não há envios agendados, pela LAN, por MQTT, pelo Home Assistant, por controle remoto web nem por repetidor. Um envio digitado na GUI exige uma confirmação digitada.
- **O emparelhamento com receptores de rádio** está desligado nesta versão e, mesmo quando ativado, serve apenas para unidades de clima, ventiladores, luzes, tomadas, persianas e campainhas, depois de um aviso, de uma confirmação digitada e do botão PROG / aprender no aparelho.
- **Região de transmissão.** Os envios Sub-GHz são verificados contra a lista de bandas da região (por exemplo, 315 MHz é recusado na Nova Zelândia). A região só pode ser alterada pelo cabo USB: digite o nome da região e depois clique na roda do dispositivo. Uma região diferente do país de residência aparece como um item Médio no relatório.
- Use-o apenas no equipamento do próprio usuário. Leia [docs/LEGAL.md, seção 3](../../../../../docs/LEGAL.md) com o usuário antes do primeiro envio.

### Passo 2: adicionar um controle remoto

No painel **Controles da casa (Encontrar meu código, importar, controles instalados)** da GUI, com o dispositivo ligado por USB:

- **Encontrar meu código:** escolha o aparelho e a marca (ou "não sei a marca") e clique em **Iniciar no dispositivo**. O dispositivo mostra um candidato de cada vez; o usuário clica na roda para o enviar e responde SIM ou NÃO no dispositivo. Ele nunca avança sozinho. SIM guarda o controle remoto completo.
- **Importar códigos de um arquivo:** escolha **Formato**, **Tipo de aparelho**, **Origem do arquivo** e **Nome**, escolha o arquivo de códigos (no máximo 512 KB), clique em **Verificar arquivo** e depois em **Instalar no dispositivo**. Verificar e instalar nunca enviam nada. Os arquivos JSON de clima são salvos apenas para aprendizagem; em vez disso, use o controle da bomba de calor no dispositivo.
- **Bomba de calor / ar-condicionado:** no dispositivo, `5. Infrared > 2. Universal Remote > Heat pump / AC > Full remote set-up`: escolha a marca e depois um teste de OFF por família de modelos. Se nenhum funcionar, use Learn a remote (os botões aprendidos da bomba de calor continuam só para DESLIGAR).
- **Divisões e alcance:** coloque um controle remoto em uma divisão (Sala, Quarto, Escritório e assim por diante) e use o **Teste de alcance infravermelho (1, 3 e 5 m)** para confirmar que ele alcança o aparelho a partir do lugar onde o usuário se senta.

### Passo 3: licenças e origem dos códigos

`home/bundle.py` decide o que pode ser compartilhado ou distribuído:

- **IRDB CSV** tem uma licença própria restritiva: o usuário precisa marcar "Obtive este arquivo por conta própria e vou usá-lo apenas nos meus próprios dispositivos". Os dados IRDB nunca são distribuídos, exportados nem compartilhados.
- Os arquivos de origem desconhecida ("importação do usuário") ficam apenas no PC e no dispositivo do usuário. Os códigos que o usuário aprendeu no dispositivo contam como dele.
- A biblioteca de controles universais distribuída em `tools/axoltek/home/data/universal/` indica a origem e a licença de cada conjunto em `PROVENANCE.csv` e `NOTICE.txt`.

### Passo 4: ferramentas do mantenedor (nunca baixam nada)

- `python -m axoltek.home.libdata --check` executa as verificações de lançamento da biblioteca distribuída.
- `python -m axoltek.home.libbuild --out <dir> ...` reconstrói a biblioteca a partir de clones git locais feitos pelo mantenedor; as fontes são lidas como dados não confiáveis e `--exclude-licence GPL-3.0-only` gera uma versão só com licenças permissivas.
- `python -m axoltek.home.pack verify <file.axopack>` verifica um pacote de biblioteca assinado (`build` e `keygen` são apenas para o mantenedor; a chave privada fica offline). O dispositivo recusa todos os pacotes até que o mantenedor tenha criado uma chave de lançamento, e um pacote nunca contém classes de aparelhos de aquecimento nem de segurança.
- `python -m axoltek.home.menu_manifest` verifica se as tabelas de menus do dispositivo correspondem a `home/menu_manifest.json`.

### Passo 5: o que chega ao relatório

`home/report_log.py` guarda linhas em `<engagement>/assets/home-assist-log.jsonl`: alterações de região, emparelhamentos, envios recusados (apenas a contagem), estado do armazenamento do dispositivo e um relógio do dispositivo não acertado. Cada linha passa primeiro por `raw_policy.sanitize_record()`, por isso nenhum tempo de sinal bruto chega alguma vez ao registro ou ao relatório. O modelo do relatório mostra-as como a seção Smart Home Assist. Os veredictos das capturas do dispositivo passam por `axoltek-device-and-rf-assessment`.

## Executar com o Axoltek

- **Caminho na GUI:** seletor de perfil da organização (`home` ou `small-office`), depois o fluxo normal de varredura e relatório; para o Smart Home Assist, o painel **Controles da casa** na aba Sem Fio (`home.title`).
- **Guia do dispositivo:** `docs/axoltek-tutorial/<lang>/infrared.md` (Encontrar meu código, importação, controles da casa, bomba de calor / ar-condicionado, divisões).
- **Resultados:** os achados e o relatório do trabalho; `assets/home-assist-log.jsonl`.
- **Nível:** a verificação é de Nível 1. Cada envio é uma ação do usuário no dispositivo e nunca é automatizado.
- **Legal:** [docs/LEGAL.md, seção 3](../../../../../docs/LEGAL.md) (rádio e transmissão) e seção 9 (licença do dispositivo e do firmware).

---

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela a seguir. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `home.title` | Home remotes (Find my code, import, installed remotes) | Controles da casa (Encontrar meu código, importar, controles instalados) |
<!-- labels:end -->
