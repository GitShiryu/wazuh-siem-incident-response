# Resposta a Incidente e Hardening: Minerador de Criptomoeda em SIEM Self-Hosted

**Tipo:** Estudo de caso real — incident response + remediação + hardening contínuo
**Ambiente:** Wazuh (SIEM open source) self-hosted via Docker, em servidor de produção
**Status:** Contido, causa raiz corrigida, hardening em andamento

> Nota: nomes de host, tokens, IPs internos e identificadores de outros sistemas
> foram removidos ou generalizados. IPs, hash de binário e endereço de carteira
> do atacante foram mantidos — são indicadores de comprometimento (IOCs) públicos,
> não dados privados.

---

## Resumo executivo

- Um minerador de Monero (XMRig) foi encontrado rodando **dentro do container do
  próprio Wazuh manager** — a ferramenta que deveria detectar esse tipo de
  intrusão foi, ela mesma, o vetor de entrada.
- Causa raiz: CVE crítica não corrigida (CVSS 9.9) + credenciais padrão de
  demonstração nunca trocadas + portas administrativas expostas à internet sem
  necessidade.
- Evidência de disco sugere que o binário malicioso ficou parado no filesystem
  por meses antes de começar a minerar ativamente — só foi notado quando o uso
  de CPU disparou.
- Contenção em minutos; remediação completa (rotação de credenciais, isolamento
  de portas, upgrade de versão maior, detecção contínua) em uma janela de
  trabalho subsequente, sem perda de dados.
- Efeito colateral do trabalho de hardening: identificado e corrigido um
  **segundo problema de segurança não relacionado** (segredo em texto plano num
  script auxiliar) — achado só porque a resposta ao incidente forçou uma revisão
  mais ampla do servidor.

---

## Contexto

SIEM Wazuh rodando via `docker compose`, single-node, monitorando um servidor
de produção. Um agente Wazuh local reporta ao próprio manager (setup comum em
ambientes pequenos, sem infraestrutura dedicada de coleta remota).

---

## Timeline (relativa ao dia da detecção — "Dia 0")

- **Semanas a meses antes do Dia 0:** binário malicioso gravado em `/var/tmp`
  dentro do container do manager. Timestamps de disco (mtime/ctime)
  inconsistentes entre si — indício de que o binário foi plantado bem antes de
  ser ativado, comportamento típico de acesso persistente silencioso.
- **Dia 0, madrugada:** múltiplas tentativas de reconhecimento contra a API do
  Wazuh e o serviço de enrollment de agentes, a partir de 4 IPs diferentes —
  incluindo uma requisição anônima à API e tentativas inválidas de registro de
  agente. Nenhuma teve sucesso (nenhum agente forjado foi registrado).
- **Dia 0, tarde:** processo `xmrig` detectado consumindo ~230% de CPU como
  root dentro do container do manager, minerando num pool público.
- **Dia 0, minutos depois:** contenção — container parado, IPs bloqueados,
  portas administrativas isoladas.
- **Dia 0, mais tarde:** nova varredura completa do servidor confirma
  containment (nenhum processo malicioso residual) e revela 2 tentativas de
  reconhecimento adicionais da mesma campanha, que também são bloqueadas.
- **Sessão de hardening subsequente:** rotação de credenciais, upgrade de
  versão maior, implementação de detecção contínua, correção de achado
  colateral (segredo exposto).

---

## Detecção

O processo aparecia com PID e nome de worker sempre novos a cada verificação —
comportamento de *double-fork*/re-daemonização, técnica usada por malware pra
sobreviver à morte do processo pai e dificultar a identificação manual. Isso
inicialmente deu a impressão de um watchdog legítimo, até a análise do
binário (`/var/tmp/xmrig`, ~8.3MB) confirmar que era um minerador.

## Causa raiz

Três fatores combinados, nenhum suficiente sozinho, mas juntos formando uma
cadeia de exploração completa:

1. **Vulnerabilidade conhecida e não corrigida** — a versão do Wazuh manager em
   uso estava na faixa afetada por uma CVE crítica de RCE via deserialização
   insegura na API distribuída do produto (CVSS 9.9), com exploração ativa em
   massa reportada publicamente meses antes do incidente, usada para instalar
   mineradores e variantes de botnet IoT.
2. **Credenciais padrão de demonstração nunca trocadas** — o `docker-compose.yml`
   usava as senhas de exemplo publicadas no repositório oficial do projeto no
   GitHub. Publicamente conhecidas, portanto equivalentes a não ter senha.
3. **Exposição desnecessária de portas administrativas** — API, enrollment de
   agentes e o indexer (OpenSearch) estavam publicados em `0.0.0.0` sem
   necessidade real; apenas a porta de recepção de eventos do agente legítimo
   precisava estar acessível.

## Contenção imediata

1. Container comprometido parado — encerrou o processo malicioso na hora.
2. IPs de origem das tentativas de reconhecimento bloqueados via firewall
   (regra permanente, sobrevive a reinicialização).
3. Portas administrativas restritas a `127.0.0.1` no `docker-compose.yml`.
4. Stack recriada do zero (filesystem de execução limpo), containment
   revalidado numa segunda varredura completa horas depois.

## Hardening — remediação da causa raiz

**1. Rotação de credenciais.** A ferramenta oficial de troca de senha do
produto não funcionava nesse deployment (o script assume instalação via
pacote de sistema, mas nesse container os arquivos vêm empacotados na imagem
sem registro equivalente — falha silenciosa, `exit 0` sem aplicar nada).
Diagnosticado e contornado com o procedimento manual equivalente (gerar hash
com a própria ferramenta de hashing do produto, editar o arquivo de usuários
internos, reaplicar via ferramenta de administração de segurança, e trocar
separadamente as credenciais do lado da API, que usa um sistema de
autenticação próprio). 8 credenciais rotacionadas no total, validadas uma a
uma antes de encerrar a janela.

**2. Revisão da exposição de portas.** Investigação mostrou que o suposto
"agente remoto" era na verdade um agente local se conectando via loopback —
não havia nenhum consumidor legítimo externo da porta de enrollment. Em vez
de uma regra de allowlist de IP (que faria sentido só se existisse agente
remoto de verdade), a porta foi simplesmente restrita a `127.0.0.1`,
eliminando a superfície de ataque por completo.

**3. Upgrade de versão maior (patch da CVE na raiz).** Adiado inicialmente
pelo risco de migração de dados do motor de indexação. Executado depois com
estratégia de segurança: backup completo de todos os volumes antes de tocar
em qualquer coisa, checkpoint em controle de versão do estado customizado
(pra permitir rollback preciso), e reaplicação seletiva — não uma cópia
direta — das customizações de hardening sobre a nova versão, já que a
estrutura de configuração mudou entre versões (caminhos de certificado,
nomes de módulo). No meio do processo, o disco ficou sem espaço durante a
migração dos índices (as imagens novas consumiram o espaço livre) —
resolvido removendo imagens antigas e liberando espaço de log antes de
retomar. Validação pós-upgrade cobriu cluster do indexer, autenticação,
dashboard, agente e a integração de alertas, todos confirmados operacionais.
Observação: a partir de certa versão o motor de indexação mudou de um jeito
que impede downgrade — só restauração completa de backup reverte, então a
decisão de avançar foi tomada de forma consciente desse risco.

**4. Detecção contínua (fechando o gap real do incidente).** Antes do
incidente, a única forma de monitoramento do próprio Wazuh era verificação de
uptime HTTP do dashboard — o que não teria detectado um minerador rodando
silenciosamente por meses sem derrubar o serviço. Implementado um script de
integração customizado (seguindo o padrão dos scripts internos oficiais do
produto) que envia alerta em tempo real para um canal de mensagens sempre que
o próprio Wazuh gera um evento de severidade alta. Testado ponta a ponta com
alerta simulado antes de considerar concluído.

## Achado colateral — segredo em texto plano

Durante o trabalho de hardening, foi identificado que um script auxiliar de
monitoramento tinha um token de API de um serviço de notificação **hardcoded
em texto puro no código-fonte**, num servidor que tinha tido acesso root
comprometido por semanas antes da detecção original. Ação tomada: token
revogado e regerado na origem, script refatorado para carregar segredos de um
arquivo de ambiente separado com permissão restrita (leitura só por root), e
uma duplicação de código acidental no mesmo script (causava alertas
duplicados) corrigida de quebra.

## Lições aprendidas

- **Ferramenta de segurança também é superfície de ataque.** Um SIEM
  desatualizado e mal configurado é, ele mesmo, um alvo de alto valor — acesso
  a ele expõe os próprios dados de segurança da organização.
- **Credencial padrão de repositório público = sem credencial.** Qualquer
  senha de exemplo em documentação/repositório oficial deve ser tratada como
  já vazada, mesmo em ambiente "interno".
- **Uptime não é detecção de segurança.** Monitorar se o serviço responde
  HTTP 200 não substitui alertas sobre eventos de segurança reais — os dois
  resolvem problemas diferentes.
- **Upgrades de versão maior em sistemas com estado precisam de plano de
  rollback antes de começar**, especialmente quando o motor de dados
  subjacente pode ter mudanças irreversíveis entre versões.
- **Resposta a incidente é uma boa oportunidade de auditoria mais ampla** — o
  achado do segredo exposto não fazia parte do escopo original, mas só foi
  encontrado porque o incidente motivou uma revisão mais cuidadosa do
  servidor como um todo.

## Pendências / próximos passos

- Migrar autenticação da API do produto de usuário/senha para
  certificado/token, reduzindo ainda mais a dependência de segredo estático.
- Segredo estático/previsível encontrado em um sistema separado durante o
  trabalho (fora do escopo deste incidente) — sinalizado para rotação numa
  sessão dedicada.

---

## Apêndice — Indicadores de Comprometimento (IOCs)

- Binário: `/var/tmp/xmrig`, ~8.334.576 bytes
- Pool de mineração: `auto.c3pool.org:33333`
- Carteira Monero associada: `4Ap911cSUFCFo5mU94K9JMJPefty1iLJN3eLRkT28Y1B8vnZGSNMm7A6FJtRPrX4hebEEhL1juZLDNPXFk55zJmoFPgEhZU`
- IPs envolvidos em reconhecimento/exploração: `185.247.137.242`,
  `45.82.78.103`, `45.156.128.132`, `45.156.131.7`
- CVE explorada: RCE por deserialização insegura na API distribuída do Wazuh
  (faixa de versão < 4.9.1), CVSS 9.9

---

## Skills demonstradas

Análise forense básica de processo (double-fork, timestamps de disco) ·
triagem e contenção de incidente sob pressão · análise de causa raiz
multifatorial · hardening de containers Docker · rotação segura de
credenciais em sistema distribuído · estratégia de backup/rollback para
upgrade de versão maior com estado · engenharia de detecção (fechar gap de
monitoramento real) · gestão segura de segredos · documentação técnica
estruturada de incidente.
