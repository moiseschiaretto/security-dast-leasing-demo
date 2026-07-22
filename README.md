# security-dast-leasing-demo

Automação de **DAST** (Dynamic Application Security Testing) com **OWASP ZAP**, integrada a um pipeline de **CI/CD** que falha automaticamente quando vulnerabilidades de risco alto/crítico são detectadas.

> ⚠️ **Aviso importante — leia antes de tudo:**
> Este projeto contém uma aplicação web **fictícia e propositalmente vulnerável** ("LeaseFund Portal"), criada exclusivamente para servir de alvo de testes de segurança automatizados neste laboratório de portfólio.
>
> - Não é um sistema real. Não representa nenhuma empresa real.
> - Os dados (clientes, contratos, CPFs) são 100% inventados.
> - **Nunca** exponha esta aplicação na internet ou em qualquer ambiente além da sua máquina local/CI.
> - O código deste app **não deve ser usado como referência de boas práticas** — é o oposto: cada vulnerabilidade é intencional e documentada no código-fonte.

> 🗂️ **Este projeto tem DOIS servidores — mas agora só precisa rodar UM comando:**
>
> | | Pasta | Porta | O que é |
> |---|---|---|---|
> | 1 | `app/` | `:3000` | O **alvo** — LeaseFund Portal, o app fictício vulnerável. Sobe sozinho, em segundo plano, sem abrir navegador. |
> | 2 | `web/` | `:4000` | O **diagnóstico** — DAST Scan Console. É o único que você inicia manualmente, e é o único que abre no navegador. |
>
> Ao rodar `npm start` dentro de `web/`, ele sobe o app-alvo automaticamente em segundo plano (se ainda não estiver rodando) — inclusive instalando as dependências dele sozinho, na primeira vez — e abre o navegador só na tela do Console. **Não há pré-requisito manual**: um único comando (`cd web && npm install && npm start`) já cuida de tudo.

## Objetivo

Demonstrar, na prática, o ciclo completo de **shift-left security**: aplicação com falhas conhecidas → scanner automatizado (OWASP ZAP) → pipeline de CI/CD que **bloqueia o merge** se encontrar vulnerabilidade crítica.

## Vulnerabilidades propositais cobertas

| # | Vulnerabilidade | Onde está | Como reproduzir |
|---|---|---|---|
| 1 | **SQL Injection** | `POST /login` | Email: `' OR '1'='1`, senha: qualquer valor |
| 2 | **XSS refletido** | `GET /buscar?termo=` | `termo=<script>alert(document.cookie)</script>` |
| 3 | **IDOR** | `GET /contrato/:id` | Logado como cliente 1, acessar `/contrato/3` (contrato de outro cliente) |
| 4 | **Autenticação fraca** | `POST /login` | Sem rate limit, sem bloqueio de tentativas, senha em texto puro |
| 5 | **Exposição de dados sensíveis** | `GET /api/cliente/:id` | Retorna senha em texto puro e CPF completo, sem autenticação |

Cada vulnerabilidade está comentada diretamente no código-fonte (`app/server.js`), com o marcador `VULNERABILIDADE PROPOSITAL`.

## Stack técnica

- **Aplicação alvo:** Node.js + Express + SQLite (módulo nativo `node:sqlite`, sem dependência de compilação) + EJS
- **Scanner DAST:** [OWASP ZAP](https://www.zaproxy.org/) (imagem Docker oficial, opcional — reforço, não pré-requisito)
- **CI/CD:** GitHub Actions (`zaproxy/action-baseline` + `zaproxy/action-full-scan`)

## Estrutura do repositório

```
security-dast-leasing-demo/
├── app/                        # Aplicação vulnerável (Node/Express)
│   ├── db/init.js              # Cria e popula o SQLite com dados fictícios
│   ├── views/                  # Templates EJS
│   ├── public/style.css
│   ├── server.js               # Rotas + vulnerabilidades documentadas inline
│   ├── package.json
│   └── Dockerfile
├── web/                         # Interface web — DAST Scan Console
│   ├── public/                  # Front-end (HTML/CSS/JS)
│   ├── server.js                # Backend Express + WebSocket
│   ├── scan-runner.js           # Orquestrador: ZAP + checks próprios
│   └── package.json
├── zap/rules.tsv                # Regras/contexto do scan ZAP
├── .github/workflows/dast-scan.yml   # Pipeline de CI/CD
├── reports/                     # Relatórios gerados (gitignored)
└── docs/screenshots/            # Prints de demonstração de uso
```

## Interface Web — DAST Scan Console

Interface própria para configurar e disparar o diagnóstico visualmente, em vez de rodar os comandos manuais da seção anterior um a um.

### Sequência de execução do projeto

**Passo 1 — Abrir um terminal e rodar os comandos abaixo (único passo manual, feito uma vez):**

```bash
cd web
npm install
npm start
```

Isso abre sozinho o navegador na tela do DAST Scan Console (formulário + console + resultado, tudo na mesma tela). Se for a primeira vez, o próprio sistema instala as dependências do app-alvo (`app/`) automaticamente também — não precisa rodar `npm install` em mais nenhuma pasta.

**Passo 2 — Na tela que abriu, preencher o formulário** (grupos "Alvo do teste", "Autenticação" e "Confirmação") e clicar em **"Executar Diagnóstico".**

**Passo 3 — A partir do clique no botão, tudo é automático, sem mais nenhum comando manual:**
- O sistema sobe o app-alvo (LeaseFund Portal) em segundo plano, se ainda não estiver rodando
- Roda o scan (ZAP + checks próprios) contra o alvo escolhido
- Narra o progresso em tempo real no console da própria tela
- Ao concluir, abre sozinho o relatório HTML numa nova aba — sem precisar clicar em nenhum botão de download

**Resumo:** um único comando de terminal, uma única vez (Passo 1), pra abrir a ferramenta. Tudo o que acontece depois disso — inclusive o disparo do scan e a abertura dos relatórios — é feito pela própria tela, sem terminal nenhum.

> 🛑 **Encerramento:** clique no botão **"Encerrar Sessão"**, no canto superior direito da tela, quando quiser derrubar o Console e o app-alvo (se foi ele quem subiu). (Uma versão anterior tentava fazer isso automaticamente ao fechar a aba, mas se mostrou instável em testes reais — o servidor caía sozinho logo após abrir — por isso foi trocado por essa ação manual e explícita.)
>
> **Alternativa via terminal**, caso o botão não funcione ou você já tenha fechado a aba sem clicar nele:
> ```powershell
> taskkill /F /IM node.exe
> ```
> Esse comando mata **todos** os processos Node em execução na sua máquina de uma vez (o `app/` e o `web/` juntos, e qualquer outro processo Node que esteja rodando). É a forma mais simples e direta de garantir que nada ficou preso em segundo plano, especialmente útil se depois disso você não conseguir excluir/mover a pasta do projeto (sinal clássico de que um processo ainda está com um arquivo aberto).

### O que a tela faz

1. **Formulário em 3 grupos**, com validação obrigatória e destaque visual de erro:
   - **Alvo do teste** — informar URL manualmente ou usar a URL padrão do projeto demo
   - **Autenticação** — informar usuário/senha (se o alvo exigir login) ou seguir sem autenticação
   - **Confirmação** — checkbox obrigatório confirmando autorização para testar o alvo

   O botão "Executar Diagnóstico" só habilita quando todos os grupos estão consistentes.

2. **Console em tempo real** (via WebSocket), narrando o progresso de cada um dos 5 cenários documentados na tabela de vulnerabilidades acima.

3. **Tela de resultado**, com contagem de vulnerabilidades encontradas, abertura automática do relatório HTML, e botão de acesso ao Allure.

### Como o diagnóstico é feito, tecnicamente (importante)

O **ZAP não é mais pré-requisito para nenhum dos 5 cenários** — todos os 5 são confirmados por checks próprios, escritos em JavaScript puro, sem depender de Docker. O ZAP (quando o Docker está disponível) roda como um **reforço opcional**, e pode achar coisas extras (cabeçalhos ausentes, CSRF, etc.), mas não é mais necessário pra nenhum dos 5 cenários documentados serem confirmados:

| Cenário | Como é detectado |
|---|---|
| SQL Injection | Check próprio (bypass de login via `' OR '1'='1'`) — reforçado pelo ZAP se o Docker estiver disponível |
| XSS refletido | Check próprio (payload `<script>` não escapado na resposta) — reforçado pelo ZAP se o Docker estiver disponível |
| IDOR | Check próprio — login com duas contas de teste e comparação de acesso cruzado |
| Autenticação fraca | Check próprio — teste único e controlado com credencial de demo conhecida (nunca força bruta) |
| Exposição de dados sensíveis (API) | Check próprio — inspeção dos campos retornados pelo endpoint |

**Limite de portabilidade:** os 3 checks próprios (IDOR, autenticação fraca, exposição de API) foram escritos para as rotas específicas do LeaseFund Portal (alvo padrão). Se você apontar a interface para uma URL externa diferente, **apenas o scan do ZAP roda de fato** — os 3 checks próprios são pulados automaticamente (com aviso no console), pois dependem da regra de negócio e das rotas exatas daquele sistema. Adaptar esses 3 checks para outro alvo exige reescrever os seletores de rota conforme a API real do sistema testado.

Achados adicionais que o ZAP encontrar além dos 5 documentados (ex: cabeçalhos de segurança ausentes, CSRF, cookies mal configurados) são registrados à parte em `reports/achados_adicionais_zap.txt`, por transparência — não fazem parte do "contrato" dos 5 cenários centrais, mas mostram que o projeto tem consciência de superfície de ataque além do que foi intencionalmente implantado.



## Pipeline de CI/CD

O workflow `.github/workflows/dast-scan.yml` roda a cada push/PR na branch `main`:

1. Builda a imagem Docker do app
2. Sobe o container e aguarda o health check
3. Roda o **ZAP Baseline Scan** (passivo, rápido) — não bloqueia o pipeline
4. Roda o **ZAP Full Scan** (ativo, completo) — **falha o job** se encontrar alerta de risco alto/crítico
5. Publica o relatório HTML/JSON/MD como artifact do GitHub Actions

## Modo avançado — rodar o ZAP manualmente via terminal (alternativa à interface web)

> Esta seção é opcional e destinada a quem prefere disparar os comandos do ZAP diretamente, sem a interface web. **Para o uso normal do projeto, pule para a seção "Interface Web — DAST Scan Console" logo abaixo — é o caminho recomendado.**

### 1. Pré-requisitos
- **Node.js 22.5+** (recomendado: 24.x, mesma versão usada no Dockerfile) — necessário para o módulo nativo `node:sqlite`, que dispensa qualquer compilação nativa (nada de Visual Studio Build Tools/node-gyp)
- Docker (opcional — só necessário se for rodar o ZAP manualmente nesta seção)

### 2. Rodar só o app (sem o ZAP), para navegar manualmente
```bash
cd app
npm install
npm start
```
Acesse http://localhost:3000 — login de demonstração: `ana@leasefund-demo.local` / `123456`

### 3. Rodar o ZAP manualmente contra o app (sem passar pela interface web)
```bash
docker run --rm --network host -v "$(pwd)/reports:/zap/wrk/:rw" ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://localhost:3000 -J report_zap.json -r report.html
```

### 4. Disparar o scan ativo completo (mais demorado, encontra mais vulnerabilidades)
```bash
docker run --rm --network host -v "$(pwd)/reports:/zap/wrk/:rw" ghcr.io/zaproxy/zaproxy:stable zap-full-scan.py -t http://localhost:3000 -J report_zap.json -r report.html
```

Os relatórios ficam disponíveis em `./reports/`.

> **Nota de transparência:** os scans do ZAP acima (modo avançado) não foram executados neste ambiente de geração do projeto (sandbox sem acesso à internet). Isso **não afeta os 5 cenários documentados** — eles são confirmados por checks próprios (ver seção "Interface Web", tabela de detecção), independentes de Docker/ZAP, e já testados via a interface web. O ZAP, quando você rodar com Docker disponível, serve só de reforço opcional, achando eventuais extras.

## Demonstração em imagens

Sequência real de uso, do início ao fim (imagens em `docs/screenshots/`):

**1. Subindo o projeto (um único comando)**
![Terminal rodando npm start](docs/screenshots/01-terminal-npm-start.png)
`cd web && npm start` sobe o DAST Scan Console (porta 4000) e o app-alvo em segundo plano (porta 3000), automaticamente.

**2. Tela inicial — formulário com validação obrigatória**
![Tela inicial do formulário](docs/screenshots/02-tela-formulario-inicial.png)
Botão "Executar Diagnóstico" fica desabilitado até os 3 grupos serem preenchidos corretamente (note o destaque vermelho no grupo "Confirmação").

**3. Diagnóstico em execução — console em tempo real**
![Console de execução](docs/screenshots/03-execucao-diagnostico.png)
Cada um dos 5 cenários é narrado em tempo real via WebSocket, incluindo a tentativa (opcional) do OWASP ZAP em segundo plano.

**4. Diagnóstico concluído**
![Diagnóstico concluído](docs/screenshots/04-diagnostico-concluido.png)
Resumo com contagem de vulnerabilidades e acesso aos relatórios, sem sair da mesma tela.

**5. Relatório HTML**
![Relatório HTML](docs/screenshots/05-relatorio-html.png)

Resumo por cenário com severidade e status — gerado pelo próprio projeto mesmo sem o ZAP/Docker disponível.

**6. Resultados Allure**
![Resultados Allure](docs/screenshots/06-relatorio-allure.png)
Resumo dos resultados no formato consumido pelo Allure CLI (`allure serve reports/allure-results` para o relatório visual completo).

**7. Confirmação ao encerrar sessão**
![Confirmação de encerramento](docs/screenshots/07-encerrar-sessao-confirmacao.png)
Ao clicar em "Encerrar Sessão", o navegador pede confirmação antes de derrubar o DAST Scan Console e o app-alvo — evita encerramento acidental no meio de um diagnóstico.

**8. Botão "Encerrar Sessão" — estados visuais**
![Botão preenchido](docs/screenshots/08-botao-encerrar-sessao-preenchido.png)
![Botão com contorno](docs/screenshots/09-botao-encerrar-sessao-contorno.png)
O botão muda de aparência (preenchido/contorno) conforme o estado de interação (padrão/hover) da interface.

## Por que este projeto está no portfólio

Mostra domínio prático de:
- Testes de segurança automatizados (DAST) além do teste funcional tradicional
- Integração de ferramenta de segurança em pipeline de CI/CD (shift-left security)
- Docker para orquestração de ambientes de teste (opcional, reforço)
- Criação de aplicação de teste com falhas conhecidas e documentadas — habilidade útil para treinar squads de QA/Dev sobre vulnerabilidades comuns (OWASP Top 10)
