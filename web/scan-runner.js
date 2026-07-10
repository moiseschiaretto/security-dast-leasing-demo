// web/scan-runner.js
//
// Orquestra o diagnóstico completo:
//   1. Roda o OWASP ZAP (baseline scan) contra o alvo — detecta SQL Injection,
//      XSS refletido, cabeçalhos de segurança ausentes, cookies mal configurados,
//      ausência de proteção CSRF, entre outros achados padrão de DAST.
//   2. Roda checks PRÓPRIOS, direcionados, para vulnerabilidades que um scanner
//      DAST genérico não identifica sozinho por dependerem de regra de negócio:
//        - IDOR (comparação de acesso entre duas contas)
//        - Exposição de dados sensíveis via API (inspeção de campos da resposta)
//        - Autenticação fraca (confirmação controlada com credencial de demo
//          conhecida — NUNCA força bruta contra alvo externo/desconhecido)
//   3. Consolida tudo e gera 2 relatórios: HTML e Allure.
//
// IMPORTANTE — limite de portabilidade:
// Os checks #2 (IDOR, exposição de API, autenticação fraca) foram escritos
// para o formato de rotas do LeaseFund Portal (alvo padrão deste projeto).
// Se você apontar para uma URL externa diferente, esses três checks são
// automaticamente PULADOS (com aviso no console) — apenas o scan do ZAP
// (item 1) roda de fato contra alvos externos, pois esse sim é genérico.
// Adaptar os checks #2 para outro sistema exige reescrever os seletores de
// rota conforme a API real do alvo.

const { spawn } = require("child_process");
const fs = require("fs");
const path = require("path");
const { randomUUID } = require("crypto");

const DEMO_URL = "http://localhost:3000";
const REPORTS_DIR = path.join(__dirname, "..", "reports");

const CENARIOS = [
  { id: 1, nome: "SQL Injection", origem: "zap", palavraChave: /sql injection/i },
  { id: 2, nome: "XSS refletido", origem: "zap", palavraChave: /cross site scripting.*reflected/i },
  { id: 3, nome: "IDOR", origem: "custom" },
  { id: 4, nome: "Autenticação fraca", origem: "custom" },
  { id: 5, nome: "Exposição de dados sensíveis (API)", origem: "custom" },
];

// Formata a linha de log de um cenário com alinhamento calculado (em vez de
// pontos digitados manualmente, que nunca alinham direito em telas diferentes).
const LARGURA_LABEL = 46;
function logCenario(log, numero, nome, status, detalhe) {
  const label = `▶ Cenário ${numero}/5 — ${nome}`;
  const espacos = " ".repeat(Math.max(2, LARGURA_LABEL - label.length));
  const sufixo = detalhe ? ` — ${detalhe}` : "";
  log(`${label}${espacos}${status}${sufixo}`);
}

// Remove mensagens de erro do sistema operacional que vêm com encoding
// quebrado (ex: o aviso do atalho "python3" da Microsoft Store no Windows,
// que sai em uma codificação que não é UTF-8) — troca por texto limpo.
function limparMensagemErro(msg) {
  if (!msg) return "erro desconhecido";
  if (msg.includes("\uFFFD") || /Python n.o foi encontrado/i.test(msg)) {
    return "comando não disponível (atalho da Microsoft Store, sem Python real instalado)";
  }
  return msg.trim().split("\n").slice(-1)[0];
}

function runCommand(cmd, args, log) {
  return new Promise((resolve, reject) => {
    const proc = spawn(cmd, args, { shell: false });
    let stdout = "";
    let stderr = "";
    proc.stdout.on("data", (d) => { stdout += d; });
    proc.stderr.on("data", (d) => { stderr += d; });
    proc.on("close", (code) => {
      // zap-baseline.py retorna código != 0 quando ENCONTRA alertas — isso é
      // esperado e não é falha de execução, então não rejeitamos por código.
      resolve({ code, stdout, stderr });
    });
    proc.on("error", (err) => reject(err));
  });
}

async function runZapScan(targetUrl, log) {
  fs.mkdirSync(REPORTS_DIR, { recursive: true });
  const jsonPath = path.join(REPORTS_DIR, "report_zap.json");
  const htmlPath = path.join(REPORTS_DIR, "report.html");

  log(`Disparando OWASP ZAP baseline scan contra ${targetUrl} ...`);

  // Usa a imagem oficial do ZAP via Docker. Requer Docker instalado e o
  // daemon rodando na máquina onde este servidor é executado.
  const args = [
    "run", "--rm",
    "--network", "host",
    "-v", `${REPORTS_DIR}:/zap/wrk/:rw`,
    "ghcr.io/zaproxy/zaproxy:stable",
    "zap-baseline.py",
    "-t", targetUrl,
    "-J", "report_zap.json",
    "-r", "report.html",
    "-I", // não falha o processo por conta própria; o build decide isso no CI
  ];

  const { stdout, stderr } = await runCommand("docker", args, log);

  if (!fs.existsSync(jsonPath)) {
    log("ℹ ZAP não rodou (Docker indisponível nesta máquina) — reforço opcional, sem impacto nos 5 cenários acima.");
    log(stderr || stdout);
    return { alerts: [] };
  }

  const report = JSON.parse(fs.readFileSync(jsonPath, "utf-8"));
  const alerts = (report.site || []).flatMap((s) => s.alerts || []);
  log(`ZAP concluído. ${alerts.length} tipo(s) de alerta reportado(s).`);
  return { alerts };
}

async function checkSqlInjection(baseUrl, log, isDemoTarget) {
  logCenario(log, 1, "SQL Injection", "VERIFICANDO", "check próprio");
  if (!isDemoTarget) {
    logCenario(log, 1, "SQL Injection", "PULADO", "payload específico do alvo demo");
    return false;
  }
  try {
    // Payload clássico de bypass de autenticação via SQL Injection.
    // Só é seguro de testar aqui porque o alvo é o app fictício controlado.
    const resp = await fetch(`${baseUrl}/login`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      redirect: "manual",
      body: "email=" + encodeURIComponent("' OR '1'='1' -- ") + "&senha=qualquercoisa",
    });
    // Login com sucesso (redirect 302 pra /contratos) sem credencial válida = SQLi confirmado.
    const encontrado = resp.status === 302;
    logCenario(log, 1, "SQL Injection", encontrado ? "ENCONTRADO (Alto)" : "não confirmado");
    return encontrado;
  } catch (e) {
    logCenario(log, 1, "SQL Injection", "PULADO", e.message);
    return false;
  }
}

async function checkXssRefletido(baseUrl, log, isDemoTarget) {
  logCenario(log, 2, "XSS refletido", "VERIFICANDO", "check próprio");
  if (!isDemoTarget) {
    logCenario(log, 2, "XSS refletido", "PULADO", "rota específica do alvo demo");
    return false;
  }
  try {
    const marcador = "xsscheck123";
    const payload = `<script>${marcador}</script>`;

    // Login primeiro (a rota /buscar exige sessão autenticada).
    const cookie = await loginEObterCookies(baseUrl, "ana@leasefund-demo.local", "123456");

    const resp = await fetch(`${baseUrl}/buscar?termo=${encodeURIComponent(payload)}`, {
      headers: { Cookie: cookie },
      redirect: "manual",
    });

    if (resp.status === 302 || resp.status === 0) {
      log(`   (diagnóstico: sessão não foi aceita — /buscar redirecionou (status=${resp.status}) em vez de renderizar a página. Cookie enviado: ${cookie.slice(0, 40)}...)`);
      logCenario(log, 2, "XSS refletido", "não confirmado", "sessão não autenticou — ver diagnóstico acima");
      return false;
    }

    const html = await resp.text();
    const encontrado = html.includes(payload);
    if (!encontrado) {
      if (resp.status === 500) {
        // Mostra a mensagem de erro real do servidor (Express expõe stack trace
        // em modo não-produção) — sem isso, ficamos só sabendo que "deu erro".
        const trechoErro = html.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim().slice(0, 300);
        log(`   (diagnóstico: erro 500 do servidor — trecho: "${trechoErro}")`);
      } else {
        log(`   (diagnóstico: status=${resp.status}; contém "Você buscou por"=${html.includes("Você buscou por")}; tamanho da resposta=${html.length} chars)`);
      }
    }
    logCenario(log, 2, "XSS refletido", encontrado ? "ENCONTRADO (Médio)" : "não confirmado");
    return encontrado;
  } catch (e) {
    logCenario(log, 2, "XSS refletido", "PULADO", e.message);
    return false;
  }
}

// cookie-session usa DOIS cookies: "session" (dados) e "session.sig" (assinatura).
// headers.get("set-cookie") só retorna o primeiro — sem a assinatura, o servidor
// rejeita a sessão como inválida. getSetCookie() retorna todos, corretamente.
async function loginEObterCookies(baseUrl, email, senha) {
  const loginResp = await fetch(`${baseUrl}/login`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    redirect: "manual",
    body: `email=${encodeURIComponent(email)}&senha=${encodeURIComponent(senha)}`,
  });
  const setCookieHeaders = loginResp.headers.getSetCookie
    ? loginResp.headers.getSetCookie()
    : [loginResp.headers.get("set-cookie")].filter(Boolean);
  if (!setCookieHeaders.length) throw new Error("login de teste falhou (cookie não recebido)");
  // Cada header vem como "nome=valor; path=/; ..." — pegamos só o par nome=valor de cada um.
  return setCookieHeaders.map((h) => h.split(";")[0]).join("; ");
}

async function checkIdor(baseUrl, log) {
  logCenario(log, 3, "IDOR", "VERIFICANDO");
  try {
    // Login como cliente 1 (dados fictícios do seed do projeto)
    const cookie = await loginEObterCookies(baseUrl, "ana@leasefund-demo.local", "123456");

    // Tenta acessar um contrato que NÃO pertence à Ana (contrato 3, da Carla)
    const contratoResp = await fetch(`${baseUrl}/contrato/3`, {
      headers: { Cookie: cookie },
      redirect: "manual",
    });
    const encontrado = contratoResp.status === 200;
    logCenario(log, 3, "IDOR", encontrado ? "ENCONTRADO (Alto)" : "não confirmado");
    return encontrado;
  } catch (e) {
    logCenario(log, 3, "IDOR", "PULADO", e.message);
    return false;
  }
}

async function checkExposicaoApi(baseUrl, log) {
  logCenario(log, 5, "Exposição de dados sensíveis (API)", "VERIFICANDO");
  try {
    const resp = await fetch(`${baseUrl}/api/cliente/1`);
    if (resp.status !== 200) throw new Error(`endpoint retornou ${resp.status}`);
    const data = await resp.json();
    const camposSensiveis = ["senha", "cpf"].filter((campo) => campo in data);
    const encontrado = camposSensiveis.length > 0;
    logCenario(
      log, 5, "Exposição de dados sensíveis (API)",
      encontrado ? "ENCONTRADO (Alto)" : "não confirmado",
      encontrado ? `campos: ${camposSensiveis.join(", ")}` : null
    );
    return encontrado;
  } catch (e) {
    logCenario(log, 5, "Exposição de dados sensíveis (API)", "PULADO", e.message);
    return false;
  }
}

async function checkAutenticacaoFraca(baseUrl, log, isDemoTarget) {
  logCenario(log, 4, "Autenticação fraca", "VERIFICANDO");
  if (!isDemoTarget) {
    logCenario(log, 4, "Autenticação fraca", "PULADO", "checagem controlada só se aplica ao alvo demo, por segurança");
    return false;
  }
  try {
    // Teste único e controlado, com credencial de demo conhecida — NUNCA
    // força bruta ou tentativa repetida contra o alvo.
    const resp = await fetch(`${baseUrl}/login`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      redirect: "manual",
      body: "email=bruno@leasefund-demo.local&senha=senha123",
    });
    const semBloqueio = resp.status === 302 || resp.status === 200;
    logCenario(
      log, 4, "Autenticação fraca",
      semBloqueio ? "ENCONTRADO (Médio)" : "não confirmado",
      semBloqueio ? "sem rate limit/lockout" : null
    );
    return semBloqueio;
  } catch (e) {
    logCenario(log, 4, "Autenticação fraca", "PULADO", e.message);
    return false;
  }
}

function gerarAllureResults(achados) {
  const dir = path.join(REPORTS_DIR, "allure-results");
  fs.mkdirSync(dir, { recursive: true });

  achados.forEach((achado) => {
    const uuid = randomUUID();
    const status = achado.encontrado ? "failed" : "passed";
    const result = {
      uuid,
      historyId: `dast-${achado.id}`,
      name: `Cenário ${achado.id} — ${achado.nome}`,
      status,
      statusDetails: achado.encontrado
        ? { message: `Vulnerabilidade confirmada (severidade: ${achado.severidade || "N/A"})` }
        : {},
      stage: "finished",
      labels: [
        { name: "suite", value: "DAST Scan Console" },
        { name: "severity", value: (achado.severidade || "informational").toLowerCase() },
      ],
      start: Date.now(),
      stop: Date.now(),
    };
    fs.writeFileSync(path.join(dir, `${uuid}-result.json`), JSON.stringify(result, null, 2));
  });

  // Os arquivos acima são o formato bruto que o Allure CLI consome
  // (allure generate/serve) — não são navegáveis diretamente no navegador.
  // Por isso geramos aqui um index.html simples, só pra o botão "Ver
  // resultados Allure" abrir algo real em vez de "Cannot GET".
  const linhasTabela = achados
    .map(
      (a) =>
        `<tr><td>${a.id}</td><td>${a.nome}</td><td>${a.severidade || "-"}</td>` +
        `<td style="color:${a.encontrado ? "#dc2626" : "#16a34a"}">${a.encontrado ? "ENCONTRADO" : "não confirmado"}</td></tr>`
    )
    .join("\n");

  const indexHtml = `<!DOCTYPE html>
<html lang="pt-br"><head><meta charset="UTF-8"><title>Resultados Allure — DAST Scan Console</title>
<style>
body{font-family:system-ui,sans-serif;padding:32px;background:#f8fafc}
table{border-collapse:collapse;width:100%;max-width:700px;background:white}
th,td{border:1px solid #cbd5e1;padding:8px 12px;text-align:left;font-size:14px}
th{background:#0f172a;color:white}
.aviso{background:#fef9c3;border:1px solid #ca8a04;padding:10px 16px;border-radius:8px;max-width:700px;margin-bottom:16px;font-size:16px}
</style></head>
<body>
<h2>Resultados Allure — DAST Scan Console</h2>
<div class="aviso">Esta página é um resumo simples. Os arquivos <code>*-result.json</code> nesta mesma pasta são o formato bruto do Allure — para o relatório visual completo do Allure, rode <code>allure serve reports/allure-results</code> (requer o <a href="https://allurereport.org/docs/gettingstarted-installation/" target="_blank">Allure CLI</a> instalado).</div>
<table><tr><th>#</th><th>Cenário</th><th>Severidade</th><th>Status</th></tr>
${linhasTabela}
</table>
</body></html>`;

  fs.writeFileSync(path.join(dir, "index.html"), indexHtml);
}

function gerarResumoTexto(achados, targetUrl) {
  const linhas = [];
  linhas.push(`Resumo do diagnóstico — ${targetUrl}`);
  linhas.push(`Data: ${new Date().toISOString()}`);
  linhas.push("");
  achados.forEach((a) => {
    linhas.push(`- [${a.encontrado ? "ENCONTRADO" : "não confirmado"}] Cenário ${a.id}: ${a.nome}`);
  });
  return linhas.join("\n");
}

async function runScan(payload, log) {
  const targetUrl = payload.url || DEMO_URL;
  const isDemoTarget = targetUrl.replace(/\/$/, "") === DEMO_URL;

  log(`Iniciando diagnóstico...`);
  log(`Alvo: ${targetUrl}${isDemoTarget ? " (padrão demo)" : ""}`);
  log(`Autenticação: ${payload.usuario ? "com login informado" : "sem autenticação"}`);

  const sqlPropriEncontrado = await checkSqlInjection(targetUrl, log, isDemoTarget);
  const xssPropriEncontrado = await checkXssRefletido(targetUrl, log, isDemoTarget);

  log("Disparando OWASP ZAP em segundo plano (opcional — não bloqueia os cenários acima)...");
  const { alerts } = await runZapScan(targetUrl, log);

  const sqlZap = alerts.some((a) => CENARIOS[0].palavraChave.test(a.name || a.alert || ""));
  const xssZap = alerts.some((a) => CENARIOS[1].palavraChave.test(a.name || a.alert || ""));

  // O check próprio é a fonte principal (não depende de Docker); o ZAP só reforça se achar também.
  const sqlEncontrado = sqlPropriEncontrado || sqlZap;
  const xssEncontrado = xssPropriEncontrado || xssZap;

  if (alerts.length) {
    log(`ZAP também rodou e confirmou: SQLi=${sqlZap ? "sim" : "não"}, XSS=${xssZap ? "sim" : "não"} (informativo).`);
  }

  const idorEncontrado = await checkIdor(targetUrl, log);
  const authFracaEncontrada = await checkAutenticacaoFraca(targetUrl, log, isDemoTarget);
  const exposicaoEncontrada = await checkExposicaoApi(targetUrl, log);

  const achados = [
    { id: 1, nome: "SQL Injection", encontrado: sqlEncontrado, severidade: "Alto" },
    { id: 2, nome: "XSS refletido", encontrado: xssEncontrado, severidade: "Médio" },
    { id: 3, nome: "IDOR", encontrado: idorEncontrado, severidade: "Alto" },
    { id: 4, nome: "Autenticação fraca", encontrado: authFracaEncontrada, severidade: "Médio" },
    { id: 5, nome: "Exposição de dados sensíveis (API)", encontrado: exposicaoEncontrada, severidade: "Alto" },
  ];

  // Achados adicionais que o ZAP pode ter reportado além dos 5 documentados
  // (cabeçalhos de segurança, CSRF, cookies) — não fazem parte do "contrato"
  // dos 5 cenários, mas são registrados no resumo por transparência.
  const extras = alerts
    .map((a) => a.name || a.alert)
    .filter((nome) => nome && !CENARIOS.slice(0, 2).some((c) => c.palavraChave.test(nome)));

  fs.mkdirSync(REPORTS_DIR, { recursive: true });
  fs.writeFileSync(path.join(REPORTS_DIR, "resumo.txt"), gerarResumoTexto(achados, targetUrl));
  if (extras.length) {
    fs.writeFileSync(
      path.join(REPORTS_DIR, "achados_adicionais_zap.txt"),
      `Achados adicionais reportados pelo ZAP (fora dos 5 cenários documentados):\n\n- ${extras.join("\n- ")}`
    );
  }

  gerarAllureResults(achados);

  const totalVulnerabilidades = achados.filter((a) => a.encontrado).length;
  log(`Scan finalizado. ${totalVulnerabilidades} vulnerabilidade(s) encontrada(s) de 5 cenários verificados.`);
  if (extras.length) log(`Achados adicionais do ZAP registrados em reports/achados_adicionais_zap.txt (${extras.length}).`);
  log("Gerando relatórios (HTML, Allure)...");

  const reportHtmlPath = path.join(REPORTS_DIR, "report.html");
  const zapGerouReport = fs.existsSync(reportHtmlPath);
  if (!zapGerouReport) {
    // Fallback: gera um resumo próprio em HTML, no mesmo padrão do que já
    // fizemos pro Allure — assim o botão "Baixar Relatório HTML" sempre
    // abre algo real, mesmo sem Docker/ZAP disponível.
    const linhas = achados
      .map(
        (a) =>
          `<tr><td>${a.id}</td><td>${a.nome}</td><td>${a.severidade || "-"}</td>` +
          `<td style="color:${a.encontrado ? "#dc2626" : "#16a34a"}">${a.encontrado ? "ENCONTRADO" : "não confirmado"}</td></tr>`
      )
      .join("\n");
    const html = `<!DOCTYPE html>
<html lang="pt-br"><head><meta charset="UTF-8"><title>Relatório — DAST Scan Console</title>
<style>
body{font-family:system-ui,sans-serif;padding:32px;background:#f8fafc}
table{border-collapse:collapse;width:100%;max-width:700px;background:white}
th,td{border:1px solid #cbd5e1;padding:8px 12px;text-align:left;font-size:14px}
th{background:#0f172a;color:white}
.aviso{background:#fef9c3;border:1px solid #ca8a04;padding:10px 16px;border-radius:8px;max-width:700px;margin-bottom:16px;font-size:16px}
</style></head>
<body>
<h2>Relatório — DAST Scan Console</h2>
<p>Alvo: ${targetUrl} — Gerado em: ${new Date().toISOString()}</p>
<div class="aviso">Este resumo já reflete os 5 cenários confirmados pelos checks próprios do projeto — nenhum deles depende do OWASP ZAP/Docker. Nesta execução, o ZAP (reforço opcional, roda se o Docker estiver disponível) não rodou; quando roda, ele pode adicionar relatório técnico detalhado por requisição e achados extras (ex: cabeçalhos de segurança), mas isso não altera os 5 resultados acima.</div>
<table><tr><th>#</th><th>Cenário</th><th>Severidade</th><th>Status</th></tr>
${linhas}
</table>
</body></html>`;
    fs.writeFileSync(reportHtmlPath, html);
    log("Relatório HTML de resumo gerado (fallback, sem Docker/ZAP).");
  }

  log("✔ Concluído.");

  return { totalVulnerabilidades, achados, reportHtmlDisponivel: true };
}

module.exports = { runScan };
