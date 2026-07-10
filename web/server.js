// web/server.js
//
// Serve a interface DAST Scan Console e expõe um WebSocket (/ws) que dispara
// o diagnóstico e transmite o progresso em tempo real para o navegador.

const express = require("express");
const path = require("path");
const { WebSocketServer } = require("ws");
const { spawn, exec } = require("child_process");
const { runScan } = require("./scan-runner");

const app = express();
const PORT = process.env.WEB_PORT || 4000;
const APP_PORT = 3000;
const APP_DIR = path.join(__dirname, "..", "app");

app.use(express.static(path.join(__dirname, "public")));
app.use("/reports", express.static(path.join(__dirname, "..", "reports")));

function abrirNavegador(url) {
  const comandoPorPlataforma = {
    win32: `start "" "${url}"`,
    darwin: `open "${url}"`,
    linux: `xdg-open "${url}"`,
  };
  const comando = comandoPorPlataforma[process.platform];
  if (!comando) return;
  exec(comando, (err) => {
    if (err) console.warn(`Não foi possível abrir o navegador automaticamente: ${err.message}`);
  });
}

async function appJaEstaRodando() {
  try {
    const resp = await fetch(`http://localhost:${APP_PORT}/health`);
    return resp.ok;
  } catch {
    return false;
  }
}

let appAlvoChildPid = null; // só guardamos se FOMOS NÓS que subimos o processo

async function subirAppAlvoEmSegundoPlano() {
  const jaRodando = await appJaEstaRodando();
  if (jaRodando) {
    console.log(`App-alvo já estava rodando em http://localhost:${APP_PORT}, reaproveitando.`);
    return;
  }

  const fs = require("fs");
  if (!fs.existsSync(path.join(APP_DIR, "node_modules"))) {
    console.log("app/node_modules não encontrado — instalando dependências do app-alvo automaticamente (só acontece na primeira vez)...");
    const npmCmd = process.platform === "win32" ? "npm.cmd" : "npm";
    const instalacaoOk = await new Promise((resolve) => {
      const install = spawn(npmCmd, ["install"], { cwd: APP_DIR, stdio: "inherit", shell: true });
      install.on("close", (code) => resolve(code === 0));
      install.on("error", () => resolve(false));
    });
    if (!instalacaoOk) {
      console.warn("⚠ Falha ao instalar dependências do app-alvo automaticamente. Rode 'npm install' manualmente dentro de app/ e tente de novo.");
      return;
    }
    console.log("Dependências do app-alvo instaladas com sucesso.");
  }

  console.log("Subindo o app-alvo (LeaseFund Portal) em segundo plano...");
  const child = spawn("node", ["server.js"], {
    cwd: APP_DIR,
    detached: true,
    stdio: "ignore",
  });
  appAlvoChildPid = child.pid;
  child.unref(); // não prende o processo do console a este processo filho

  // Aguarda o health check responder antes de seguir (até ~15s)
  for (let tentativa = 0; tentativa < 30; tentativa++) {
    await new Promise((r) => setTimeout(r, 500));
    if (await appJaEstaRodando()) {
      console.log(`App-alvo no ar em http://localhost:${APP_PORT}.`);
      return;
    }
  }
  console.warn("App-alvo não respondeu a tempo — verifique se 'npm install' já foi rodado em app/.");
}

function encerrarTudo() {
  console.log("\nAba fechada — encerrando DAST Scan Console...");
  if (appAlvoChildPid) {
    console.log(`Encerrando também o app-alvo (PID ${appAlvoChildPid}), que este processo iniciou.`);
    try {
      process.kill(appAlvoChildPid);
    } catch {
      // processo já pode ter sido encerrado antes; ignora
    }
  }
  process.exit(0);
}

app.post("/shutdown", (req, res) => {
  res.sendStatus(204);
  setTimeout(encerrarTudo, 100); // pequeno atraso pra garantir que a resposta saia antes de encerrar
});

const server = app.listen(PORT, async () => {
  const url = `http://localhost:${PORT}`;
  console.log(`DAST Scan Console rodando em ${url}`);
  await subirAppAlvoEmSegundoPlano();
  abrirNavegador(url); // só o console abre no navegador — o app-alvo fica em segundo plano
});

const wss = new WebSocketServer({ server, path: "/ws" });

wss.on("connection", (ws) => {
  ws.on("message", async (raw) => {
    let msg;
    try {
      msg = JSON.parse(raw.toString());
    } catch {
      ws.send(JSON.stringify({ tipo: "erro", mensagem: "Payload inválido." }));
      return;
    }

    if (msg.tipo !== "iniciar_scan") return;

    const log = (linha) => ws.send(JSON.stringify({ tipo: "log", linha }));

    try {
      const resultado = await runScan(msg.payload, log);
      ws.send(
        JSON.stringify({
          tipo: "concluido",
          totalVulnerabilidades: resultado.totalVulnerabilidades,
          reportHtmlDisponivel: resultado.reportHtmlDisponivel,
        })
      );
    } catch (err) {
      ws.send(JSON.stringify({ tipo: "erro", mensagem: err.message }));
    }
  });
});
