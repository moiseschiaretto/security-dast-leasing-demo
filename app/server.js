// server.js
//
// LeaseFund Portal — aplicação FICTÍCIA e PROPOSITALMENTE VULNERÁVEL,
// criada exclusivamente para servir de alvo de testes DAST (OWASP ZAP)
// neste projeto de portfólio. NÃO representa nenhum sistema real.
// NÃO usar como referência de código seguro. NÃO expor na internet.
//
// Vulnerabilidades propositais presentes neste arquivo (documentadas inline):
//   1. SQL Injection          -> rota POST /login
//   2. XSS refletido          -> rota GET /buscar
//   3. IDOR                   -> rota GET /contrato/:id
//   4. Autenticação fraca     -> rota POST /login (sem rate limit, sem lockout)
//   5. Exposição de dados     -> rota GET /api/cliente/:id

const express = require("express");
const path = require("path");
const multer = require("multer");
const cookieSession = require("cookie-session");
const { DatabaseSync } = require("node:sqlite");
const fs = require("fs");

const DB_PATH = path.join(__dirname, "db", "leasefund.db");
if (!fs.existsSync(DB_PATH)) {
  require("./db/init.js");
}

const db = new DatabaseSync(DB_PATH);
const app = express();
const PORT = process.env.PORT || 3000;

app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, "public")));
app.use(
  cookieSession({
    name: "session",
    keys: ["chave-fixa-fictícia-para-demo-nao-usar-em-producao"],
    maxAge: 24 * 60 * 60 * 1000,
  })
);

const upload = multer({ dest: path.join(__dirname, "uploads") });

// ---------------------------------------------------------------------------
// Health check (usado pelo pipeline de CI/CD para saber quando o app subiu)
// ---------------------------------------------------------------------------
app.get("/health", (req, res) => res.json({ status: "ok" }));

// ---------------------------------------------------------------------------
// Login
// ---------------------------------------------------------------------------
app.get("/", (req, res) => {
  if (req.session.clienteId) return res.redirect("/contratos");
  res.render("login", { erro: null });
});

app.post("/login", (req, res) => {
  const { email, senha } = req.body;

  // VULNERABILIDADE PROPOSITAL #1 — SQL Injection
  // A query é montada por concatenação de string, sem parametrização.
  // Payload de exemplo que autentica sem senha válida:
  //   email:  ' OR '1'='1
  //   senha:  qualquer coisa
  const query = `SELECT * FROM clientes WHERE email = '${email}' AND senha = '${senha}'`;

  let cliente;
  try {
    cliente = db.prepare(query).get();
  } catch (e) {
    // Erro de SQL exposto ao usuário também é falha de segurança (info leak),
    // mantido aqui de propósito para o scanner detectar.
    return res.status(500).send(`Erro de banco de dados: ${e.message}`);
  }

  // VULNERABILIDADE PROPOSITAL #4 — Autenticação fraca
  // Sem rate limiting, sem bloqueio por tentativas, sem captcha,
  // comparação de senha em texto puro.
  if (cliente) {
    req.session.clienteId = cliente.id;
    return res.redirect("/contratos");
  }

  res.render("login", { erro: "Email ou senha inválidos." });
});

app.get("/logout", (req, res) => {
  req.session = null;
  res.redirect("/");
});

function requireLogin(req, res, next) {
  if (!req.session.clienteId) return res.redirect("/");
  next();
}

// ---------------------------------------------------------------------------
// Listagem de contratos do cliente logado
// ---------------------------------------------------------------------------
app.get("/contratos", requireLogin, (req, res) => {
  const contratos = db
    .prepare("SELECT * FROM contratos WHERE cliente_id = ?")
    .all(req.session.clienteId);
  const cliente = db
    .prepare("SELECT * FROM clientes WHERE id = ?")
    .get(req.session.clienteId);
  res.render("contratos", { contratos, cliente });
});

// ---------------------------------------------------------------------------
// Detalhe de contrato — VULNERABILIDADE PROPOSITAL #3 — IDOR
// Não verifica se o contrato pertence ao cliente logado.
// Basta trocar o :id na URL para ver contrato de outro cliente.
// ---------------------------------------------------------------------------
app.get("/contrato/:id", requireLogin, (req, res) => {
  const contrato = db
    .prepare("SELECT * FROM contratos WHERE id = ?")
    .get(req.params.id);

  if (!contrato) return res.status(404).send("Contrato não encontrado.");

  // Nenhuma verificação de: contrato.cliente_id === req.session.clienteId
  res.render("contrato_detalhe", { contrato });
});

// ---------------------------------------------------------------------------
// Busca — VULNERABILIDADE PROPOSITAL #2 — XSS refletido
// O termo buscado é devolvido na página sem sanitização/escape.
// ---------------------------------------------------------------------------
app.get("/buscar", requireLogin, (req, res) => {
  const termo = req.query.termo || "";
  const contratos = db
    .prepare("SELECT * FROM contratos WHERE cliente_id = ? AND descricao LIKE ?")
    .all(req.session.clienteId, `%${termo}%`);

  // View usa <%- (unescaped) de propósito para refletir o termo cru — ver views/buscar.ejs
  res.render("buscar", { termo, contratos });
});

// ---------------------------------------------------------------------------
// Upload de documento (comprovante) — sem validação de tipo/tamanho de arquivo
// ---------------------------------------------------------------------------
app.get("/upload", requireLogin, (req, res) => res.render("upload", { mensagem: null }));

app.post("/upload", requireLogin, upload.single("documento"), (req, res) => {
  res.render("upload", { mensagem: `Arquivo "${req.file.originalname}" recebido com sucesso.` });
});

// ---------------------------------------------------------------------------
// API — VULNERABILIDADE PROPOSITAL #5 — Exposição de dados sensíveis
// Retorna o registro completo do cliente, incluindo senha em texto puro e CPF.
// Um endpoint de API real jamais deveria devolver esses campos.
// ---------------------------------------------------------------------------
app.get("/api/cliente/:id", (req, res) => {
  const cliente = db
    .prepare("SELECT * FROM clientes WHERE id = ?")
    .get(req.params.id);

  if (!cliente) return res.status(404).json({ erro: "Cliente não encontrado" });

  // Deveria retornar só { id, nome } — aqui devolve tudo, incluindo senha e CPF.
  res.json(cliente);
});

app.listen(PORT, () => {
  console.log(`LeaseFund Portal (demo vulnerável) rodando em http://localhost:${PORT}`);
  console.log(`Este é o app-alvo — roda em segundo plano. Não abre navegador sozinho.`);
  console.log(`A tela que você usa é o DAST Scan Console, em outro terminal: cd web && npm start`);
});
