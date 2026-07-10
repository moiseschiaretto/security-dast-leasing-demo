// db/init.js
// Cria e popula o banco SQLite com dados 100% FICTÍCIOS para o LeaseFund Portal.
// Este script roda automaticamente na primeira inicialização do servidor.
//
// Usa o módulo nativo node:sqlite (embutido no Node.js a partir da v22.5,
// sem necessidade de flag experimental a partir da v24.15) — elimina a
// dependência de compilação nativa (node-gyp/Visual Studio) do better-sqlite3.

const { DatabaseSync } = require("node:sqlite");
const path = require("path");

const DB_PATH = path.join(__dirname, "leasefund.db");
const db = new DatabaseSync(DB_PATH);

db.exec(`
  DROP TABLE IF EXISTS clientes;
  DROP TABLE IF EXISTS contratos;

  CREATE TABLE clientes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nome TEXT NOT NULL,
    email TEXT NOT NULL,
    -- VULNERABILIDADE PROPOSITAL: senha armazenada em texto puro (sem hash),
    -- para fins didáticos de "Exposição de dados sensíveis" e "Autenticação fraca".
    senha TEXT NOT NULL,
    cpf TEXT NOT NULL
  );

  CREATE TABLE contratos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cliente_id INTEGER NOT NULL,
    descricao TEXT NOT NULL,
    valor_mensal REAL NOT NULL,
    status TEXT NOT NULL,
    FOREIGN KEY (cliente_id) REFERENCES clientes(id)
  );
`);

const insertCliente = db.prepare(
  "INSERT INTO clientes (nome, email, senha, cpf) VALUES (?, ?, ?, ?)"
);
const insertContrato = db.prepare(
  "INSERT INTO contratos (cliente_id, descricao, valor_mensal, status) VALUES (?, ?, ?, ?)"
);

const clientes = [
  ["Ana Ficticia Silva", "ana@leasefund-demo.local", "123456", "111.111.111-11"],
  ["Bruno Ficticio Souza", "bruno@leasefund-demo.local", "senha123", "222.222.222-22"],
  ["Carla Ficticia Lima", "carla@leasefund-demo.local", "carla2024", "333.333.333-33"],
];

const ids = clientes.map((c) => Number(insertCliente.run(...c).lastInsertRowid));

insertContrato.run(ids[0], "Leasing veículo modelo Alfa 2023", 1890.5, "Ativo");
insertContrato.run(ids[0], "Leasing notebook corporativo", 320.0, "Ativo");
insertContrato.run(ids[1], "Leasing equipamento industrial Beta", 4200.0, "Ativo");
insertContrato.run(ids[2], "Leasing frota - 3 veículos", 7650.75, "Em análise");

console.log(`Banco inicializado em ${DB_PATH} com ${clientes.length} clientes fictícios.`);
db.close();
