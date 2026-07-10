// web/public/app.js
//
// Regras de validação (baseadas em boas práticas de formulários multi-etapa):
// - Validação ocorre quando o campo perde foco ou o usuário tenta avançar,
//   nunca durante a digitação (evita frustração).
// - Campo/grupo inválido é destacado com borda vermelha + mensagem próxima.
// - Botão de ação só habilita quando TODOS os grupos estão consistentes.

const form = document.getElementById("scan-form");
const btnExecutar = document.getElementById("btn-executar");
const consoleOutput = document.getElementById("console-output");
const resultadoBox = document.getElementById("resultado");
const resultadoResumo = document.getElementById("resultado-resumo");

const urlInput = form.querySelector('input[name="url"]');
const usuarioInput = form.querySelector('input[name="usuario"]');
const senhaInput = form.querySelector('input[name="senha"]');

function setError(fieldName, message) {
  const span = form.querySelector(`[data-error-for="${fieldName}"]`);
  if (span) span.textContent = message || "";
}

function toggleGroupInvalid(groupEl, invalid) {
  groupEl.classList.toggle("group-invalid", invalid);
}

// Habilita/desabilita os campos de texto conforme o rádio selecionado.
form.addEventListener("change", (e) => {
  if (e.target.name === "alvoTipo") {
    const manual = form.alvoTipo.value === "manual";
    urlInput.disabled = !manual;
    if (!manual) { urlInput.value = ""; setError("url", ""); }
  }
  if (e.target.name === "authTipo") {
    const login = form.authTipo.value === "login";
    usuarioInput.disabled = !login;
    senhaInput.disabled = !login;
    if (!login) {
      usuarioInput.value = "";
      senhaInput.value = "";
      setError("usuario", "");
      setError("senha", "");
    }
  }
  validarFormulario();
});

form.addEventListener("input", validarFormulario);

function validarFormulario() {
  let valido = true;

  // Grupo 1 — Alvo
  const grupoAlvo = form.querySelector('[data-group="alvo"]');
  if (form.alvoTipo.value === "manual" && urlInput.value.trim() === "") {
    setError("url", "Informe a URL do alvo ou selecione 'Usar URL padrão do projeto demo'.");
    urlInput.classList.add("input-error");
    toggleGroupInvalid(grupoAlvo, true);
    valido = false;
  } else {
    setError("url", "");
    urlInput.classList.remove("input-error");
    toggleGroupInvalid(grupoAlvo, false);
  }

  // Grupo 2 — Autenticação (usuário e senha devem vir em par)
  const grupoAuth = form.querySelector('[data-group="auth"]');
  if (form.authTipo.value === "login") {
    const usuarioVazio = usuarioInput.value.trim() === "";
    const senhaVazia = senhaInput.value.trim() === "";
    if (usuarioVazio || senhaVazia) {
      const msg = "Usuário e senha devem ser informados em par.";
      setError("usuario", usuarioVazio ? msg : "");
      setError("senha", senhaVazia ? msg : "");
      usuarioInput.classList.toggle("input-error", usuarioVazio);
      senhaInput.classList.toggle("input-error", senhaVazia);
      toggleGroupInvalid(grupoAuth, true);
      valido = false;
    } else {
      setError("usuario", "");
      setError("senha", "");
      usuarioInput.classList.remove("input-error");
      senhaInput.classList.remove("input-error");
      toggleGroupInvalid(grupoAuth, false);
    }
  } else {
    setError("usuario", "");
    setError("senha", "");
    toggleGroupInvalid(grupoAuth, false);
  }

  // Grupo 3 — Confirmação de autorização (obrigatório)
  const grupoConfirmacao = form.querySelector('[data-group="confirmacao"]');
  if (!form.autorizado.checked) {
    setError("autorizado", "É necessário confirmar autorização antes de executar o diagnóstico.");
    toggleGroupInvalid(grupoConfirmacao, true);
    valido = false;
  } else {
    setError("autorizado", "");
    toggleGroupInvalid(grupoConfirmacao, false);
  }

  btnExecutar.disabled = !valido;
  return valido;
}

// Validação inicial ao carregar a página
validarFormulario();

// ---------------------------------------------------------------------------
// Encerrar sessão — botão explícito (o disparo automático via evento de
// fechar aba se mostrou instável em testes reais, derrubando o servidor
// sozinho logo após abrir; por isso foi substituído por uma ação manual).
// ---------------------------------------------------------------------------
const btnEncerrar = document.getElementById("btn-encerrar");
if (btnEncerrar) {
  btnEncerrar.addEventListener("click", () => {
    if (!confirm("Encerrar o DAST Scan Console e o app-alvo? Esta janela pode ser fechada depois.")) return;
    fetch("/shutdown", { method: "POST" }).finally(() => {
      document.body.innerHTML = "<div style='padding:40px;font-family:system-ui;text-align:center;'><h2>Sessão encerrada.</h2><p>Pode fechar esta aba.</p></div>";
    });
  });
}

// ---------------------------------------------------------------------------
// Envio do formulário + console em tempo real via WebSocket
// ---------------------------------------------------------------------------
form.addEventListener("submit", (e) => {
  e.preventDefault();
  if (!validarFormulario()) return;

  const payload = {
    url: form.alvoTipo.value === "manual" ? urlInput.value.trim() : null,
    usuario: form.authTipo.value === "login" ? usuarioInput.value.trim() : null,
    senha: form.authTipo.value === "login" ? senhaInput.value.trim() : null,
  };

  btnExecutar.disabled = true;
  btnExecutar.textContent = "Executando...";
  consoleOutput.textContent = "";
  resultadoBox.classList.add("hidden");

  const ws = new WebSocket(`ws://${location.host}/ws`);

  ws.onopen = () => {
    ws.send(JSON.stringify({ tipo: "iniciar_scan", payload }));
  };

  ws.onmessage = (event) => {
    const msg = JSON.parse(event.data);
    if (msg.tipo === "log") {
      consoleOutput.textContent += msg.linha + "\n";
      consoleOutput.scrollTop = consoleOutput.scrollHeight;
    } else if (msg.tipo === "concluido") {
      resultadoResumo.textContent = `${msg.totalVulnerabilidades} vulnerabilidade(s) encontrada(s).`;
      resultadoBox.classList.remove("hidden");
      btnExecutar.disabled = false;
      btnExecutar.textContent = "Executar Diagnóstico";
      ws.close();
      // Permanece na mesma aba — o usuário acessa os relatórios pelos
      // botões na tela de resultado, se e quando quiser.
    } else if (msg.tipo === "erro") {
      consoleOutput.textContent += `\n[ERRO] ${msg.mensagem}\n`;
      btnExecutar.disabled = false;
      btnExecutar.textContent = "Executar Diagnóstico";
      ws.close();
    }
  };

  ws.onerror = () => {
    consoleOutput.textContent += "\n[ERRO] Falha na conexão com o servidor.\n";
    btnExecutar.disabled = false;
    btnExecutar.textContent = "Executar Diagnóstico";
  };
});
