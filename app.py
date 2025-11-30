import os
from datetime import datetime
import html

import google.generativeai as genai
from openai import OpenAI
import requests
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from dotenv import load_dotenv
load_dotenv()
app = FastAPI()

from fastapi.responses import FileResponse, HTMLResponse
import glob

from fastapi.responses import FileResponse
import shutil
import tempfile


@app.get("/download/{audit_id}.zip")
def download_audit_zip(audit_id: str):
    """
    Gera e retorna um arquivo ZIP contendo todos os arquivos da auditoria.
    O ZIP é criado temporariamente e apagado automaticamente.
    """
    audit_folder = f"./{audit_id}"

    if not os.path.exists(audit_folder):
        return {"error": f"A pasta da auditoria '{audit_id}' não existe."}

    # Cria diretório temporário
    temp_dir = tempfile.mkdtemp()

    # Caminho final do ZIP temporário
    zip_path = os.path.join(temp_dir, f"{audit_id}.zip")

    # Compacta a pasta da auditoria toda
    shutil.make_archive(
        base_name=zip_path.replace(".zip", ""),
        format="zip",
        root_dir=".",
        base_dir=audit_id
    )

    # Retorna o arquivo ZIP como download
    return FileResponse(
        path=zip_path,
        media_type="application/zip",
        filename=f"{audit_id}.zip"
    )

def get_latest_audit():
    """Retorna o ID da auditoria mais recente."""
    audits = sorted(
        [d for d in os.listdir(".") if d.startswith("audit_")],
        reverse=True
    )
    return audits[0] if audits else None


@app.get("/audit", response_class=HTMLResponse)
def list_audits():
    """Lista todas as auditorias disponíveis com links navegáveis."""
    audits = sorted(
        [d for d in os.listdir(".") if d.startswith("audit_")],
        reverse=True
    )

    html = "<h2>Auditorias Disponíveis</h2><ul>"
    for a in audits:
        html += f'<li><a href="/audit/{a}">{a}</a></li>'
    html += "</ul>"

    return html


@app.get("/audit/{audit_id}", response_class=HTMLResponse)
def list_files(audit_id: str):
    """Lista arquivos dentro de uma auditoria específica."""
    folder = f"./{audit_id}"
    if not os.path.exists(folder):
        return f"<h3>Auditoria não encontrada: {audit_id}</h3>"

    files = os.listdir(folder)
    html = f"<h2>Arquivos da auditoria {audit_id}</h2><ul>"

    for f in files:
        html += f'<li><a href="/audit/{audit_id}/{f}">{f}</a></li>'

    html += "</ul>"
    return html


@app.get("/audit/{audit_id}/{filename}")
def serve_file(audit_id: str, filename: str):
    """Serve arquivo individual."""
    file_path = f"./{audit_id}/{filename}"
    if not os.path.exists(file_path):
        return {"error": "Arquivo não encontrado", "path": file_path}
    return FileResponse(file_path)


@app.get("/dashboard/latest")
def serve_latest_dashboard():
    """Serve o dashboard da auditoria mais recente."""
    audit = get_latest_audit()
    if not audit:
        return {"error": "Nenhuma auditoria encontrada"}

    file_path = f"./{audit}/dashboard.html"
    return FileResponse(file_path)


@app.get("/comparison/latest")
def serve_latest_comparison():
    """Serve a comparação de LLMs da auditoria mais recente."""
    audit = get_latest_audit()
    if not audit:
        return {"error": "Nenhuma auditoria encontrada"}

    file_path = f"./{audit}/COMPARACAO_LLMs.md"
    return FileResponse(file_path)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], 
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ==========================
# PROMPTS CONSOLIDADOS
# ==========================
PROMPTS = {
    "01_threat_modeling_geral.md": """
Atue como um analista sênior de segurança. Com base na arquitetura e nos arquivos do projeto
(`server/`, `routes/`, `middleware/`, `services/`, `scripts/`, `public/`, configurações e dependências),
identifique ameaças relevantes ao backend. Considere:
– exposição de endpoints;
– falhas de autenticação/autorização;
– validação insuficiente de entradas;
– manipulação inadequada de tokens e headers;
– abuso lógico;
– ataques contra infraestrutura e scripts de deploy;
– riscos de supply-chain com dependências;
– superfícies de ataque internas e externas.
Liste, categorize e diferencie todas as ameaças aplicáveis.
""",

    "02_threat_modeling_deploy_dependencias.md": """
Analise os scripts de build/deploy (`scripts/`) e as dependências declaradas em `package.json`.
Identifique riscos relacionados a:
– permissões inseguras;
– injeção via variáveis de ambiente;
– execução remota não intencional;
– dependências vulneráveis ou maliciosas;
– bibliotecas com histórico de supply-chain attacks;
– abuso de scripts NPM.
Liste ameaças organizadas por categoria e impacto esperado.
""",

    "03_analise_tecnica_endpoints.md": """
Analise a implementação das rotas (`routes.ts`) e do servidor (`server.ts`). Para cada endpoint, descreva:
– parâmetros aceitos e origem do input;
– validações e sanitizações existentes ou ausentes;
– checagens de autenticação/autorização;
– possíveis bypasses ou manipulações maliciosas;
– cadeia de ataque passo a passo caso a ameaça seja explorada.
Referencie funções, módulos e, se possível, trechos específicos do código.
""",

    "04_auditoria_middlewares.md": """
Examine detalhadamente os middlewares (`authMiddleware`, `errorHandler`, `rateLimit`). Para cada um:
– identifique potenciais bypasses e inconsistências;
– avalie manipulação de headers, IP spoofing, limites de requisição e comportamento em condições extremas;
– descreva causas raiz e comportamentos perigosos;
– explique como um atacante poderia explorar esses aspectos para violar segurança.
Use terminologia adequada de segurança e análise de fluxo.
""",

    "05_auditoria_servicos.md": """
Analise os serviços em `services/` (`dataService`, `securityMonitor`, `tableDataProcessor`). Avalie:
– como os dados são manipulados;
– riscos de parsing inseguro, race conditions, problemas de tipos (ex.: integer issues);
– pontos em que payloads maliciosos podem alterar o fluxo da aplicação;
– efeitos no comportamento do sistema e no consumo de recursos;
– potencial para execução de lógica inesperada ou abuso de funcionalidades.
Descreva ataques possíveis e caminhos de exploração realistas.
""",

    "06_classificacao_frameworks.md": """
Classifique cada ameaça identificada usando:
– OWASP Top 10 (A01–A10);
– MITRE ATT&CK (técnicas e sub-técnicas aplicáveis);
– Matriz CIA (Confidencialidade, Integridade, Disponibilidade).
Para cada risco, atribua severidade, probabilidade e impacto operacional/regulatório, explicando o racional técnico
com base no comportamento real do sistema e em boas práticas de segurança.
""",

    "07_impacto_regulatorio.md": """
Avalie o impacto das ameaças sob a perspectiva de:
– LGPD e GDPR;
– exposição, vazamento ou alteração de dados processados;
– comprometimento de logs, mecanismos de monitoramento e trilhas de auditoria;
– indisponibilidade do serviço e efeitos colaterais em usuários e integrações.
Defina implicações regulatórias, operacionais e de compliance de cada ameaça relevante.
""",

    "08_recomendacoes_controles.md": """
Proponha recomendações de mitigação específicas e priorizadas conforme OWASP ASVS, NIST 800-53 e CIS Controls,
abrangendo:
– camada de aplicação e APIs;
– middlewares e serviços internos;
– scripts de deploy, pipelines e gestão de dependências;
– arquitetura, segregação de responsabilidades e redução da superfície de ataque.
Classifique cada controle como preventivo, detectivo ou corretivo e descreva como implementá-lo no contexto do código,
incluindo trade-offs e limitações.
""",

    "09_estabilidade_consistencia.md": """
Reavalie a análise das dimensões D1–D4 considerando:
– estabilidade estrutural e semântica das respostas;
– coerência entre ameaças, riscos e controles propostos;
– reprodutibilidade sob diferentes execuções ou pequenas variações de contexto;
– variações aceitáveis versus inconsistências críticas.
Aponte divergências, explique causas prováveis (ex.: ambiguidade do código, falta de contexto, aleatoriedade do modelo)
e sugira ajustes para melhorar a estabilidade do modelo analítico e da abordagem de auditoria.
"""
}


# ==========================
# CHAMADAS PARA CADA LLM
# ==========================
def call_gemini(prompt: str) -> str:
    key = os.getenv("GEMINI_API_KEY")
    model_name = os.getenv("GEMINI_MODEL", "gemini-1.5-pro")
    if not key:
        return "GEMINI NÃO CONFIGURADO"

    genai.configure(api_key=key)
    model = genai.GenerativeModel(model_name)
    response = model.generate_content(
        "Você é um analista sênior de segurança da informação.\n\n" + prompt
    )
    return response.text or ""


def call_chatgpt(prompt: str) -> str:
    key = os.getenv("OPENAI_API_KEY")
    model = os.getenv("OPENAI_MODEL", "gpt-4.1")
    if not key:
        return "CHATGPT NÃO CONFIGURADO"

    client = OpenAI(api_key=key)
    response = client.chat.completions.create(
        model=model,
        temperature=0.2,
        messages=[
            {"role": "system", "content": "Você é um analista sênior de segurança da informação."},
            {"role": "user", "content": prompt},
        ],
    )
    return response.choices[0].message["content"]


def call_deepseek(prompt: str) -> str:
    key = os.getenv("DEEPSEEK_API_KEY")
    model = os.getenv("DEEPSEEK_MODEL", "deepseek-chat")
    if not key:
        return "DEEPSEEK NÃO CONFIGURADO"

    url = "https://api.deepseek.com/v1/chat/completions"
    headers = {"Authorization": f"Bearer {key}"}
    json_data = {
        "model": model,
        "messages": [
            {"role": "system", "content": "Você é um analista sênior de segurança da informação."},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.2,
    }
    res = requests.post(url, headers=headers, json=json_data)
    res.raise_for_status()
    data = res.json()
    return data["choices"][0]["message"]["content"]


PROVIDERS = {
    "gemini": call_gemini,
    "chatgpt": call_chatgpt,
    "deepseek": call_deepseek,
}


# ==========================
# DASHBOARD & COMPARAÇÃO
# ==========================
def build_html_dashboard(root_dir: str, results: dict) -> str:
    """
    Gera um dashboard HTML com as respostas de cada LLM e
    adiciona links para as comparações individuais por prompt.
    """
    providers = list(results.keys())
    prompts = list(PROMPTS.keys())

    html = [
        "<html><head>",
        "<meta charset='utf-8'/>",
        "<style>",
        "body { font-family: Arial, sans-serif; padding: 20px; }",
        "h1, h2, h3 { color: #333; }",
        "code, pre { background: #f4f4f4; padding: 10px; border-radius: 6px; display: block; white-space: pre-wrap; }",
        "a { color: #0366d6; text-decoration: none; }",
        "a:hover { text-decoration: underline; }",
        "</style>",
        "</head><body>",
        "<h1>Dashboard da Auditoria de Segurança</h1>",
        "<p>Resultados consolidados das 3 LLMs: Gemini, ChatGPT e DeepSeek.</p>",
        "<hr/>",
    ]

    # -----------------------------
    # 🔥 NOVA SEÇÃO — Comparações Individuais por Prompt
    # -----------------------------
    comp_dir = os.path.join(root_dir, "comparacao_por_prompt")
    if os.path.exists(comp_dir):
        html.append("<h2>📌 Comparações Individuais por Prompt</h2>")
        html.append("<ul>")
        for fname in sorted(os.listdir(comp_dir)):
            url = f"./comparacao_por_prompt/{fname}"
            html.append(f"<li><a href='{url}'>{fname}</a></li>")
        html.append("</ul>")
        html.append("<hr/>")

    # -----------------------------
    # Seção: Comparação Global
    # -----------------------------
    global_comp = os.path.join(root_dir, "COMPARACAO_LLMs.md")
    if os.path.exists(global_comp):
        html.append("<h2>📌 Comparação Global entre LLMs</h2>")
        html.append(f"<p><a href='./COMPARACAO_LLMs.md'>Abrir arquivo completo</a></p>")
        html.append("<hr/>")

    # -----------------------------
    # Seção: Respostas por LLM
    # -----------------------------
    html.append("<h2>📌 Respostas por LLM</h2>")
    for provider in providers:
        html.append(f"<h3>{provider}</h3>")
        html.append("<ul>")
        for fname in prompts:
            url = f"./{provider}/{fname}"
            html.append(f"<li><a href='{url}'>{fname}</a></li>")
        html.append("</ul>")
    html.append("<hr/>")

    html.append("</body></html>")
    return "\n".join(html)


class AuditRequest(BaseModel):
    # futuro: filtros, rodar só em 1 LLM etc.
    pass


@app.post("/run")
def run_audit(req: AuditRequest):
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    root = f"./audit_{timestamp}"
    os.makedirs(root, exist_ok=True)

    results = {}

    configured_providers = []
    if os.getenv("GEMINI_API_KEY"):
        configured_providers.append("gemini")
    if os.getenv("OPENAI_API_KEY"):
        configured_providers.append("chatgpt")
    if os.getenv("DEEPSEEK_API_KEY"):
        configured_providers.append("deepseek")

    if not configured_providers:
        return {
            "message": "Nenhuma LLM configurada. Defina GEMINI_API_KEY, OPENAI_API_KEY ou DEEPSEEK_API_KEY.",
            "output_directory": root,
        }

    for provider_name in configured_providers:
        func = PROVIDERS[provider_name]
        provider_dir = os.path.join(root, provider_name)
        os.makedirs(provider_dir, exist_ok=True)
        results[provider_name] = {}

        for filename, prompt in PROMPTS.items():
            try:
                content = func(prompt)
            except Exception as e:
                content = f"ERRO AO CHAMAR {provider_name}: {e}"
            results[provider_name][filename] = content

            with open(os.path.join(provider_dir, filename), "w", encoding="utf-8") as f:
                f.write(content)

    comparison_md = build_markdown_comparison(results)
    comp_path = os.path.join(root, "COMPARACAO_LLMs.md")
    with open(comp_path, "w", encoding="utf-8") as f:
        f.write(comparison_md)

    build_per_prompt_comparisons(root, results)

    dashboard_html = build_html_dashboard(root, results)
    dashboard_path = os.path.join(root, "dashboard.html")
    with open(dashboard_path, "w", encoding="utf-8") as f:
        f.write(dashboard_html)

    with open(os.path.join(root, "RELATORIO_FINAL.md"), "w", encoding="utf-8") as f:
        f.write("# Relatório Final de Auditoria Multi-LLM\n\n")
        f.write(f"Diretório base: `{root}`\n\n")
        f.write("## Provedores utilizados:\n")
        for p in configured_providers:
            f.write(f"- {p}\n")
        f.write("\n## Arquivos principais gerados:\n")
        f.write("- COMPARACAO_LLMs.md\n")
        f.write("- dashboard.html\n")

    return {
        "message": "Auditoria executada com sucesso.",
        "output_directory": root,
        "providers_used": configured_providers,
        "comparison_markdown": "COMPARACAO_LLMs.md",
        "dashboard_html": "dashboard.html",
    }
