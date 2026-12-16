# IOC Triage Agent — contexto del proyecto

> Estado a 16-12-2026. Léelo antes de tocar nada. El usuario escribe en español y quiere las respuestas en español.

## 1. Qué es y para qué

Agente de IA que hace el triaje de un indicador de compromiso (IP, dominio, URL o hash): consulta VirusTotal,
AbuseIPDB y ThreatFox y devuelve un informe tipado (`TriageReport`): veredicto (`malicious | suspicious | clean |
unknown`), confianza 0-100, hallazgos por fuente, resumen y acciones recomendadas.

**Objetivo real: portfolio.** Se creó para cubrir dos requisitos que el usuario no tenía demostrados en una oferta
(Ayesa Digital, *Python AI Agents Developer*): **OpenAI Agents SDK** y **AWS**. Encaja con su perfil de
ciberseguridad (proyecto VeriThreat) y con su post sobre habilidades tech (seguridad donde se cruzan IA y Web3).
Requisito de la oferta aún sin cubrir: **LangChain**.

## 2. Estado

Hecho y verificado:
- Agente completo con 71 tests en verde (`uv run pytest`, sin red ni tokens).
- **Probado de verdad con Groq** (`openai/gpt-oss-120b`) y las **claves reales de las tres fuentes** en `.env`:
  8.8.8.8 → `clean` (90); entrada no válida → 400 sin llamar al modelo. Con IPs recién reportadas en AbuseIPDB
  (16-12-2026): 85.217.149.19 y 80.223.201.173 → `malicious` (90-95; 10-12 detecciones en VT, AbuseIPDB 100);
  213.188.85.213 y 187.13.134.251 → `suspicious` (70; pocas denuncias, 0 en VT). Ninguna estaba en ThreatFox.
- `template.yaml` pasa `cfn-lint`. Paquete de la Lambda ~56 MB (límite 250 MB).
- **Probado con `sam local start-api`** (SAM CLI 1.175 instalado, Docker OK): 200 / 400 correctos. Primera
  petición ~20 s (arranque en frío importando desde `/mnt/e`, lento en WSL), después 3-9 s. Pasos en el README.

Pendiente (por orden):
1. **Primer commit**: el repo tiene `git init` pero ningún commit. Solo cuando el usuario lo pida.
2. **Despliegue en AWS**: no hecho. Falta en la máquina AWS CLI v2 (SAM CLI ya instalado).
   Pasos en el README. Antes: alerta de AWS Budgets (p. ej. 5 €).
3. Subir a GitHub como proyecto público de portfolio (revisar antes que no se cuela ningún secreto).
4. Ideas, sin decidir:
   - Confianza de los `suspicious` algo alta (70 con fuentes contradictorias): valorar un tope en las instrucciones.
   - Herramienta opcional `check_verithreat` contra `GET /api/v1/indicators/lookup` del Gateway de VeriThreat
     (cabecera `X-API-Key`). Solo funciona en local: VeriThreat no está desplegado públicamente, y es software
     propietario, así que no exponer en este repo nada que no sea ya público.
   - CI con GitHub Actions (tests + `cfn-lint`), como en sus otros proyectos.
   - Entrada en jaterli.com (proyecto + post) y línea en el CV cuando esté desplegado.

## 3. Estructura

```
src/ioc_triage_agent/
  indicators.py   normalización y tipo del indicador (determinista); reglas de VeriThreat
  tools.py        lookups a las 3 fuentes (funciones puras + envoltorios @function_tool) y submit_report
  agent.py        instrucciones, guardrail de entrada, resolve_model (proveedor), build_agent, triage()
  models.py       Settings, AppContext (contexto del SDK), SourceFinding, TriageReport
  config.py       carga de secretos: Secrets Manager (SECRET_ARN) o variables de entorno; caché por contenedor
  handler.py      lambda_handler para API Gateway (proxy): 200 / 400 / 502 / 500
  __init__.py     CLI local: `uv run ioc-triage-agent <indicador>`
tests/            conftest (httpx.MockTransport), FakeModel (interfaz Model del SDK), casos de normalización
tests/data/normalization_cases.json   COPIA de verithreat/db/normalization_cases.json
template.yaml     SAM: Lambda + API Gateway (API key, throttling, cuota diaria) + Secrets Manager + logs + alarma
events/event.json evento de ejemplo para `sam local invoke`
```

## 4. Decisiones de diseño (no cambiar sin documentarlo)

1. **Guardrail de entrada determinista con `run_in_parallel=False`**: solo pasa un único indicador válido y se
   evalúa **antes** de llamar al modelo (un test comprueba que el modelo recibe 0 llamadas). Sin coste de tokens.
2. **Tipo y normalización en Python, no en el LLM.** Mismas reglas que `normalize_value` de VeriThreat. Si cambian
   allí, copiar de nuevo el JSON de casos y ajustar `normalize_as`.
3. **El informe se entrega con la herramienta `submit_report`, no con `output_type`.** Motivo: Groq devuelve
   `400 json mode cannot be combined with tool/function calling`. Se usa `tool_choice="required"`,
   `reset_tool_choice=False` y `StopAtTools(["submit_report"])`.
4. **`submit_report` guarda el informe en `ctx.context.report`.** El SDK convierte en texto la salida de las
   herramientas (`final_output` llega como `str`), así que el objeto tipado se recupera del contexto. Si el modelo
   termina sin llamarla → `ReportNotProduced` → 502.
5. **Las herramientas nunca lanzan excepciones al modelo**: devuelven `status` = `ok | not_found | skipped | error`
   y un campo `detail` (también en `not_found`, con texto fijo: si falta, el modelo se lo inventa, a veces en inglés).
   Se llama `detail` **igual que en `SourceFinding`**: con `reason`, el modelo lo copiaba y Groq
   rechazaba la llamada por no cumplir el esquema.
6. **Las IP privadas o reservadas nunca se envían a terceros** (`is_public_ip`).
7. **Proveedor configurable**: sin `LLM_BASE_URL` → OpenAI (`OPENAI_API_KEY`, Responses API). Con `LLM_BASE_URL` +
   `LLM_API_KEY` + `MODEL` → cualquier API compatible vía `OpenAIChatCompletionsModel` (Groq, DigitalOcean...) y se
   desactiva el tracing (envía trazas a OpenAI).
8. **"malicious" exige ≥3 detecciones en VirusTotal** (decisión 10 de VeriThreat: con 1-2 hay ruido).
9. **Límites de coste**: `max_turns=6`, timeout de Lambda 28 s (API Gateway corta a 29 s), cuota diaria y throttling
   en el usage plan, logs sin el indicador completo.
10. **IAM de mínimo privilegio**: la Lambda solo lee su propio secreto.

## 5. Cosas aprendidas del SDK (openai-agents 0.27.0)

- Modelo por defecto del SDK: `gpt-5.6-luna` (si `MODEL` está vacío y se usa OpenAI).
- `Runner.run(..., context=AppContext)`; las herramientas reciben `RunContextWrapper[AppContext]`.
- Uso de tokens: `result.context_wrapper.usage` (`requests`, `input_tokens`, `output_tokens`).
- Para tests sin red: subclase de `agents.Model` que devuelve `ResponseFunctionToolCall` en `get_response`.
- En los tests el tracing se desactiva en `conftest.py` (`OPENAI_AGENTS_DISABLE_TRACING=1`).

## 6. Cómo ejecutar

```bash
uv sync
uv run pytest
set -a; source .env; set +a          # .env NO se versiona; .env.example es la plantilla SIN valores
uv run ioc-triage-agent 8.8.8.8
uvx cfn-lint template.yaml
uv export --no-dev --no-hashes --no-emit-project --no-header -o src/requirements.txt   # si cambian dependencias
```

`env.json` (no se versiona; plantilla `env.example.json`) son las mismas claves para `sam local`, con
`SECRET_ARN` vacío. En WSL hay que usar `sam build --use-container` y `--skip-pull-image` (ver README).

`.env` actual: Groq (`LLM_BASE_URL`, `LLM_API_KEY`, `MODEL=openai/gpt-oss-120b`) y las claves de VirusTotal,
AbuseIPDB y ThreatFox. El 16-12-2026 la clave se puso por
error en `.env.example`; se movió a `.env` antes de cualquier commit.

## 7. Reglas de trabajo

- **Idioma**: identificadores en inglés; comentarios, docstrings, documentación y textos para el usuario en español
  (misma convención que VeriThreat).
- **Secretos**: nunca en `.env.example`, la plantilla ni git. Comprobar `git status` antes de cualquier commit.
- **Commits** solo cuando el usuario lo pida.
- **Licencias**: la API pública de VirusTotal prohíbe el uso comercial y abuse.ch es gratis solo sin ánimo de lucro.
  Este proyecto es de demostración; no presentarlo como producto comercial.
- **CV y textos de candidatura**: no atribuir al usuario experiencia que no esté demostrada. Tras desplegarlo puede
  decir "OpenAI Agents SDK" y "AWS (Lambda, API Gateway, IAM, Secrets Manager, CloudWatch, SAM)" con este proyecto
  como prueba; antes de desplegar, solo el SDK.
- Contexto del usuario: Full Stack, IA y Web3; proyectos en `../` (VeriThreat, isbtccheap, angotest...); web en
  `../jaterli.com` (Astro). Hasta ahora desplegaba en DigitalOcean; este es su primer proyecto en AWS.
