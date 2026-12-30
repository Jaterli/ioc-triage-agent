# IOC Triage Agent — contexto del proyecto

> Estado a 29-12-2026. Léelo antes de tocar nada. El usuario escribe en español y quiere las respuestas en español.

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
- Agente completo con 78 tests en verde (`uv run pytest`, sin red ni tokens).
- **Probado de verdad con Groq** (`openai/gpt-oss-120b`) y las **claves reales de las tres fuentes** en `.env`:
  8.8.8.8 → `clean` (90); entrada no válida → 400 sin llamar al modelo. Con IPs recién reportadas en AbuseIPDB
  (16-12-2026): 85.217.149.19 y 80.223.201.173 → `malicious` (90-95; 10-12 detecciones en VT, AbuseIPDB 100);
  213.188.85.213 y 187.13.134.251 → `suspicious` (70; pocas denuncias, 0 en VT). Ninguna estaba en ThreatFox.
- `template.yaml` pasa `cfn-lint`. Paquete de la Lambda ~56 MB (límite 250 MB).
- **Probado con `sam local start-api`** (SAM CLI 1.175 instalado, Docker OK): 200 / 400 correctos. Primera
  petición ~20 s (arranque en frío importando desde `/mnt/e`, lento en WSL), después 3-9 s. Pasos en el README.
- **Desplegado en AWS el 17-12-2026** (pila `ioc-triage-agent`, región **eu-north-1**, Groq `openai/gpt-oss-120b`,
  cuota 200/día). Probado el endpoint público: sin API key → 403; IPs maliciosa / limpia / sospechosa / privada → 200
  coherentes; texto libre → 400. Arranque en frío 2,9 s; memoria usada ~171 MB de 512. Secreto relleno desde `.env`.
- Cuenta de AWS en la **nueva experiencia** (AWS new): el usuario entra con su **AWS Builder ID** (MFA en
  profile.aws.amazon.com); no hay usuarios IAM de consola. CLI: `aws login --region eu-north-1` → rol temporal
  `AccountFullAccessRole` (12 h). Se rechazó el Agent Toolkit de AWS (añadiría reglas a este CLAUDE.md y un MCP con
  permisos sin especificar). AWS CLI 2.44 instalada en `~/.local/bin`.
- **Sesión de `aws login` antigua → CloudFormation falla** (diagnosticado el 29-12-2026). La CLI renueva sola las
  credenciales hasta 90 días, pero la sesión de rol sigue siendo la del login (`sessionContext.attributes.creationDate`
  en CloudTrail). Con una sesión de 12 días, las llamadas directas funcionaban y CloudFormation no: `CreateChangeSet`
  con `TemplateURL` → `S3 error: Access Denied` (el `GetObject` llegaba como `accountId: anonymous`, visto con un
  trail temporal de eventos de datos), y con `TemplateBody` → `The security token included in the request is
  invalid`. Se arregla con `aws logout` + `aws login`. **Antes de cada despliegue: `aws logout && aws login`.**
- **Redesplegado el 29-12-2026** con la decisión 11 (changeset: código de la Lambda + `Body` de la API por arrastre del
  ARN, sin reemplazos). Endpoint: 403 sin clave, 400 texto libre; 6 triajes seguidos → 4 × 200 y 2 × 503 con
  `Retry-After`, máximo 21,6 s; logs sin `Event loop is closed`; arranque en frío 2,8 s; 170 MB; alarma en OK.
- **Publicado en GitHub** (repo público `Jaterli/ioc-triage-agent`, rama `master`). Autor de los commits:
  `Jaterli <jaterli.dev@gmail.com>` (configurado solo en este repo; el historial se reescribió el 17-12-2026 para
  quitar el email antiguo). Revisados ficheros e historial: sin secretos.
- **CI** (`.github/workflows/ci.yml`): `pytest` + `src/requirements.txt` al día con `uv.lock` + `cfn-lint`, en cada
  push a `master` y en los pull requests. Sin secretos. `setup-uv` se fija a versión completa (no publica `v10`).
- **Alarmas por email (29-12-2026)**: tema SNS `ioc-triage-agent-alarms` con suscripción a `AlarmEmail` (parámetro;
  el email no va en el repo, se pasa en `--parameter-overrides`). Dos alarmas: `Errors` de la Lambda (solo timeout o
  fallo de arranque: el handler captura las excepciones) y `5XXError` de la API (≥3 en 5 min). Presupuesto
  `ioc-triage-agent-monthly` de 5 USD/mes creado **con la CLI**, no en la plantilla: CloudFormation no admite
  `AWS::Budgets::Budget` en eu-north-1. Avisos al 80 % real y 100 % previsto. AWS no permite topes de gasto.
- **CD con OIDC (29-12-2026, funcionando)**: en cada push a `master`, tras los tests, el job `plan` crea un changeset
  (tabla en el resumen; sin cambios → lo borra) y `deploy` lo ejecuta tras aprobar el environment `production` y
  comprueba 403 sin API key. Roles en `deploy/github-oidc.yaml` (pila `ioc-triage-agent-cd`): `github-ioc-triage-plan`
  (solo crea changesets, `sub` de `master`), `github-ioc-triage-deploy` (solo los ejecuta, `sub` del environment) y
  `cfn-ioc-triage-exec` (rol de servicio de la pila: recursos `ioc-triage-agent-*`). Secretos en GitHub:
  `AWS_PLAN_ROLE_ARN`, `CFN_EXEC_ROLE_ARN`, `SAM_BUCKET`, `ALARM_EMAIL` y, en el environment, `AWS_DEPLOY_ROLE_ARN`.
  Aprendido: el `sub` lleva IDs (`repo:Jaterli@133173069/ioc-triage-agent@1515639941:...`); el rol de servicio necesita
  `CreateChangeSet` sobre la transformación de SAM; el simulador de IAM da `explicitDeny` por la SCP de regiones si no
  se pasa `aws:RequestedRegion`. El paquete de GitHub sale idéntico al local: un push de solo docs no despliega nada.
  `gh` no está instalado y la terminal de Claude no tiene credenciales de GitHub: los push los hace el usuario.
- `docs/GUIA_TECNICA.md`: guía para desarrolladores que empiezan (aplicación, archivo por archivo y AWS desde cero).

Pendiente (por orden):
1. Commits y push: solo cuando el usuario lo pida.
2. Ideas, sin decidir:
   - Confianza de los `suspicious` algo alta (70 con fuentes contradictorias): valorar un tope en las instrucciones.
   - Herramienta opcional `check_verithreat` contra `GET /api/v1/indicators/lookup` del Gateway de VeriThreat
     (cabecera `X-API-Key`). Solo funciona en local: VeriThreat no está desplegado públicamente, y es software
     propietario, así que no exponer en este repo nada que no sea ya público.
   - **Cliente Java (decidido el 16-12-2026, para después del despliegue)**: microservicio Spring Boot en un **repo
     aparte** que recibe alertas y las enriquece llamando a `/triage` (cliente HTTP, API key, timeouts, reintentos).
     Nunca dentro de este repo: el proyecto se queda solo en Python. Java público y demostrable va en proyectos
     propios (p. ej. Spring Boot en AWS); VeriThreat ya tiene Java, pero es privado.
   - Línea en el CV. La entrada de jaterli.com está escrita (30-12-2026): `../jaterli.com/src/content/projects/2026/IOC
     Triage Agent. Agente de IA para el triaje de indicadores de compromiso en AWS.md` + portada
     `public/images/proyectos/projects.ioc-triage-agent.webp`. Al publicarla, enlazarla desde el README.

## 3. Estructura

```
src/ioc_triage_agent/
  indicators.py   normalización y tipo del indicador (determinista); reglas de VeriThreat
  tools.py        lookups a las 3 fuentes (funciones puras + envoltorios @function_tool) y submit_report
  agent.py        instrucciones, guardrail de entrada, resolve_model (proveedor), build_agent, triage()
  models.py       Settings, AppContext (contexto del SDK), SourceFinding, TriageReport
  config.py       carga de secretos: Secrets Manager (SECRET_ARN) o variables de entorno; caché por contenedor
  handler.py      lambda_handler para API Gateway (proxy): 200 / 400 / 502 / 503 / 504 / 500; plazo total 25 s
  __init__.py     CLI local: `uv run ioc-triage-agent <indicador>`
tests/            conftest (httpx.MockTransport), FakeModel (interfaz Model del SDK), casos de normalización
tests/data/normalization_cases.json   COPIA de verithreat/db/normalization_cases.json
deploy/github-oidc.yaml  roles del CD (OIDC de GitHub + rol de servicio de CloudFormation), pila aparte
template.yaml     SAM: Lambda + API Gateway (API key, throttling, cuota diaria) + Secrets Manager + logs + alarmas → SNS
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
11. **Límite del proveedor del LLM** (28-12-2026; con el plan gratuito de Groq un triaje llegó a 27,8 s):
    `llm_client` con `max_retries=1` y 15 s por llamada; plazo total de 25 s en el handler (`asyncio.wait_for`) → 504;
    `openai.RateLimitError` → 503 con `Retry-After`; `APITimeoutError` → 504; `APIConnectionError` → 502. El cliente
    se crea por triaje y se cierra en un `finally` (si no, al cancelarse: `Event loop is closed`). Medido: 6 triajes
    seguidos → 4 correctos y 2 cortados a 25,0 s, sin errores del event loop.
12. **La pila tiene rol de servicio** (`cfn-ioc-triage-exec`) y se despliega por CD con aprobación manual. Un tipo de
    recurso nuevo en `template.yaml` exige ampliar antes ese rol en `deploy/github-oidc.yaml`. Nunca dar a los roles de
    GitHub permisos sobre recursos directamente: solo changesets.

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
- **CV y textos de candidatura**: no atribuir al usuario experiencia que no esté demostrada. Desplegado el 17-12-2026:
  ya puede decir "OpenAI Agents SDK" y "AWS (Lambda, API Gateway, IAM, Secrets Manager, CloudWatch, SAM)" con este
  proyecto como prueba. No exagerar: es un despliegue serverless de un proyecto personal, no años de experiencia.
- Contexto del usuario: Full Stack, IA y Web3; proyectos en `../` (VeriThreat, isbtccheap, angotest...); web en
  `../jaterli.com` (Astro). Hasta ahora desplegaba en DigitalOcean; este es su primer proyecto en AWS.
