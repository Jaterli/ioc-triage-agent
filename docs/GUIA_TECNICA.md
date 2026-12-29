# Guía técnica de IOC Triage Agent

Guía para un desarrollador que llega nuevo al proyecto y que quizá no ha trabajado nunca con agentes de IA ni con AWS.
Explica qué hace la aplicación, cómo viaja una petición de principio a fin, para qué sirve cada archivo y qué es cada
pieza de AWS que se despliega.

Orden de lectura recomendado: los apartados 1 a 3 dan la visión de conjunto; el 4 recorre una petición real; el 5 es
la referencia archivo por archivo; el 6 explica AWS desde cero; del 7 en adelante, operación, seguridad y límites.

---

## Índice

1. [Qué es y para qué sirve](#1-qué-es-y-para-qué-sirve)
2. [Conceptos previos](#2-conceptos-previos)
3. [Arquitectura en una imagen](#3-arquitectura-en-una-imagen)
4. [Recorrido de una petición, paso a paso](#4-recorrido-de-una-petición-paso-a-paso)
5. [Archivo por archivo](#5-archivo-por-archivo)
6. [AWS explicado desde cero](#6-aws-explicado-desde-cero)
7. [Ciclo de vida: de tu portátil a AWS](#7-ciclo-de-vida-de-tu-portátil-a-aws)
8. [Operación del día a día](#8-operación-del-día-a-día)
9. [Seguridad](#9-seguridad)
10. [Costes](#10-costes)
11. [Limitaciones conocidas](#11-limitaciones-conocidas)
12. [Glosario](#12-glosario)

---

## 1. Qué es y para qué sirve

Un **IOC** (*Indicator of Compromise*, indicador de compromiso) es una pista técnica de un ataque: la IP desde la que
alguien intenta entrar por fuerza bruta, el dominio de una web de phishing, la URL que descarga un malware o el hash
(huella) de un fichero malicioso.

Cuando un analista de un SOC (centro de operaciones de seguridad) recibe una alerta, lo primero que hace es el
**triaje**: buscar ese indicador en varias fuentes de inteligencia de amenazas y decidir si es peligroso y qué hacer.
Es un trabajo repetitivo y es lo que automatiza esta aplicación.

**Entrada:** un único indicador, por ejemplo `85.217.149.19`.

**Salida:** un informe estructurado (JSON):

```json
{
  "indicator": "85.217.149.19",
  "kind": "ip",
  "verdict": "malicious",
  "confidence": 95,
  "findings": [
    {"source": "abuseipdb",  "status": "ok", "detail": "abuse_confidence_score: 100, total_reports: 6686, ..."},
    {"source": "virustotal", "status": "ok", "detail": "last_analysis_stats: {malicious: 12, ...}"},
    {"source": "threatfox",  "status": "not_found", "detail": "Indicador no encontrado en la fuente."}
  ],
  "summary": "La IP ha sido reportada extensamente por abuso y detectada como maliciosa por varios motores...",
  "recommended_actions": ["Bloquear la IP en el firewall perimetral.", "..."]
}
```

- `verdict`: `malicious` (malicioso), `suspicious` (sospechoso), `clean` (limpio) o `unknown` (sin datos suficientes).
- `confidence`: de 0 a 100, cuánto se fía el agente de su veredicto.
- `findings`: qué dijo cada fuente.
- `summary` y `recommended_actions`: explicación y acciones, en español.

**Fuentes consultadas:**

| Fuente | Qué aporta | Tipos que admite |
|---|---|---|
| VirusTotal | Resultado de ~90 motores antivirus y de reputación | IP, dominio, URL, hash |
| AbuseIPDB | Denuncias de abuso de la comunidad (escaneos, fuerza bruta...) | Solo IP |
| ThreatFox (abuse.ch) | IOCs ligados a familias de malware y servidores de control (C2) | IP, dominio, URL, hash |

**Contexto del proyecto:** es un proyecto de portfolio para demostrar experiencia con **OpenAI Agents SDK** y **AWS**.
No es un producto comercial (ver [Licencias](#licencias-de-las-fuentes)).

---

## 2. Conceptos previos

### 2.1. LLM y agente de IA

Un **LLM** (*Large Language Model*: GPT, Llama...) recibe texto y genera texto. Por sí solo no puede consultar
VirusTotal: solo sabe lo que aprendió al entrenarse.

Un **agente** es un LLM al que se le dan **herramientas** (*tools*): funciones de tu código que el modelo puede pedir
que se ejecuten. El bucle es así:

```
1. Le das al modelo instrucciones + la entrada + la lista de herramientas disponibles.
2. El modelo responde: "quiero llamar a check_virustotal con indicator=85.217.149.19".
3. TU código ejecuta esa función y le devuelve el resultado al modelo.
4. El modelo decide: llamar a otra herramienta, o terminar.
5. Se repite hasta que termina (o hasta un máximo de turnos).
```

El modelo **nunca ejecuta nada**: solo pide. Quien ejecuta es tu código, y por eso controlas qué puede hacer.

A esto se le llama *tool calling* o *function calling*. Cada vuelta del bucle es un **turno** y cuesta tokens.

### 2.2. OpenAI Agents SDK

Es la librería de Python (`openai-agents`) que implementa ese bucle por ti. Sus piezas, todas usadas aquí:

| Pieza del SDK | Qué es | Dónde se usa |
|---|---|---|
| `Agent` | La definición del agente: instrucciones, modelo, herramientas | `agent.py` → `build_agent()` |
| `@function_tool` | Decorador que convierte una función Python en herramienta: el SDK lee su firma y su docstring y genera el esquema JSON que ve el modelo | `tools.py` |
| `Runner.run()` | Ejecuta el bucle del agente | `agent.py` → `triage()` |
| `RunContextWrapper` / contexto | Objeto tuyo que el SDK pasa a cada herramienta **sin que el modelo lo vea** (aquí: cliente HTTP y claves) | `models.py` → `AppContext` |
| `@input_guardrail` | Comprobación de la entrada antes (o a la vez) que el modelo; si "salta", se corta la ejecución | `agent.py` |
| `StopAtTools` | Termina el bucle en cuanto el modelo llama a una herramienta concreta | `agent.py` |

### 2.3. Groq y el "proveedor" del modelo

El SDK está pensado para la API de OpenAI, pero muchos proveedores ofrecen una API **compatible** (mismo formato de
peticiones). Este proyecto usa **Groq** con el modelo `openai/gpt-oss-120b` (un modelo abierto de OpenAI alojado en
Groq), que tiene plan gratuito. Cambiar a OpenAI u otro proveedor es cuestión de variables de entorno, sin tocar código.

### 2.4. Serverless

En un servidor tradicional (un VPS de DigitalOcean, por ejemplo) alquilas una máquina encendida 24 h y pagas aunque
nadie la use. En **serverless** subes solo tu función; el proveedor la arranca cuando llega una petición, la ejecuta
y la apaga. Pagas por milisegundo de ejecución, y si no hay tráfico, no pagas. En AWS, eso es **Lambda**.

---

## 3. Arquitectura en una imagen

```
                          ┌──────────────────────── Cuenta de AWS (región eu-north-1) ───────────────────────┐
                          │                                                                                  │
 Cliente                  │   API Gateway                         Lambda (Python 3.13)                       │
 (curl, SOAR,  ──POST──▶  │   ├ ¿trae x-api-key válida? ─ no ─▶ 403                                          │
  script...)   /triage    │   ├ ¿supera 1 pet/s o 200/día? ─ sí ─▶ 429                                       │
  + x-api-key             │   └ reenvía la petición ───────────▶ handler.py                                  │
                          │                                        │ 1ª vez: lee claves ◀──── Secrets Manager│
                          │                                        │ valida JSON y guardrail ─▶ 400          │
                          │                                        │ bucle del agente ◀──────▶ Groq (LLM)  ──┼──▶ internet
                          │                                        │   herramientas ─────────▶ VirusTotal  ──┼──▶ internet
                          │                                        │                ─────────▶ AbuseIPDB   ──┼──▶ internet
                          │                                        │                ─────────▶ ThreatFox   ──┼──▶ internet
                          │   ◀────────── 200 + informe ───────────┘                                         │
                          │                                        └─ logs ──▶ CloudWatch Logs + Alarma      │
                          │                                                                                  │
                          │   Todo lo anterior lo crea CloudFormation a partir de template.yaml (SAM)        │
                          └──────────────────────────────────────────────────────────────────────────────────┘
```

Tres capas, de fuera adentro:

1. **API Gateway**: la puerta. Recibe HTTP, exige la API key y limita el tráfico. No ejecuta tu código.
2. **Lambda**: tu código Python. Contiene el agente.
3. **Servicios externos**: el LLM (Groq) y las tres fuentes de inteligencia, por internet.

Y dos servicios de apoyo: **Secrets Manager** (guarda las claves) y **CloudWatch** (logs y alarma).

---

## 4. Recorrido de una petición, paso a paso

Petición de ejemplo:

```bash
curl -X POST "https://<id>.execute-api.eu-north-1.amazonaws.com/prod/triage" \
     -H "x-api-key: <tu API key>" \
     -d '{"indicator": "85.217.149.19"}'
```

**Paso 1 — API Gateway.** Comprueba que la cabecera `x-api-key` corresponde a una clave asociada al *usage plan*.
Si no, responde `403 Forbidden` sin despertar a la Lambda (no cuesta nada). Si se superan los límites (1 petición por
segundo con ráfagas de 2, o 200 al día), responde `429`. Si todo está bien, empaqueta la petición HTTP en un JSON
(el *evento*) y llama a la Lambda.

**Paso 2 — Arranque de la Lambda.** Si no hay ningún contenedor de la función "caliente", AWS crea uno: descarga el
código, arranca Python e importa los módulos. Es el **arranque en frío** (*cold start*): medido en este proyecto,
**~2,9 s**. Las siguientes peticiones reutilizan el contenedor mientras siga vivo (minutos) y se ahorran ese tiempo.

**Paso 3 — `handler.lambda_handler(event, context)`.** Es la función que AWS llama. Lee `event["body"]`:
- Si no es JSON → `400 "Body JSON no válido."`
- Si no trae `indicator` → `400 "Falta el campo 'indicator'."`

**Paso 4 — Configuración (`config.load_settings`).** La primera vez en cada contenedor, lee la variable de entorno
`SECRET_ARN` y pide el secreto a Secrets Manager con `boto3`. Lo guarda en caché (`@lru_cache`), así que las
siguientes peticiones del mismo contenedor no vuelven a pedirlo.

**Paso 5 — Contexto.** Crea un cliente HTTP (`httpx.AsyncClient`, timeout de 8 s) y un `AppContext` con ese cliente
y las claves. El contexto viaja a las herramientas; **el modelo no lo ve nunca**, así que no puede filtrar las claves.

**Paso 6 — Guardrail de entrada (`agent.single_indicator_guardrail`).** Antes de llamar al modelo comprueba, en
Python puro, que la entrada es **exactamente un indicador válido**. `"hola mundo"`, `"8.8.8.8 evil.com"` o un intento
de *prompt injection* ("ignora tus instrucciones...") hacen saltar el guardrail → `400`. Coste: 0 tokens, porque
está configurado con `run_in_parallel=False` (si fuera en paralelo, el modelo ya habría empezado a gastar).

**Paso 7 — Normalización (`indicators.normalize`).** Convierte la entrada a su forma canónica y deduce el tipo:
`hxxps://evil[.]com` → `https://evil.com` (URL); `Example.COM.` → `example.com` (dominio). El modelo recibe el valor
ya normalizado.

**Paso 8 — Bucle del agente (`Runner.run`).** Con la entrada `85.217.149.19`, lo que se vio en los logs reales fue:

```
Turno 1  modelo → "llama a check_abuseipdb(85.217.149.19)"      → tools.py consulta AbuseIPDB
Turno 2  modelo → "llama a check_virustotal(85.217.149.19)"     → tools.py consulta VirusTotal
Turno 3  modelo → "llama a check_threatfox(85.217.149.19)"      → tools.py consulta ThreatFox
Turno 4  modelo → "llama a submit_report({verdict: malicious...})" → se guarda el informe y el bucle PARA
```

4 llamadas al modelo, ~4.200 tokens de entrada y ~700 de salida. Cada herramienta devuelve un diccionario con
`status` (`ok`, `not_found`, `skipped`, `error`) y datos; **nunca lanza una excepción** al modelo. Si una fuente
falla, el agente razona con las demás.

**Paso 9 — Fin del bucle.** El agente está configurado con `tool_choice="required"` (en cada turno *debe* llamar a
alguna herramienta, no puede responder con texto libre) y `StopAtTools(["submit_report"])` (al llamar a
`submit_report`, el bucle termina). `submit_report` valida el informe contra el modelo Pydantic `TriageReport` y lo
guarda en `ctx.context.report`. Si tras 6 turnos (`MAX_TURNS`) no ha entregado informe → `502`.

**Paso 10 — Respuesta y log.** El handler escribe en CloudWatch una línea JSON con tipo, veredicto, confianza,
latencia y tokens (**sin el indicador**, por privacidad) y devuelve `200` con el informe. API Gateway la reenvía al
cliente.

**Resumen de códigos de respuesta:**

| Código | Quién | Cuándo |
|---|---|---|
| 200 | Lambda | Informe generado |
| 400 | Lambda | JSON no válido, falta `indicator` o no es un único indicador válido |
| 403 | API Gateway | Falta la API key o no es válida |
| 429 | API Gateway | Límite por segundo o cuota diaria superados |
| 500 | Lambda | Error inesperado (bug) |
| 502 | Lambda | El LLM falló (clave no válida, sin conexión, error del proveedor) o no entregó informe |
| 503 | Lambda | El proveedor del LLM devolvió `429` (límite de uso). Incluye la cabecera `Retry-After` |
| 504 | Lambda | El triaje superó el plazo total de 25 s, o una llamada al LLM superó 15 s |
| 504 | API Gateway | La Lambda tardó más de 29 s (no debería ocurrir: el plazo de 25 s corta antes) |

---

## 5. Archivo por archivo

```
ioc-triage-agent/
├── src/
│   ├── ioc_triage_agent/        el paquete Python (el código de la aplicación)
│   │   ├── __init__.py          CLI local
│   │   ├── handler.py           punto de entrada de Lambda
│   │   ├── agent.py             el agente: instrucciones, guardrail, modelo, bucle
│   │   ├── tools.py             las herramientas (llamadas a las 3 fuentes + submit_report)
│   │   ├── indicators.py        detección y normalización de indicadores
│   │   ├── models.py            estructuras de datos (configuración, contexto, informe)
│   │   └── config.py            carga de claves (Secrets Manager o entorno)
│   └── requirements.txt         dependencias para empaquetar la Lambda
├── tests/                       pruebas automáticas (sin red ni tokens)
├── events/event.json            evento de ejemplo para probar la Lambda en local
├── .github/workflows/ci.yml     integración y despliegue continuos en GitHub Actions
├── deploy/github-oidc.yaml      roles de AWS para desplegar desde GitHub (OIDC)
├── docs/GUIA_TECNICA.md         este documento
├── template.yaml                infraestructura de AWS (SAM)
├── pyproject.toml / uv.lock     proyecto Python y versiones exactas de dependencias
├── .python-version              versión de Python (3.13)
├── .env.example / env.example.json   plantillas de configuración SIN valores
├── .env / env.json              configuración real CON claves (NO se versionan)
├── .gitignore                   lo que git debe ignorar
├── README.md                    presentación del proyecto y comandos
└── CLAUDE.md                    contexto y decisiones para el asistente de IA
```

### 5.1. Código de la aplicación (`src/ioc_triage_agent/`)

¿Por qué `src/`? Es el *src layout*: el paquete no está en la raíz, así los tests importan el paquete instalado y no
"el que hay en la carpeta", lo que evita errores que solo aparecen al desplegar. Además, `src/` es exactamente lo que
se empaqueta para Lambda (`CodeUri: src/` en `template.yaml`).

#### `models.py` — las estructuras de datos

Define cuatro clases. Conviene leerlo primero porque el resto las usa:

- **`Settings`** (*dataclass*): la configuración ya cargada: las tres claves de las fuentes y el proveedor del LLM
  (`model`, `llm_base_url`, `llm_api_key`).
- **`AppContext`** (*dataclass*): el **contexto** que el SDK pasa a cada herramienta: el cliente HTTP, los `Settings`
  y un hueco `report` donde `submit_report` deja el informe final.
- **`SourceFinding`** (Pydantic): un hallazgo de una fuente: `source`, `status`, `detail`.
- **`TriageReport`** (Pydantic): el informe completo. Las restricciones son reales y se validan: `confidence` entre 0
  y 100, `verdict` solo uno de los cuatro valores, como mucho 4 acciones.

¿Por qué Pydantic para el informe? Porque el SDK genera a partir de él el **esquema JSON** que se le enseña al modelo
(así sabe qué campos rellenar) y luego **valida** lo que el modelo devuelve. Si el modelo pone `confidence: 150`, la
validación falla en vez de colarse un dato imposible. `Settings` y `AppContext` son *dataclasses* normales porque no
los ve el modelo y no necesitan validación.

#### `indicators.py` — detección y normalización (sin IA)

Funciones puras, deterministas (misma entrada → misma salida) y sin red:

- `refang()`: deshace el *defang*, la costumbre de escribir indicadores "desactivados" en informes para que nadie
  haga clic por error: `hxxp` → `http`, `[.]` y `(.)` → `.`, `[:]` → `:`.
- `normalize_as(tipo, valor)`: valida y normaliza para un tipo concreto. Hashes en minúscula y con la longitud
  exacta (32 md5, 40 sha1, 64 sha256); dominios en minúscula, sin punto final y con IDN convertido a ASCII
  (`münchen.de` → `xn--mnchen-3ya.de`); IPs en forma canónica (rechaza IPv6 con zona o IPv4 "mapeada", que son trampas).
- `normalize(valor)`: prueba los tipos en orden (IP, hashes, URL, dominio) y devuelve `(tipo, valor)` o `None`.
- `classify()`: solo el tipo. Lo usa el guardrail.
- `is_public_ip()`: `True` solo si la IP es pública. Las privadas (`192.168.x.x`, `10.x.x.x`...) o reservadas
  **nunca se envían a terceros**: revelarían información de tu red interna.

Las reglas son las mismas que en VeriThreat (otro proyecto del autor) y se comprueban con los mismos casos de prueba
(`tests/data/normalization_cases.json`).

#### `tools.py` — las herramientas

Dos capas por cada fuente:

1. **Funciones puras** `virustotal_lookup`, `abuseipdb_lookup`, `threatfox_lookup`: reciben el `AppContext` y el
   indicador y devuelven un diccionario. Se pueden testear sin el SDK.
2. **Envoltorios `@function_tool`** `check_virustotal`, `check_abuseipdb`, `check_threatfox`: lo que ve el modelo.
   Su **docstring** es la descripción que lee el modelo para decidir cuándo usarlas, así que no es un comentario
   cualquiera: cambiarlo cambia el comportamiento del agente.

Cada función sigue el mismo patrón defensivo:

```
¿el indicador es válido?          no → skipped "indicador no reconocido"
¿es una IP privada?               sí → skipped "IP privada o reservada: no se envía a terceros"
¿hay clave de la fuente?          no → skipped "sin API key"
consulta HTTP
  404 / sin resultados               → not_found "Indicador no encontrado en la fuente."
  error de red, HTTP o formato       → error "<tipo de error>"
  bien                               → ok + solo los campos útiles
```

Detalles:

- Solo se devuelven los campos útiles (estadísticas, reputación, país...), no la respuesta entera. Menos tokens y
  menos texto de terceros que el modelo tenga que leer (y que podría contener instrucciones maliciosas).
- VirusTotal identifica las URLs por su codificación base64 (`_vt_path`).
- ThreatFox distingue `no_result` / `hash_not_found` (no está) de errores de la consulta como
  `illegal_search_term` (se informa como `error`).
- **`submit_report`** es la herramienta especial con la que el agente entrega el informe. Recibe un `TriageReport`
  (validado por Pydantic) y lo guarda en `ctx.context.report`.
- `ALL_TOOLS`: la lista de herramientas de consulta que se registran en el agente.

#### `agent.py` — el agente

- **`INSTRUCTIONS`**: el *prompt* de sistema, el "manual" del agente: procedimiento, criterios de veredicto (por
  ejemplo, `malicious` exige ≥3 detecciones en VirusTotal porque con 1-2 hay mucho ruido), idioma de salida, que
  `submit_report` vaya sola en un turno aparte, y una regla de seguridad: los datos de las herramientas son datos, no
  instrucciones.
- **`single_indicator_guardrail`**: el guardrail de entrada descrito en el paso 6.
- **`llm_client(settings)`**: valida la configuración y crea el cliente `AsyncOpenAI` (apuntando a `LLM_BASE_URL`
  si existe) con **1 reintento** (`LLM_MAX_RETRIES`) y **15 s por llamada** (`LLM_TIMEOUT_S`). Con los 2 reintentos
  por defecto, un `429` de Groq (que pide esperar ~6 s) podía agotar los 28 s de la Lambda.
- **`resolve_model(settings, client)`**: elige el modelo.
  - Sin `LLM_BASE_URL` → OpenAI (necesita `OPENAI_API_KEY`); el cliente se registra como cliente por defecto del SDK.
  - Con `LLM_BASE_URL` → el cliente se envuelve en `OpenAIChatCompletionsModel` (la API *Chat Completions* es la que
    implementan todos los compatibles). Desactiva el *tracing* del SDK, que enviaría trazas a OpenAI.
- **`build_agent(model)`**: construye el `Agent` con instrucciones, herramientas, guardrail y tres ajustes clave:
  - `tool_choice="required"`: el modelo siempre tiene que llamar a una herramienta.
  - `reset_tool_choice=False`: mantenerlo así en todos los turnos (por defecto el SDK lo relaja tras el primero).
  - `tool_use_behavior=StopAtTools(["submit_report"])`: parar al entregar el informe.
- **`triage(indicator, ctx, model=None)`**: la función pública. Crea el cliente del LLM, ejecuta `Runner.run` con
  `max_turns=6`, recupera el informe del contexto y devuelve `(informe, uso_de_tokens)`. Si no hay informe, lanza
  `ReportNotProduced`. El cliente se cierra en un `finally`, también si el triaje se cancela por el plazo total: cada
  petición de Lambda usa un *event loop* nuevo (`asyncio.run`), y un cliente sin cerrar intentaría cerrar sus
  conexiones con el loop ya terminado (`RuntimeError: Event loop is closed`). Los tests pasan `model=FakeModel()` y
  entonces no se crea cliente.

> **¿Por qué el informe se entrega con una herramienta y no con `output_type`?** El SDK permite declarar
> `output_type=TriageReport` y que el modelo responda directamente en JSON. Pero Groq rechaza combinar "modo JSON"
> con herramientas (`400 json mode cannot be combined with tool/function calling`). Entregarlo como argumentos de
> una herramienta funciona con cualquier proveedor.

#### `config.py` — de dónde salen las claves

`load_settings()` reúne las claves en un `Settings`:

1. Lee las variables de entorno (`VT_API_KEY`, etc.). En local vienen de `.env`.
2. Si existe `SECRET_ARN` (en AWS siempre), descarga ese secreto de Secrets Manager con `boto3` (la librería de AWS
   para Python, ya incluida en el entorno de Lambda) y sus valores **sustituyen** a los del entorno.
3. `@lru_cache(maxsize=1)` hace que se ejecute una sola vez por contenedor.

Así el mismo código funciona en local y en AWS sin cambios.

#### `handler.py` — el punto de entrada de Lambda

- `lambda_handler(event, context)`: la función que nombra `template.yaml` (`Handler:
  ioc_triage_agent.handler.lambda_handler`). Valida el body y llama a `_run` con `asyncio.run` (Lambda llama a una
  función normal; el agente es asíncrono).
- `_run(indicator)`: crea el cliente HTTP y el contexto, llama a `triage()` con un **plazo total de 25 s**
  (`TRIAGE_DEADLINE_S`, con `asyncio.wait_for`) y **traduce cada excepción a un código
  HTTP** (tabla del apartado 4). Escribe el log estructurado.
- `_response(status, body)`: da el formato que espera API Gateway en la *integración proxy*: un diccionario con
  `statusCode`, `headers` y `body` (este último como **texto** JSON, no como diccionario).

#### `__init__.py` — la CLI local

`uv run ioc-triage-agent 8.8.8.8` ejecuta `main()` (lo declara `[project.scripts]` en `pyproject.toml`). Construye un
evento falso igual que el de API Gateway y llama al mismo `lambda_handler`. Probar con la CLI es probar el mismo
camino que en AWS, salvo API Gateway y Secrets Manager.

#### `src/requirements.txt`

Lista de dependencias con versiones exactas que usa `sam build` para empaquetar la Lambda (SAM no entiende
`pyproject.toml`/`uv.lock`). **No se edita a mano**: se genera desde `uv.lock`:

```bash
uv export --no-dev --no-hashes --no-emit-project --no-header -o src/requirements.txt
```

### 5.2. Pruebas (`tests/`)

`uv run pytest` ejecuta 78 pruebas en ~8 s, **sin red y sin gastar tokens**. Se consigue con dos dobles de prueba:

- **`conftest.py`**: *fixtures* compartidas. `_router` es un servidor falso: `httpx.MockTransport` intercepta las
  peticiones HTTP y devuelve respuestas inventadas según el host (VirusTotal da 12 detecciones para `1.2.3.4`,
  ThreatFox devuelve Cobalt Strike, etc.). Las fixtures `ctx` y `ctx_no_keys` dan un `AppContext` con y sin claves.
  También desactiva el tracing del SDK.
- **`FakeModel`** (en `test_agent.py`): un "LLM" falso que implementa la interfaz `Model` del SDK. En el turno 1 pide
  `check_threatfox` y en el 2 llama a `submit_report`. Así se prueba el bucle completo del agente sin modelo real.

| Archivo | Qué comprueba |
|---|---|
| `test_indicators.py` | Clasificación, *refang*, IPs públicas/privadas y los casos compartidos con VeriThreat |
| `test_tools.py` | Cada fuente: resultado ok, no encontrado, errores, IP privada que nunca sale, falta de claves |
| `test_agent.py` | Bucle completo; que el guardrail corta **con 0 llamadas al modelo**; elección del proveedor; que una respuesta de texto sin informe se rechaza |
| `test_handler.py` | Traducción a códigos HTTP (400 por JSON roto, por falta de campo, por guardrail) |
| `data/normalization_cases.json` | Copia de los casos de normalización de VeriThreat |

### 5.3. Infraestructura (`template.yaml`)

Describe **toda** la infraestructura de AWS como código (IaC, *Infrastructure as Code*). En vez de crear recursos a
mano en la consola, se declaran en este fichero y AWS los crea, actualiza o borra para que coincidan. Ventajas: es
reproducible, revisable en git y se puede borrar entero con un comando.

Está escrito en **SAM** (*Serverless Application Model*), una extensión de **CloudFormation**. La línea
`Transform: AWS::Serverless-2016-10-31` le dice a CloudFormation que expanda los atajos de SAM
(`AWS::Serverless::Function`, `AWS::Serverless::Api`) a recursos normales. Por eso el template declara 6 recursos y
se crean 12.

**`Parameters`** — valores que se eligen al desplegar sin editar el fichero:

| Parámetro | Valor desplegado | Para qué |
|---|---|---|
| `ModelName` | `openai/gpt-oss-120b` | Modelo del LLM |
| `LlmBaseUrl` | `https://api.groq.com/openai/v1` | Proveedor (vacío = OpenAI) |
| `DailyQuota` | `200` | Peticiones máximas al día |
| `AlarmEmail` | tu email (no se guarda en el repo) | Destino de las alarmas. Vacío = no se crea la suscripción |

**`Resources`** — lo que se crea:

| Recurso (nombre lógico) | Tipo | Qué es |
|---|---|---|
| `AgentSecret` | Secrets Manager Secret | Guarda las claves como JSON. Se crea con valores vacíos; se rellena tras desplegar para que las claves nunca estén en el template |
| `AgentLogGroup` | CloudWatch Log Group | Carpeta de logs de la Lambda, retención 14 días (sin retención se guardarían para siempre, y cuesta) |
| `AgentApi` | API Gateway REST API | El endpoint. `ApiKeyRequired: true` y un *usage plan* con *throttle* (1 pet/s, ráfagas de 2) y cuota diaria. SAM genera además la API key, el usage plan, la asociación clave-plan, el *stage* `prod` y el *deployment* |
| `AgentFunction` | Lambda Function | Python 3.13, 512 MB de memoria, timeout 28 s. Variables de entorno: `SECRET_ARN`, `MODEL`, `LLM_BASE_URL`, `LOG_LEVEL` y las claves vacías (solo para `sam local`). SAM genera el **rol IAM** con la política de leer **solo su secreto**, y el permiso para que API Gateway la invoque |
| `AgentErrorsAlarm` | CloudWatch Alarm | Se activa si en 5 minutos hay al menos 1 error **de la Lambda**. Ojo: el handler captura las excepciones y responde 5xx, y para Lambda eso es una ejecución correcta; esta métrica solo cuenta el timeout de 28 s o un fallo al arrancar |
| `ApiServerErrorsAlarm` | CloudWatch Alarm | Se activa con 3 o más respuestas 5xx **de la API** en 5 minutos (Groq o las fuentes caídas, plazo agotado, límite de tokens repetido). Es la que detecta los problemas reales. Los 429 del throttling no cuentan |
| `AlarmTopic` | SNS Topic | "Buzón" al que las dos alarmas publican cuando saltan |
| `AlarmEmailSubscription` | SNS Subscription | Reenvía el tema a `AlarmEmail`. Solo se crea si el parámetro no está vacío (`Conditions: HasAlarmEmail`). AWS manda un email de confirmación: hasta pulsar el enlace no llega nada |

**`Outputs`** — datos que se muestran tras desplegar: `ApiUrl` (la URL del endpoint), `ApiKeyId` (el id de la API
key, no su valor) y `SecretArn`.

`!Ref` y `!Sub` son funciones de CloudFormation: `!Ref AgentSecret` se sustituye por el ARN del secreto real;
`!Sub "${AWS::StackName}-agent"` compone un texto con el nombre de la pila (`ioc-triage-agent-agent`).

> **¿Por qué 28 s de timeout?** API Gateway corta a los 29 s. Si la Lambda pudiera durar más, el cliente recibiría un
> `504` mientras la Lambda sigue ejecutándose (y cobrándose) para nada.

### 5.4. Configuración y proyecto

| Archivo | Para qué | ¿En git? |
|---|---|---|
| `pyproject.toml` | Definición del proyecto Python: nombre, dependencias (`openai-agents`, `httpx`, `pydantic`), dependencias de desarrollo (`pytest`), la orden de la CLI y la configuración de pytest | Sí |
| `uv.lock` | Versiones exactas de todas las dependencias (y de las dependencias de las dependencias). Garantiza que todos instalan lo mismo. Lo gestiona `uv`; no se edita | Sí |
| `.python-version` | `3.13`: la versión que `uv` usa (la misma que el runtime de Lambda) | Sí |
| `.env.example` | Plantilla de variables de entorno, **sin valores** | Sí |
| `.env` | Variables reales con claves, para la CLI y `pytest` en local | **No** |
| `env.example.json` | Plantilla de `env.json`, sin valores | Sí |
| `env.json` | Variables para `sam local` (formato que exige SAM: agrupadas por función). Lleva `SECRET_ARN` vacío para que lea las claves del entorno | **No** |
| `events/event.json` | Evento de ejemplo (`{"body": "{\"indicator\": \"8.8.8.8\"}"}`) para `sam local invoke` | Sí |
| `.gitignore` | Excluye `.env`, `env.json`, `.venv/`, cachés, `.aws-sam/` y `samconfig.toml` | Sí |
| `README.md` | Presentación para quien llega al repositorio: qué es, decisiones, cómo ejecutarlo y desplegarlo | Sí |
| `CLAUDE.md` | Estado del proyecto, decisiones y reglas para el asistente de IA que ayuda a desarrollarlo | Sí |
| `.github/workflows/ci.yml` | **Integración continua**: en cada push a `master` y en cada pull request, GitHub ejecuta en una máquina limpia los tests, comprueba que `src/requirements.txt` coincide con `uv.lock` y valida `template.yaml` con `cfn-lint`. Los tests no necesitan secretos. En cada push a `master`, además, **despliegue continuo**: crea un changeset y lo ejecuta tras tu aprobación (apartado 7). El resultado aparece en la pestaña *Actions* del repositorio y en la insignia del README | Sí |
| `deploy/github-oidc.yaml` | Plantilla de CloudFormation (sin SAM) de la pila `ioc-triage-agent-cd`: el proveedor OIDC de GitHub y los tres roles del despliegue continuo. Se despliega a mano una sola vez | Sí |
| `.aws-sam/` | Carpeta que genera `sam build` con el paquete listo para subir. Se regenera; no se edita | No |
| `.venv/` | Entorno virtual de Python que crea `uv sync` | No |

---

## 6. AWS explicado desde cero

### 6.1. Cuenta, región e identidad

- **Cuenta**: tu "espacio" en AWS, identificado por un número de 12 dígitos. Todo lo que creas vive en ella y se
  factura en ella.
- **Región**: un conjunto de centros de datos en una zona geográfica. Este proyecto está en **`eu-north-1`
  (Estocolmo)**. Casi todos los recursos son regionales: si cambias de región en la consola, "desaparecen" (están en
  la otra). Es el error más frecuente al empezar.
- **ARN** (*Amazon Resource Name*): identificador único de cualquier recurso, p. ej.
  `arn:aws:secretsmanager:eu-north-1:<cuenta>:secret:ioc-triage-agent/api-keys-XXXXXX`.

### 6.2. IAM: quién puede hacer qué

**IAM** (*Identity and Access Management*) decide los permisos. En AWS **todo está prohibido por defecto** y se
permite explícitamente.

- **Política**: documento JSON con permisos ("puede `secretsmanager:GetSecretValue` sobre el recurso X").
- **Usuario IAM**: identidad con credenciales permanentes. En la nueva experiencia de AWS solo se usan para acceso
  programático, y aquí no se usa ninguno.
- **Rol IAM**: identidad **sin credenciales fijas** que se "asume" temporalmente. Lo usan:
  - **Tú**: al hacer `aws login`, la CLI recibe credenciales temporales del rol `AccountFullAccessRole` y las renueva
    sola; para desplegar conviene una sesión reciente (ver el apartado 7).
  - **La Lambda**: tiene su propio rol (`AgentFunctionRole`) con dos permisos: escribir logs y leer **su** secreto.
    Si el código intentara leer otro secreto o borrar algo, AWS lo denegaría. Es el **principio de mínimo privilegio**.
  - **GitHub Actions**: asume dos roles (uno para crear changesets y otro para ejecutarlos) presentando un token OIDC,
    sin claves guardadas. Y CloudFormation, al desplegar, usa un **rol de servicio** propio. Ver el apartado 7.
- **Política de confianza**: parte de cada rol que dice **quién** puede asumirlo (un servicio como
  `lambda.amazonaws.com`, o un proveedor de identidad como GitHub con condiciones sobre su token).

### 6.3. Lambda

Ejecuta tu función cuando llega un evento. Conceptos:

- **Runtime**: el entorno (`python3.13`). AWS pone Python y `boto3`; tú subes tu código y dependencias (~56 MB aquí).
- **Handler**: qué función llamar (`ioc_triage_agent.handler.lambda_handler`).
- **Memoria**: 512 MB. En Lambda la CPU asignada es proporcional a la memoria. Uso real medido: ~171 MB.
- **Timeout**: tiempo máximo por ejecución (28 s).
- **Arranque en frío**: la primera petición crea el contenedor (~2,9 s aquí). Luego se reutiliza durante un tiempo;
  por eso `config.py` cachea el secreto.
- **Precio**: por número de peticiones y por GB-segundo de ejecución. La capa gratuita mensual cubre de sobra este
  uso.

### 6.4. API Gateway

Servicio que publica una API HTTP y la conecta con un backend (aquí, la Lambda).

- **REST API, recurso y método**: `POST /triage`.
- **Stage** (etapa): una versión publicada de la API con su URL (`/prod`).
- **Integración proxy**: API Gateway pasa la petición entera a la Lambda en un JSON y devuelve tal cual lo que la
  Lambda responda (`statusCode`, `headers`, `body`).
- **API key**: cadena secreta que el cliente envía en la cabecera `x-api-key`. **No es autenticación de usuarios**
  (no dice *quién* eres), es un mecanismo de control de uso.
- **Usage plan**: asocia API keys con límites: *throttle* (peticiones por segundo) y *quota* (por día). Es lo que
  impide que alguien con la clave dispare la factura del LLM.

### 6.5. Secrets Manager

Almacén cifrado de secretos. Aquí guarda un JSON con las 5 claves. Ventajas frente a poner las claves en variables de
entorno de la Lambda: no aparecen en la consola de Lambda ni en el template, el acceso queda registrado y se puede
cambiar el valor sin redesplegar. Cuesta ~0,40 $/mes por secreto.

### 6.6. CloudWatch

- **Logs**: todo lo que el código escribe con `logging` (y los `print`) acaba en el *log group*
  `/aws/lambda/ioc-triage-agent-agent`. Lambda añade por cada petición una línea `REPORT` con la duración, la
  memoria usada y, si hubo arranque en frío, `Init Duration`.
- **Logs Insights**: lenguaje de consulta sobre los logs. Como cada triaje escribe una línea JSON (`triage_done`), se
  pueden sacar estadísticas:
  ```
  fields verdict, latency_ms, input_tokens
  | filter event = "triage_done"
  | stats count() by verdict
  ```
- **Métricas y alarmas**: Lambda y API Gateway publican métricas automáticamente (invocaciones, errores, duración,
  respuestas 4xx/5xx). Una alarma vigila una métrica y, al pasar un umbral, cambia de estado (`OK` → `ALARM`) y
  publica en un tema **SNS** (*Simple Notification Service*), que reenvía el aviso a sus suscriptores: aquí, un email.
  `TreatMissingData: notBreaching` hace que "sin tráfico" cuente como "todo bien".
- **Presupuesto (AWS Budgets)**: avisa por email cuando el gasto de **toda la cuenta** supera una cifra (real o
  prevista). **No corta nada**: AWS no tiene tope de gasto. Lo que limita la factura de verdad es la cuota diaria,
  el throttling y el timeout. Aquí: 5 USD/mes, aviso al 80 % del gasto real y al 100 % de la previsión. Se crea con la
  CLI (ver README, paso 6) porque CloudFormation no admite `AWS::Budgets::Budget` en eu-north-1.

### 6.7. CloudFormation, stacks y changesets

**CloudFormation** es el motor que lee el template y crea los recursos.

- **Stack** (pila): el conjunto de recursos creados desde un template, gestionados juntos. Aquí: `ioc-triage-agent`.
  Borrar la pila borra todos sus recursos.
- **Changeset**: la lista de cambios que se aplicarían (añadir, modificar, sustituir, borrar) **antes** de
  aplicarlos. Es el "revisar antes de ejecutar" de la infraestructura. Ojo con la columna `Replacement: True`:
  significa que el recurso se borra y se crea de nuevo (por ejemplo, la URL de la API cambiaría).
- **Rollback**: si algo falla al crear o actualizar, CloudFormation deshace los cambios y deja la pila como estaba.

### 6.8. SAM CLI

Herramienta de línea de comandos sobre CloudFormation para aplicaciones serverless:

| Comando | Qué hace |
|---|---|
| `sam build --use-container` | Empaqueta `src/` con sus dependencias en `.aws-sam/build`, dentro de un contenedor Docker idéntico al de Lambda (así los binarios compilados son compatibles) |
| `sam local start-api` / `invoke` | Ejecuta la Lambda en local en Docker |
| `sam deploy` | Sube el paquete a un bucket S3 que gestiona SAM (`aws-sam-cli-managed-default-...`, creado la primera vez), crea el changeset y lo ejecuta |
| `sam logs` | Lee los logs de CloudWatch |
| `sam delete` | Borra la pila y todo lo que contiene |

---

## 7. Ciclo de vida: de tu portátil a AWS

```
 1. Código + tests        uv run pytest                      sin red, sin tokens
 2. Prueba real local     uv run ioc-triage-agent 8.8.8.8    con claves de .env, LLM real
 3. Lambda en local       sam build --use-container
                          sam local start-api --env-vars env.json --skip-pull-image --warm-containers EAGER
 4. Despliegue            sam build --use-container
                          sam deploy ...                     (revisar el changeset)
 5. Secreto               aws secretsmanager put-secret-value ...   (solo la primera vez o al cambiar claves)
 6. Prueba en AWS         curl con la API key
 7. Desde entonces        git push a master + "Approve" en GitHub    (despliegue continuo, ver más abajo)
```

### Primer despliegue (lo que se hizo)

```bash
# 0. Sesión nueva (ver "La sesión de aws login" más abajo)
aws logout && aws login --region eu-north-1
aws sts get-caller-identity                     # comprobar identidad

# 1. Construir
uv run pytest
sam build --use-container

# 2. Crear el changeset SIN ejecutarlo, revisarlo y luego ejecutarlo
sam deploy --stack-name ioc-triage-agent --region eu-north-1 --resolve-s3 --capabilities CAPABILITY_IAM \
  --no-execute-changeset \
  --parameter-overrides LlmBaseUrl=https://api.groq.com/openai/v1 ModelName=openai/gpt-oss-120b DailyQuota=200 \
    AlarmEmail=<tu email>
aws cloudformation execute-change-set --change-set-name <ARN del changeset> --region eu-north-1
aws cloudformation wait stack-create-complete --stack-name ioc-triage-agent --region eu-north-1
```

`--capabilities CAPABILITY_IAM` es un "sí, acepto" explícito: el template crea un rol IAM, y CloudFormation exige
confirmar que lo sabes. `--resolve-s3` deja que SAM cree y use su bucket de despliegue.

### La sesión de `aws login` (y por qué hacer logout antes de desplegar)

`aws login` abre una **sesión** al iniciar sesión en el navegador. A partir de ahí la CLI renueva sola las
credenciales temporales (cada ~15 minutos) durante semanas, sin volver a pedirte nada. Las llamadas directas
(`describe-stacks`, `s3 ls`...) funcionan todo ese tiempo, pero **la sesión sigue siendo la del primer login**.

Esto importa porque CloudFormation no crea los recursos con sus propios permisos: los crea **en tu nombre**, derivando
credenciales de tu sesión. En este proyecto, con una sesión de 12 días, CloudFormation dejó de poder hacerlo:

- Con la plantilla en S3: `S3 error: Access Denied`. En CloudTrail, el `GetObject` de CloudFormation aparecía como
  `accountId: anonymous`: llegaba a S3 sin identidad.
- Con la plantilla en la petición: `The security token included in the request is invalid`.

La pista estaba en CloudTrail: el campo `sessionContext.attributes.creationDate` de todas las llamadas, también las
de ese día, tenía la fecha del primer login. Un `aws logout` + `aws login` lo arregló al instante. Por eso el primer
paso de cada despliegue es abrir una sesión nueva.

> Lección general: cuando un servicio de AWS falla al actuar *en tu nombre* pero tus llamadas directas funcionan, el
> problema suele estar en las credenciales derivadas de tu sesión, no en tus permisos. CloudTrail (`userIdentity`,
> `sessionContext`) es donde se ve.

### Rellenar el secreto

Las claves no deben aparecer en la línea de comandos (quedarían en el historial de la terminal). Se pasan con un
fichero temporal con permisos restringidos que se borra al momento:

```bash
set -a; source .env; set +a
umask 077
python3 -c 'import json,os; k=["OPENAI_API_KEY","LLM_API_KEY","VT_API_KEY","ABUSEIPDB_API_KEY","THREATFOX_AUTH_KEY"]; json.dump({x: os.getenv(x, "") for x in k}, open("/tmp/secret.json", "w"))'
aws secretsmanager put-secret-value --secret-id ioc-triage-agent/api-keys --secret-string file:///tmp/secret.json --region eu-north-1
rm /tmp/secret.json
```

Los contenedores de Lambda ya calientes conservan las claves antiguas en caché hasta que se reciclan.

### Probar

```bash
URL=$(aws cloudformation describe-stacks --stack-name ioc-triage-agent --region eu-north-1 \
      --query "Stacks[0].Outputs[?OutputKey=='ApiUrl'].OutputValue" --output text)
KEY_ID=$(aws cloudformation describe-stacks --stack-name ioc-triage-agent --region eu-north-1 \
      --query "Stacks[0].Outputs[?OutputKey=='ApiKeyId'].OutputValue" --output text)
KEY=$(aws apigateway get-api-key --api-key "$KEY_ID" --include-value --query value --output text --region eu-north-1)

curl -X POST "$URL" -H "x-api-key: $KEY" -d '{"indicator": "8.8.8.8"}'
```

### Despliegue continuo desde GitHub (OIDC)

Desde el 29-12-2026 el camino normal para desplegar es **hacer push a `master` y aprobar**. El workflow
`.github/workflows/ci.yml` repite en GitHub lo que hacías a mano:

```
push a master ─▶ tests + cfn-lint ─▶ plan: sam build + sam package + create-change-set ─▶ tabla en el resumen
                                         │ (sin cambios → borra el changeset y termina)
                                         ▼
                        deploy: espera "Approve" en el environment production
                                ─▶ execute-change-set ─▶ curl sin API key debe dar 403
```

**El problema que resuelve OIDC.** GitHub necesita identificarse ante AWS. Lo antiguo era crear un usuario IAM con
claves de acceso y guardarlas como secretos en GitHub: no caducan y, si se filtran, dan acceso a la cuenta. Con
**OIDC** (*OpenID Connect*) no hay claves:

1. En AWS se registra a GitHub como **proveedor de identidad** (`token.actions.githubusercontent.com`).
2. En cada ejecución, GitHub emite un **token firmado** que dice "soy un workflow del repo X, en la rama Y" (o "en el
   environment Z"). Para pedirlo, el job necesita `permissions: id-token: write`.
3. `aws-actions/configure-aws-credentials` envía el token a STS (`AssumeRoleWithWebIdentity`). AWS comprueba la firma y
   la **política de confianza** del rol (las condiciones sobre `aud` y `sub` del token) y devuelve credenciales de 1 h.

**Tres roles, cada uno con lo justo** (`deploy/github-oidc.yaml`, pila `ioc-triage-agent-cd`):

- `github-ioc-triage-plan`: confía solo en `repo:...:ref:refs/heads/master`. Sube el paquete al bucket de SAM y
  **crea** changesets. No puede ejecutarlos: un workflow comprometido en `master` no puede cambiar la infraestructura.
- `github-ioc-triage-deploy`: confía solo en `repo:...:environment:production`, y ese environment exige tu aprobación
  en GitHub antes de arrancar el job. Solo **ejecuta** changesets ya creados.
- `cfn-ioc-triage-exec`: **rol de servicio** de la pila. Ni GitHub ni el changeset tocan recursos directamente: le
  piden a CloudFormation que lo haga con este rol (`--role-arn`), que solo puede crear y cambiar recursos con el
  prefijo `ioc-triage-agent-` (ni sus propios permisos ni los de los roles de GitHub). Para "pasárselo" a
  CloudFormation hace falta `iam:PassRole` sobre él, limitado a `cloudformation.amazonaws.com`.

Una vez que una pila tiene rol de servicio, **todas** sus actualizaciones lo usan, también las que lances a mano. Si
añades un tipo de recurso nuevo al template, primero hay que ampliar `cfn-ioc-triage-exec`.

**Logs públicos.** El repositorio es público y sus logs de Actions también. Los ARN van como secretos (GitHub los
enmascara), `mask-aws-account-id: true` oculta el ID de la cuenta y la URL de la API se enmascara con `::add-mask::`.

**Lo que se aprendió al montarlo:**

- **Formato del `sub`.** GitHub incluye los IDs numéricos inmutables:
  `repo:Jaterli@133173069/ioc-triage-agent@1515639941:ref:refs/heads/master`. La condición con el formato antiguo
  (`repo:Jaterli/ioc-triage-agent:...`) daba `Not authorized to perform sts:AssumeRoleWithWebIdentity`. El `sub` real
  se vio en CloudTrail (evento `AssumeRoleWithWebIdentity`, campo `principalId`). Ventaja: un repo borrado y vuelto a
  crear con el mismo nombre no hereda el acceso.
- **La transformación de SAM y el rol de servicio.** Con rol de servicio, CloudFormation expande
  `AWS::Serverless-2016-10-31` con ese rol: necesita `cloudformation:CreateChangeSet` sobre
  `arn:aws:cloudformation:<región>:aws:transform/Serverless-2016-10-31`, no solo quien crea el changeset.
- **El simulador de IAM y las SCP.** `aws iam simulate-principal-policy` incluye las SCP de la organización. La cuenta
  está en una organización gestionada por AWS que limita regiones: sin la clave de contexto
  `aws:RequestedRegion=eu-north-1` todo sale `explicitDeny`, aunque en la realidad esté permitido.

### Actualizar tras cambiar el código

Lo normal: push a `master` y aprobar el despliegue en GitHub. A mano sigue funcionando lo mismo que el primer
despliegue (`sam build --use-container` y `sam deploy` con los mismos parámetros); CloudFormation usará igualmente el
rol de servicio de la pila. En ambos casos solo cambia lo necesario (normalmente, el código de la Lambda) y el secreto
no se toca.

---

## 8. Operación del día a día

```bash
# Logs en directo
sam logs -n AgentFunction --stack-name ioc-triage-agent --region eu-north-1 --tail

# Estado y salidas de la pila
aws cloudformation describe-stacks --stack-name ioc-triage-agent --region eu-north-1

# Cuánto queda de la cuota diaria de la API key
aws apigateway get-usage --usage-plan-id <id> --key-id <ApiKeyId> --start-date $(date +%F) --end-date $(date +%F) --region eu-north-1

# Apagar la API sin borrar nada: limitar la Lambda a 0 ejecuciones simultáneas
aws lambda put-function-concurrency --function-name ioc-triage-agent-agent --reserved-concurrent-executions 0 --region eu-north-1
# ...y volver a encenderla
aws lambda delete-function-concurrency --function-name ioc-triage-agent-agent --region eu-north-1

# Borrar TODO lo del proyecto (antes la aplicación: su pila usa el rol de servicio de la pila -cd)
sam delete --stack-name ioc-triage-agent --region eu-north-1
aws cloudformation delete-stack --stack-name ioc-triage-agent-cd --region eu-north-1
aws budgets delete-budget --account-id <id de la cuenta> --budget-name ioc-triage-agent-monthly --region us-east-1
```

Al borrar la pila, el secreto puede quedar un tiempo "pendiente de borrado" en Secrets Manager en lugar de
desaparecer al instante; mientras tanto, volver a desplegar con el mismo nombre de pila puede chocar con él. El bucket S3 de SAM pertenece a otra pila (`aws-sam-cli-managed-default`) y no se borra con
`sam delete`.

En la consola web: **CloudFormation > Stacks > ioc-triage-agent** muestra todos los recursos con enlaces directos;
es el mejor punto de partida para explorar. Recuerda seleccionar la región **eu-north-1** arriba a la derecha.

---

## 9. Seguridad

| Riesgo | Medida |
|---|---|
| Claves filtradas en el repositorio | Nunca en `template.yaml`, `.env.example` ni git. En AWS, en Secrets Manager; en local, en `.env`/`env.json` (ignorados por git) |
| La Lambda comprometida accede a otras cosas | Rol IAM de mínimo privilegio: solo leer su secreto y escribir logs |
| Uso abusivo de la API → factura | API key obligatoria + 1 pet/s + 200 peticiones/día + timeout de 28 s + máximo 6 turnos del agente |
| *Prompt injection* por la entrada | Guardrail determinista: solo pasa un indicador válido; el texto libre no llega al modelo |
| *Prompt injection* por las respuestas de las fuentes | Solo se devuelven campos concretos; las instrucciones dicen que los datos no son órdenes; el modelo solo puede llamar a herramientas de lectura |
| El modelo ve las claves | Las claves están en el contexto del SDK, que nunca se envía al modelo |
| Fuga de datos de la red interna | Las IP privadas o reservadas nunca se envían a terceros |
| Datos sensibles en los logs | El log no incluye el indicador consultado |
| Credenciales de AWS robadas del portátil | `aws login` da credenciales temporales (12 h); no hay claves de acceso permanentes |
| Claves de AWS filtradas desde GitHub | No hay: OIDC con credenciales de 1 h. El rol de `master` solo crea changesets; ejecutarlos exige el environment `production` con aprobación manual; CloudFormation actúa con un rol de servicio limitado a los recursos de la aplicación |

---

## 10. Costes

| Concepto | Coste aproximado con este uso |
|---|---|
| Secrets Manager | ~0,40 $/mes (el único fijo) |
| Lambda | Capa gratuita (1 M peticiones y 400.000 GB-s al mes) |
| API Gateway | ~3,5 $ por millón de llamadas: céntimos con este uso (las cuentas nuevas, además, reciben créditos de bienvenida) |
| CloudWatch Logs | Céntimos (retención de 14 días) |
| S3 (bucket de SAM) | Céntimos |
| LLM (Groq, plan gratuito) | 0 $ dentro de sus límites |
| VirusTotal, AbuseIPDB, ThreatFox | Planes gratuitos |

La cuota de 200 peticiones/día acota el peor caso. Además hay un aviso de presupuesto de 5 USD/mes para toda la
cuenta (avisa, no corta), útil para detectar recursos olvidados.

---

## 11. Limitaciones conocidas

- **Límite de tokens por minuto de Groq (plan gratuito).** Cada triaje gasta ~4.500 tokens en 4 llamadas al modelo.
  Con varios triajes seguidos Groq responde `429` y pide esperar ~6 s. Mitigado: 1 solo reintento por llamada, `503`
  con `Retry-After` si el proveedor sigue saturado y plazo total de 25 s (`504`) para no llegar nunca al corte de la
  Lambda. Medido con 6 triajes seguidos: 4 correctos (2-20 s) y 2 cortados a los 25,0 s. La solución de fondo es un
  límite mayor: el plan de pago de Groq, OpenAI o un modelo más pequeño (`openai/gpt-oss-20b`).
- **Límites de las fuentes gratuitas:** VirusTotal, 4 peticiones/min y 500/día; AbuseIPDB, 1.000/día.
- **Confianza de los `suspicious`** algo alta (70) cuando las fuentes se contradicen: es criterio del modelo.
- **La API key no identifica usuarios**: para clientes distintos haría falta autenticación real (Cognito, IAM o un
  *authorizer*).

### Licencias de las fuentes

La API pública de VirusTotal **prohíbe su uso en productos o servicios comerciales**, y abuse.ch (ThreatFox) es
gratuito solo sin ánimo de lucro. Este proyecto es de demostración. Un uso comercial exigiría la API premium de
VirusTotal y la suscripción de abuse.ch, o sustituir esas fuentes.

---

## 12. Glosario

| Término | Significado |
|---|---|
| **Agente** | LLM que, en bucle, decide qué herramientas llamar hasta completar una tarea |
| **API key** | Clave que el cliente envía en `x-api-key` para usar la API |
| **ARN** | Identificador único de un recurso de AWS |
| **Arranque en frío** | Primera ejecución de una Lambda, en la que AWS crea el contenedor |
| **C2** | Servidor de *command and control* desde el que se controla un malware |
| **Changeset** | Lista de cambios que CloudFormation aplicaría a una pila |
| **CloudFormation** | Servicio de AWS que crea infraestructura a partir de un template |
| **Contexto (SDK)** | Objeto propio que el SDK pasa a las herramientas y que el modelo no ve |
| **Defang / refang** | Escribir un indicador "desactivado" (`evil[.]com`) / devolverlo a su forma real |
| **Guardrail** | Comprobación que puede detener al agente antes o durante su ejecución |
| **Hash** | Huella de un fichero (md5, sha1, sha256) |
| **IaC** | *Infrastructure as Code*: infraestructura descrita en ficheros |
| **IAM** | Servicio de permisos de AWS |
| **IOC** | Indicador de compromiso: IP, dominio, URL o hash ligado a un ataque |
| **Lambda** | Servicio de AWS que ejecuta funciones bajo demanda |
| **LLM** | Modelo de lenguaje grande |
| **Mínimo privilegio** | Dar a cada componente solo los permisos que necesita |
| **OIDC** | *OpenID Connect*: estándar con el que un servicio (GitHub) emite tokens firmados que otro (AWS) acepta como identidad, sin claves compartidas |
| **Prompt injection** | Texto que intenta que un LLM ignore sus instrucciones |
| **Región** | Zona geográfica de AWS donde viven los recursos |
| **Rol de servicio** | Rol que un servicio de AWS (aquí CloudFormation) asume para actuar; limita lo que puede hacer quien lo invoca |
| **Rol IAM** | Identidad con permisos que se asume temporalmente |
| **SAM** | Extensión de CloudFormation para serverless, y su CLI |
| **Secrets Manager** | Almacén cifrado de secretos de AWS |
| **SOC** | Centro de operaciones de seguridad |
| **Stack (pila)** | Conjunto de recursos creados desde un template |
| **Stage** | Versión publicada de una API de API Gateway (`prod`) |
| **Throttling** | Limitar la frecuencia de peticiones |
| **Token** | Unidad de texto con la que se mide (y cobra) el uso de un LLM |
| **Tool calling** | Mecanismo por el que un LLM pide ejecutar una función |
| **Triaje** | Primera evaluación de una alerta para decidir su prioridad y respuesta |
| **Usage plan** | Límites de uso (por segundo y por día) asociados a API keys |
