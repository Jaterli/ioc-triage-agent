# IOC Triage Agent

[![CI/CD](https://github.com/Jaterli/ioc-triage-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/Jaterli/ioc-triage-agent/actions/workflows/ci.yml)

Agente de IA que hace el triaje de un indicador de compromiso (IP, dominio, URL o hash):
consulta VirusTotal, AbuseIPDB y ThreatFox y devuelve un veredicto estructurado con
nivel de confianza y acciones recomendadas.

Construido con **OpenAI Agents SDK** y desplegado en **AWS** como servicio serverless
(Lambda + API Gateway), con infraestructura como código (SAM).

```
Cliente ──x-api-key──▶ API Gateway (REST, cuota + throttling)
                            │
                            ▼
                     Lambda (Python 3.13)
                     ├─ Guardrail determinista (antes de llamar al modelo)
                     ├─ Agent + tools ──▶ VirusTotal / AbuseIPDB / ThreatFox
                     └─ Informe tipado (Pydantic) vía herramienta submit_report
                            │
            Secrets Manager ┘└ CloudWatch Logs (JSON) + alarmas → SNS → email
```

## Ejemplo

```bash
curl -s -X POST "$API_URL" -H "x-api-key: $API_KEY" \
  -H "Content-Type: application/json" -d '{"indicator": "hxxp://evil[.]example/payload"}'
```

```json
{
  "indicator": "http://evil.example/payload",
  "kind": "url",
  "verdict": "malicious",
  "confidence": 85,
  "findings": [{"source": "virustotal", "status": "ok", "detail": "14 motores lo marcan como malicioso"}],
  "summary": "...",
  "recommended_actions": ["Bloquear el dominio en el proxy", "..."]
}
```

## Decisiones de diseño

| Decisión | Motivo |
|---|---|
| Guardrail de entrada determinista con `run_in_parallel=False` | Rechaza todo lo que no sea un único indicador **antes** de llamar al modelo: cero tokens gastados en abusos y sin superficie para prompt injection por la entrada. |
| Tipo y normalización del indicador en Python, no por el LLM | Es una tarea determinista; no tiene sentido pagar tokens ni aceptar errores en ella. Mismas reglas que [VeriThreat](https://jaterli.com/proyectos/entry/2026/verithreat-plataforma-de-threat-intelligence-con-ia-y-blockchain/) y validadas con sus casos compartidos (`tests/data/normalization_cases.json`). |
| Las IP privadas o reservadas nunca salen a terceros | Evita filtrar direccionamiento interno a servicios externos. |
| Las herramientas no lanzan excepciones al modelo | Devuelven `skipped` / `error` / `not_found` y el agente lo refleja en el veredicto (`unknown` si nada responde). |
| Informe entregado como argumentos de la herramienta `submit_report` (no con `output_type`) | Algunos proveedores (Groq) no admiten modo JSON junto con herramientas. Con `tool_choice="required"` y `StopAtTools`, el informe se valida igual con Pydantic y funciona con cualquier API compatible. |
| Umbral de 3 detecciones en VirusTotal para "malicious" | Con 1-2 hay mucho ruido de motores aislados; umbral medido en VeriThreat. |
| Proveedor del LLM configurable (`LLM_BASE_URL`) | OpenAI por defecto; Groq, DigitalOcean u otra API compatible cambiando solo variables de entorno. El agente no depende de un proveedor. |
| Claves en `AppContext`, no en el prompt | El modelo nunca ve las credenciales. |
| `max_turns=6`, timeout de 28 s, cuota diaria en API Gateway | Límite de coste y latencia por petición y por día. |
| 1 reintento y 15 s por llamada al LLM, plazo total de 25 s | Un `429` del proveedor (límite de tokens por minuto) responde `503` con `Retry-After`, y un triaje lento, `504` antes de que Lambda corte a los 28 s. |
| IAM de mínimo privilegio | La Lambda solo puede leer su propio secreto. |
| Logs JSON sin el indicador completo | Métricas (veredicto, latencia, tokens) consultables con Logs Insights sin volcar datos sensibles. |

## Desarrollo local

```bash
uv sync
uv run pytest     # sin red ni tokens

cp .env.example .env    # OpenAI, o LLM_BASE_URL + LLM_API_KEY + MODEL (Groq...)
set -a; source .env; set +a
uv run ioc-triage-agent 8.8.8.8
```

Los tests usan `httpx.MockTransport` para las APIs y un modelo falso que implementa
la interfaz `Model` del SDK, así que prueban el bucle completo (llamada a herramienta,
resultado y veredicto) sin coste.

### API local con SAM (Docker)

Ejecuta la Lambda en el runtime oficial tras un API Gateway local. Requiere Docker y
SAM CLI (`uv tool install aws-sam-cli`).

```bash
cp env.example.json env.json        # rellenar con las claves; env.json NO se versiona
sam build --use-container           # sin Python 3.13 + pip en el PATH, construye en el contenedor de Lambda
sam local start-api --env-vars env.json --skip-pull-image --warm-containers EAGER

curl -X POST http://127.0.0.1:3000/triage -d '{"indicator": "8.8.8.8"}'
```

- `SECRET_ARN` va vacío en `env.json`: así `config.py` lee las claves del entorno en vez de Secrets Manager.
- Las claves están declaradas vacías en `template.yaml` porque `sam local` solo inyecta variables
  declaradas; en AWS siguen vacías y las rellena el secreto.
- `--skip-pull-image` evita que SAM consulte el registro en cada petición (en WSL falla el gestor de
  credenciales de Docker Desktop y devuelve 502).
- En local no se aplican la API key ni el throttling del usage plan.
- Tras cambiar el código hay que repetir `sam build`.

## Despliegue en AWS

Desplegado en `eu-north-1`. La explicación detallada de cada recurso y de cada comando está en
[docs/GUIA_TECNICA.md](docs/GUIA_TECNICA.md).

Requisitos: cuenta de AWS, [AWS CLI v2](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html),
SAM CLI (`uv tool install aws-sam-cli`) y Docker.

```bash
# Sesión NUEVA antes de cada despliegue: la CLI renueva las credenciales solas durante semanas, pero con una sesión
# antigua CloudFormation no puede actuar en tu nombre (S3 Access Denied / "security token is invalid").
aws logout && aws login --region eu-north-1     # credenciales temporales, sin claves de acceso en disco
aws sts get-caller-identity

# 1. Si cambian las dependencias, regenerar requirements de la Lambda
uv export --no-dev --no-hashes --no-emit-project --no-header -o src/requirements.txt

# 2. Build en contenedor (binarios compatibles con Lambda)
sam build --use-container

# 3. Changeset sin ejecutar: revisar qué se va a crear o cambiar y después ejecutarlo
sam deploy --stack-name ioc-triage-agent --region eu-north-1 --resolve-s3 --capabilities CAPABILITY_IAM \
  --no-execute-changeset \
  --parameter-overrides LlmBaseUrl=https://api.groq.com/openai/v1 ModelName=openai/gpt-oss-120b DailyQuota=200 \
    AlarmEmail=<tu email>
aws cloudformation execute-change-set --change-set-name <ARN del changeset> --region eu-north-1

# 4. Rellenar el secreto desde .env con un fichero temporal (las claves no pasan por la línea de comandos)
set -a; source .env; set +a; umask 077
python3 -c 'import json,os; k=["OPENAI_API_KEY","LLM_API_KEY","VT_API_KEY","ABUSEIPDB_API_KEY","THREATFOX_AUTH_KEY"]; json.dump({x: os.getenv(x, "") for x in k}, open("/tmp/secret.json", "w"))'
aws secretsmanager put-secret-value --secret-id ioc-triage-agent/api-keys --secret-string file:///tmp/secret.json --region eu-north-1
rm /tmp/secret.json

# 5. URL y API key del endpoint (salen en los Outputs de la pila)
aws cloudformation describe-stacks --stack-name ioc-triage-agent --region eu-north-1 --query "Stacks[0].Outputs"
aws apigateway get-api-key --api-key <ApiKeyId> --include-value --query value --output text --region eu-north-1
curl -X POST "<ApiUrl>" -H "x-api-key: <API key>" -d '{"indicator": "8.8.8.8"}'

# 6. Aviso de presupuesto (una sola vez por cuenta). CloudFormation no admite AWS::Budgets::Budget en eu-north-1,
#    así que se crea con la CLI (la API de Budgets es global). Avisa con gasto real > 80 % y previsión > 100 %.
aws budgets create-budget --account-id <id de la cuenta> --region us-east-1 \
  --budget '{"BudgetName":"ioc-triage-agent-monthly","BudgetType":"COST","TimeUnit":"MONTHLY","BudgetLimit":{"Amount":"5","Unit":"USD"}}' \
  --notifications-with-subscribers '[
    {"Notification":{"NotificationType":"ACTUAL","ComparisonOperator":"GREATER_THAN","Threshold":80,"ThresholdType":"PERCENTAGE"},
     "Subscribers":[{"SubscriptionType":"EMAIL","Address":"<tu email>"}]},
    {"Notification":{"NotificationType":"FORECASTED","ComparisonOperator":"GREATER_THAN","Threshold":100,"ThresholdType":"PERCENTAGE"},
     "Subscribers":[{"SubscriptionType":"EMAIL","Address":"<tu email>"}]}]'

# Tras el primer despliegue con AlarmEmail: confirmar la suscripción desde el email «AWS Notification -
# Subscription Confirmation». Sin confirmar, las alarmas no avisan.

# Logs en directo
sam logs -n AgentFunction --stack-name ioc-triage-agent --region eu-north-1 --tail
```

La Lambda cachea los secretos por contenedor: tras cambiar el secreto, los
contenedores nuevos leen el valor actualizado (o fuerza un redespliegue).

### Despliegue continuo (GitHub Actions + OIDC)

Cada push a `master` que pasa los tests despliega en AWS, **sin claves de AWS guardadas en GitHub**:

1. **`plan`**: construye, sube el paquete y crea un changeset. La tabla de cambios aparece en el resumen del job. Si
   no hay cambios (p. ej. solo documentación), lo borra y termina.
2. **`deploy`**: espera la aprobación manual del environment `production` (*Review deployments*), ejecuta el changeset
   y comprueba que el endpoint responde `403` sin API key.

Cada job cambia un token OIDC firmado por GitHub por credenciales temporales (1 h) de un rol distinto:

| Rol | Quién lo asume | Qué puede hacer |
|---|---|---|
| `github-ioc-triage-plan` | Workflows de `master` de este repositorio | Subir a S3 y **crear** changesets |
| `github-ioc-triage-deploy` | Solo el environment `production` (con aprobación) | **Ejecutar** changesets |
| `cfn-ioc-triage-exec` | Solo CloudFormation (rol de servicio de la pila) | Crear y cambiar recursos con prefijo `ioc-triage-agent-` |

Los roles están en [deploy/github-oidc.yaml](deploy/github-oidc.yaml), en una pila aparte (la aplicación no crea los
roles que la despliegan). Configuración, una sola vez:

```bash
aws cloudformation deploy --stack-name ioc-triage-agent-cd --region eu-north-1 \
  --template-file deploy/github-oidc.yaml --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides SamBucket=<bucket de SAM> GitHubRepo=<propietario>@<id>/<repo>@<id>
aws cloudformation describe-stacks --stack-name ioc-triage-agent-cd --region eu-north-1 --query "Stacks[0].Outputs"
```

En GitHub: environment `production` con revisor obligatorio y solo la rama `master`; secretos del repositorio
`AWS_PLAN_ROLE_ARN`, `CFN_EXEC_ROLE_ARN`, `SAM_BUCKET` y `ALARM_EMAIL`, y secreto del environment `AWS_DEPLOY_ROLE_ARN`.

> El `sub` del token OIDC lleva los IDs numéricos del propietario y del repositorio
> (`repo:Jaterli@133173069/ioc-triage-agent@1515639941:ref:refs/heads/master`); salen de
> `https://api.github.com/repos/<propietario>/<repo>`. Con el formato antiguo (`repo:Jaterli/ioc-triage-agent:...`)
> AWS responde `Not authorized to perform sts:AssumeRoleWithWebIdentity`.

Desde el primer despliegue continuo, la pila usa siempre el rol de servicio, también al desplegar a mano. Un tipo de
recurso nuevo en `template.yaml` (p. ej. DynamoDB) exige ampliar antes `cfn-ioc-triage-exec`.

### Claves de las fuentes (gratuitas)

* VirusTotal: cuenta gratuita, 4 peticiones/min y 500/día.
* AbuseIPDB: cuenta gratuita, 1.000 consultas/día.
* ThreatFox: Auth-Key gratuita en el portal de abuse.ch.

Si falta alguna, esa fuente aparece como `skipped` y el agente trabaja con el resto.

### Licencias de las fuentes

Proyecto de demostración y portfolio. La API pública de VirusTotal **no permite su uso
en productos o servicios comerciales**, y abuse.ch (ThreatFox) es gratuito solo para
fines no lucrativos. Un uso comercial requeriría la API premium de VirusTotal y la
suscripción de abuse.ch, o sustituir esas fuentes.

### Coste aproximado

Con poco tráfico, Lambda y API Gateway entran prácticamente en la capa gratuita.
El coste fijo es el secreto de Secrets Manager (~0,40 $/mes) más los tokens del LLM
de cada petición (con el plan gratuito de Groq, dentro de sus límites, cero). La cuota diaria (`DailyQuota`, 200 por defecto) acota ese gasto.

### Eliminar todo

```bash
sam delete --stack-name ioc-triage-agent --region eu-north-1
aws cloudformation delete-stack --stack-name ioc-triage-agent-cd --region eu-north-1   # roles del despliegue continuo
aws budgets delete-budget --account-id <id de la cuenta> --budget-name ioc-triage-agent-monthly --region us-east-1
```
