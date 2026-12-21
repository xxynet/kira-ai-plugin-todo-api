import asyncio
import re
from time import monotonic
from uuid import uuid4

import httpx

from core.plugin import BasePlugin, logger, register

TODOS = "/api/v1/todos"
BATCH = TODOS + "/batch"
WHO = "/api/v1/auth/whoami"
ROUTES = re.compile(
    r"/api/v1/(?:todos(?:/[0-9]+|/batch)?|categories(?:/[0-9]+(?:/permissions(?:/(?!\.{1,2}$)[A-Za-z0-9_.-]+)?)?)?|todo-history|auth/whoami)"
)


def response_result(resp):
    try:
        body = resp.json()
    except ValueError:
        body = resp.text
    result = {
        "status": "error" if not resp.is_success else "success",
        "status_code": resp.status_code,
        "data": body,
    }
    if resp.status_code == 401:
        result.update(
            code="auth_unauthorized",
            message="The server rejected the plugin's authentication. Check the TODO API plugin configuration.",
        )
    elif resp.status_code == 403:
        result.update(
            code="auth_forbidden",
            message="The configured TODO API identity does not have permission for this request.",
        )
    return result


class MyPlugin(BasePlugin):
    async def initialize(self):
        cfg = self.plugin_cfg
        self.server_url = (cfg.get("server_url") or "").strip().rstrip("/")
        self.username = cfg.get("username")
        self.password = cfg.get("password")
        self._key = (cfg.get("access_key") or "").strip()
        self._token = self._key or None
        self._refresh_token = None
        self._features = {}
        self._features_until = 0.0
        self._auth_lock = asyncio.Lock()
        self._client = httpx.AsyncClient(
            base_url=self.server_url, timeout=15, follow_redirects=False
        )
        if not self.server_url or not (self._key or (self.username and self.password)):
            logger.error(
                "[todo-api] Configure server_url and either access_key or username/password"
            )
            return
        if not self._key:
            await self._login()
            return
        result = await self.todo_permissions()
        if result["status"] != "success":
            logger.warning(
                "[todo-api] Access key verification failed: %s",
                result.get("code", result.get("status_code")),
            )
        else:
            logger.info("[todo-api] Access key verified")

    async def _login(self) -> bool:
        if not all((self.server_url, self.username, self.password)):
            logger.error(
                "[todo-api] Missing required configuration parameters: server_url, username, password"
            )
            return False
        try:
            resp = await self._client.post(
                "/api/v1/auth/login",
                json={"user_id": self.username, "password": self.password},
            )
            resp.raise_for_status()
            data = resp.json()
            access_token = data.get("access_token")
            if not access_token:
                logger.warning("[todo-api] Login response is missing an access token")
                return False
            self._token = access_token
            self._refresh_token = data.get("refresh_token")
            logger.info("[todo-api] Login OK")
            return True
        except Exception as e:
            logger.error(f"[todo-api] Login failed: {e}")
            return False

    async def _refresh(self) -> bool:
        """Refresh the access token using the refresh token."""
        if not self._refresh_token:
            return False
        try:
            resp = await self._client.post(
                "/api/v1/auth/refresh",
                json={"refresh_token": self._refresh_token},
            )
            if resp.status_code != 200:
                logger.warning(f"[todo-api] Token refresh failed: {resp.status_code}")
                return False
            data = resp.json()
            access_token = data.get("access_token")
            if not access_token:
                logger.warning("[todo-api] Refresh response is missing an access token")
                return False
            self._token = access_token
            self._refresh_token = data.get("refresh_token") or self._refresh_token
            logger.info("[todo-api] Token refreshed")
            return True
        except Exception as e:
            logger.error(f"[todo-api] Token refresh error: {e}")
            return False

    async def terminate(self):
        await self._client.aclose()

    @register.tool(
        name="todo_permissions",
        description="Check the current TODO identity and live access key permissions, category IDs, uncategorized/shared access and write_scope. Check before writes or after a 403. Never ask for credentials.",
        params={"type": "object", "properties": {}},
    )
    async def todo_permissions(self, *_, **kwargs):
        return await self._request("GET", WHO)

    @register.tool(
        name="todo_search",
        description="Search visible tasks. Default results are parents with their children. Use level=subtask to filter children directly. Use ISO dates with an explicit timezone for the user's local day. Page with offset and limit.",
        params={
            "type": "object",
            "properties": {
                "q": {
                    "type": "string",
                    "description": "Literal text in title or description",
                },
                "completed": {"type": "boolean"},
                "category_id": {"type": "integer"},
                "level": {"type": "string", "enum": ["parent", "subtask"]},
                "tags": {"type": "array", "items": {"type": "string"}, "maxItems": 20},
                "tag_mode": {"type": "string", "enum": ["all", "any"]},
                "scheduled": {
                    "type": "boolean",
                    "description": "False for unscheduled tasks",
                },
                "overdue": {
                    "type": "boolean",
                    "description": "Incomplete with a past end time",
                },
                "range_from": {
                    "type": "string",
                    "description": "Inclusive start of schedule overlap window",
                },
                "range_before": {
                    "type": "string",
                    "description": "Exclusive end of schedule overlap window",
                },
                "sort_by": {
                    "type": "string",
                    "enum": [
                        "created_at",
                        "updated_at",
                        "scheduled_start_at",
                        "scheduled_end_at",
                        "title",
                    ],
                },
                "order": {"type": "string", "enum": ["asc", "desc"]},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                "offset": {"type": "integer", "minimum": 0},
            },
        },
    )
    async def todo_search(self, *_, **filters):
        return await self._request("GET", TODOS, params=filters)

    @register.tool(
        name="todo_batch",
        description=(
            "Atomically create or update 1-50 TODOs in order. Returns IDs. Any failure rolls back all items. "
            "For create provide data.title and optionally parent_id. For update provide id and only changed fields in data. "
            "Use completed=true to finish. Only set complete_subtasks=true with explicit confirmation. "
            "Do not repeat a write after an uncertain result; check tasks first."
        ),
        params={
            "type": "object",
            "required": ["items"],
            "properties": {
                "items": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 50,
                    "items": {
                        "type": "object",
                        "required": ["action", "data"],
                        "properties": {
                            "action": {"type": "string", "enum": ["create", "update"]},
                            "id": {
                                "type": "integer",
                                "description": "Required for update only",
                            },
                            "data": {
                                "type": "object",
                                "properties": {
                                    "title": {"type": "string"},
                                    "description": {"type": "string"},
                                    "completed": {"type": "boolean"},
                                    "complete_subtasks": {"type": "boolean"},
                                    "tags": {
                                        "type": "array",
                                        "items": {"type": "string"},
                                    },
                                    "parent_id": {"type": "integer"},
                                    "category_id": {"type": "integer"},
                                    "scheduled_start_at": {"type": "string"},
                                    "scheduled_end_at": {"type": "string"},
                                    "subtask_ids": {
                                        "type": "array",
                                        "items": {"type": "integer"},
                                    },
                                },
                            },
                        },
                    },
                }
            },
        },
    )
    async def todo_batch(self, *_, items: list[dict]):
        return await self._request("POST", BATCH, data={"items": items})

    @register.tool(
        name="get_openapi_spec",
        description="Retrieve the TODO API specification for detailed field formats. Prefer todo_search, todo_batch and todo_permissions. Do not call authentication or account management endpoints.",
        params={"type": "object", "properties": {}},
    )
    async def get_openapi_spec(self, *args, **kwargs):
        try:
            response = await self._client.get("/openapi.json")
            response.raise_for_status()
            return {"status": "success", "spec": response.json()}
        except (httpx.HTTPError, ValueError) as error:
            return {
                "status": "error",
                "code": "spec_unavailable",
                "message": str(error),
            }

    @register.tool(
        name="todo_api_request",
        description=(
            "Call a TODO, category or task history endpoint on the configured server. "
            "Use GET data for query parameters, including tags as an array. POST /api/v1/todos creates one task. "
            "Use PATCH /api/v1/todos/{id} for changes. Authentication, user ID for creation and retry keys are automatic. "
            "Never supply credentials, headers or full URLs."
        ),
        params={
            "type": "object",
            "properties": {
                "method": {
                    "type": "string",
                    "enum": ["GET", "POST", "PATCH", "PUT", "DELETE"],
                },
                "endpoint": {
                    "type": "string",
                    "description": "Local path such as /api/v1/todos/42",
                },
                "data": {
                    "type": "object",
                    "description": "Query parameters for GET or JSON body for writes",
                },
            },
            "required": ["method", "endpoint"],
        },
    )
    async def todo_api_request(
        self, *_, method: str, endpoint: str, data: dict | None = None
    ):
        method = method.upper()
        path, _, query = endpoint.partition("?")
        path = "/" + path.removeprefix("/").rstrip("/")
        if method not in {
            "GET",
            "POST",
            "PATCH",
            "PUT",
            "DELETE",
        } or not ROUTES.fullmatch(path):
            return {
                "status": "error",
                "code": "unsupported_request",
                "message": "Use a local TODO or category API path.",
            }
        params = httpx.QueryParams(query)
        if method == "GET":
            params = params.merge(data or {})
            data = None
        return await self._request(method, path, data=data, params=params)

    async def _capabilities(self):
        if monotonic() >= self._features_until:
            result = await self.get_openapi_spec()
            if result["status"] != "success":
                return {}
            spec = result["spec"]
            if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
                return {}
            paths = spec["paths"]
            self._features = {
                (path, method): {p.get("name") for p in operation.get("parameters", [])}
                for path in (TODOS, BATCH)
                for method, operation in paths.get(path, {}).items()
                if method in ("get", "post")
            }
            self._features_until = monotonic() + 60
        return self._features

    async def _authenticate(self, rejected=None):
        if self._key:
            return False
        async with self._auth_lock:
            if self._token and self._token != rejected:
                return True
            if await self._refresh() or await self._login():
                return True
            self._token = None
            return False

    def _session_body(self, path, data):
        if self._key or not isinstance(data, dict):
            return data
        if path == TODOS:
            return {"user_id": self.username, **data}
        if path == BATCH and isinstance(data.get("items"), list):
            return {
                **data,
                "items": [
                    {**item, "data": self._session_body(TODOS, item.get("data"))}
                    if isinstance(item, dict) and item.get("action") == "create"
                    else item
                    for item in data["items"]
                ],
            }
        return data

    async def _request(self, method, path, *, data=None, params=None):
        if not self.server_url or (not self._token and not await self._authenticate()):
            return {
                "status": "error",
                "code": "auth_unavailable",
                "message": "Check TODO API plugin configuration.",
            }
        if method == "GET" and path == TODOS and params:
            extra = set(params) - {"completed", "category_id", "offset", "limit"}
            if extra and not extra.issubset(
                (await self._capabilities()).get((TODOS, "get"), set())
            ):
                return {
                    "status": "error",
                    "code": "unsupported_filters",
                    "message": "Cannot verify these filters in the server OpenAPI specification: "
                    + ", ".join(sorted(extra)),
                }
        headers = {}
        retry = method == "GET"
        if method == "POST" and path in (TODOS, BATCH):
            data = self._session_body(path, data)
            headers["Idempotency-Key"] = str(uuid4())
            retry = "Idempotency-Key" in (await self._capabilities()).get(
                (path, "post"), set()
            )
        refreshed = False
        while True:
            token = self._token
            if not token:
                return {
                    "status": "error",
                    "code": "auth_unavailable",
                    "message": "Authentication failed.",
                }
            try:
                resp = await self._client.request(
                    method,
                    path,
                    params=params,
                    json=data,
                    headers={**headers, "Authorization": f"Bearer {token}"},
                )
            except httpx.TransportError as error:
                if retry:
                    retry = False
                    continue
                return {
                    "status": "error",
                    "code": "transport_error",
                    "message": f"{type(error).__name__}: {error}. Check task state before repeating a write.",
                }
            if (
                resp.status_code == 401
                and not refreshed
                and not self._key
                and await self._authenticate(token)
            ):
                refreshed = True
                continue
            if retry and resp.status_code in (502, 503, 504):
                retry = False
                continue
            break
        result = response_result(resp)
        if resp.status_code == 403 and self._key and path != WHO:
            policy = await self.todo_permissions()
            if policy["status"] == "success":
                result["policy"] = policy["data"]
        return result
