import importlib.util
import json
import logging
import sys
from pathlib import Path
from types import ModuleType
from unittest import IsolatedAsyncioTestCase
from unittest.mock import patch
from uuid import UUID

import httpx


def load_plugin():
    # Isolate plugin registration from the running KiraAI registry.
    module = ModuleType("core.plugin")

    class Base:
        def __init__(self, ctx, cfg):
            self.plugin_cfg = cfg

    module.BasePlugin = Base
    module.register = type(
        "Register", (), {"tool": staticmethod(lambda **kw: lambda f: f)}
    )
    module.logger = logging.getLogger("test.todo")
    spec = importlib.util.spec_from_file_location(
        "todo_plugin", Path(__file__).parents[1] / "main.py"
    )
    plugin = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules, {"core.plugin": module}):
        spec.loader.exec_module(plugin)
    return plugin


api = load_plugin()
CONFIG = {
    "server_url": "https://todo.test",
    "username": "person",
    "password": "test",
    "access_key": "test-key",
}
POLICY = {"type": "access_key", "permissions": ["todos:read"], "category_ids": [2]}
WRITE = {"parameters": [{"name": "Idempotency-Key"}]}
SPEC = {
    "paths": {
        api.TODOS: {
            "post": WRITE,
            "get": {
                "parameters": [
                    {"name": k} for k in ("tags", "q", "level", "range_from")
                ]
            },
        },
        api.BATCH: {"post": WRITE},
    }
}


class TodoPluginTests(IsolatedAsyncioTestCase):
    async def start(self, handler, *, spec=SPEC, **config):
        self.requests = []

        def respond(req):
            self.requests.append(req)
            assert req.url.host == "todo.test"
            if req.url.path == "/openapi.json":
                assert "Authorization" not in req.headers
                return httpx.Response(200, json=spec)
            if req.url.path == api.WHO and handler is not None:
                assert req.headers["Authorization"] == "Bearer test-key"
                return httpx.Response(200, json=POLICY)
            if handler is None:
                return httpx.Response(401, json={"detail": "Expired"})
            return handler(req)

        plugin = api.MyPlugin(None, CONFIG | config)
        client = httpx.AsyncClient(
            base_url=CONFIG["server_url"], transport=httpx.MockTransport(respond)
        )
        self.addAsyncCleanup(client.aclose)
        with patch.object(httpx, "AsyncClient", return_value=client):
            await plugin.initialize()
        return plugin

    async def test_invalid_key_never_uses_password(self):
        plugin = await self.start(None)
        result = await plugin.todo_search()
        self.assertEqual(result["code"], "auth_unauthorized")
        self.assertEqual([r.url.path for r in self.requests], [api.WHO, api.TODOS])
        self.assertNotIn("test-key", str(result))

    async def test_search_and_live_policy(self):
        plugin = await self.start(
            lambda req: httpx.Response(403, json={"detail": "denied"})
        )
        result = await plugin.todo_search(
            q="项目",
            tags=["a", "b"],
            level="subtask",
            completed=False,
            range_from="2026-01-01T00:00:00+08:00",
        )
        self.assertEqual(result["policy"], POLICY)
        self.assertEqual(result["data"]["detail"], "denied")
        params = self.requests[-2].url.params
        self.assertEqual(params.get_list("tags"), ["a", "b"])
        self.assertEqual(params["completed"], "false")
        self.assertEqual(params["q"], "项目")
        self.assertTrue(params["range_from"].endswith("+08:00"))
        await plugin.todo_api_request(
            method="GET", endpoint="api/v1/todos?offset=2", data={"tags": ["x", "y"]}
        )
        self.assertEqual(self.requests[-2].url.params.get_list("tags"), ["x", "y"])
        self.assertEqual(self.requests[-2].url.params["offset"], "2")

    async def test_idempotency(self):
        writes = []

        def respond(req):
            writes.append(req)
            if len(writes) == 1:
                raise httpx.ReadTimeout("lost response")
            if len(writes) == 3:
                return httpx.Response(503)
            return httpx.Response(200, json={"id": 1})

        plugin = await self.start(respond)
        await plugin.todo_batch(items=[{"action": "create", "data": {"title": "A"}}])
        await plugin.todo_api_request(
            method="POST", endpoint=api.TODOS + "/", data={"title": "B"}
        )
        keys = [UUID(r.headers["Idempotency-Key"]) for r in writes]
        self.assertEqual(len(keys), 4)
        self.assertEqual(keys[0], keys[1])
        self.assertEqual(keys[2], keys[3])
        self.assertNotEqual(keys[0], keys[2])
        self.assertEqual(writes[0].content, writes[1].content)
        self.assertNotIn("user_id", json.loads(writes[-1].content))

    async def test_old_server_and_unprotected_writes(self):
        plugin = await self.start(lambda req: httpx.Response(504), spec={"paths": {}})
        self.assertEqual(
            (await plugin.todo_search(q="abc"))["code"], "unsupported_filters"
        )
        for method, path in (
            ("POST", api.TODOS),
            ("PATCH", api.TODOS + "/1"),
            ("DELETE", api.TODOS + "/2"),
        ):
            before = len(self.requests)
            result = await plugin.todo_api_request(method=method, endpoint=path)
            self.assertEqual(result["status_code"], 504)
            self.assertEqual(len(self.requests), before + 1)

    async def test_session_refresh_and_user_id(self):
        writes = []

        def respond(req):
            if req.url.path.endswith("/login"):
                return httpx.Response(
                    200, json={"access_token": "old", "refresh_token": "refresh"}
                )
            if req.url.path.endswith("/refresh"):
                return httpx.Response(200, json={"access_token": "new"})
            writes.append(req)
            return httpx.Response(
                401 if req.headers["Authorization"] == "Bearer old" else 200, json=[]
            )

        plugin = await self.start(respond, access_key="")
        items = [
            {"action": "create", "data": {"title": "A"}},
            {"action": "update", "id": 2, "data": {"completed": True}},
        ]
        result = await plugin.todo_batch(items=items)
        self.assertEqual(result["status"], "success")
        self.assertEqual(
            writes[0].headers["Idempotency-Key"], writes[1].headers["Idempotency-Key"]
        )
        body = json.loads(writes[1].content)["items"]
        self.assertEqual(body[0]["data"]["user_id"], "person")
        self.assertEqual(body[1], items[1])
        self.assertNotIn("user_id", items[0]["data"])
        await plugin.todo_api_request(
            method="POST", endpoint=api.TODOS, data={"title": "B"}
        )
        self.assertEqual(json.loads(writes[-1].content)["user_id"], "person")

    async def test_dotted_permission_user_ids(self):
        plugin = await self.start(lambda req: httpx.Response(200, json={}))
        prefix = "/api/v1/categories/2/permissions/"
        for method in ("PUT", "DELETE"):
            endpoint = prefix + "alice.smith"
            result = await plugin.todo_api_request(method=method, endpoint=endpoint)
            self.assertEqual(result["status"], "success")
            self.assertEqual(self.requests[-1].method, method)
            self.assertEqual(self.requests[-1].url.path, endpoint)

        before = len(self.requests)
        for user_id in (".", "..", "%2e%2e", "../alice.smith"):
            result = await plugin.todo_api_request(
                method="DELETE", endpoint=prefix + user_id
            )
            self.assertEqual(result["code"], "unsupported_request")
        self.assertEqual(len(self.requests), before)

    async def test_restricted_paths(self):
        plugin = await self.start(lambda req: httpx.Response(200))
        for path in (
            "https://other.test/api/v1/todos",
            "//other.test",
            "/api/v1/auth/login",
            "/api/v1/access-keys",
            "/api/v1/todos/../users",
        ):
            result = await plugin.todo_api_request(method="GET", endpoint=path)
            self.assertEqual(result["code"], "unsupported_request")
        self.assertEqual(len(self.requests), 1)
