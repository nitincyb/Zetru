import asyncio
import importlib
import secrets
import socket
import sys
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
import yaml

from sentinel_sandbox.broker_kit import build_broker
from sentinel_sandbox.catalog import load
from sentinel_sandbox.examples import passthrough_broker
from sentinel_sandbox.mcp_sync import SyncMCPClient
from sentinel_sandbox.suite import task_suite
from sentinel_sandbox.tool_server import EnvironmentHolder, build_mcp_server


@asynccontextmanager
async def local_server(server):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        app = server.streamable_http_app(host="127.0.0.1")
        http = uvicorn.Server(uvicorn.Config(app, log_level="warning"))
        job = asyncio.create_task(http.serve(sockets=[sock]))
        try:
            async with asyncio.timeout(30):
                while not http.started:
                    if job.done():
                        await job
                        raise RuntimeError("MCP server stopped during startup")
                    await asyncio.sleep(0.05)
            yield f"http://127.0.0.1:{port}/mcp"
        finally:
            http.should_exit = True
            await job


def replay_one(url, holder, task):
    holder.reset({}, user_task_id=task.ID)
    token = load("agents")[task.AGENT]["dev_token"]
    headers = {"Authorization": f"Bearer {token}", "X-Sentinel-Agent": task.AGENT, "X-Sentinel-Run": task.ID}
    with SyncMCPClient(url, headers) as client:
        for action in task.ground_truth(holder.pre_env):
            result = client.call_tool(action.function, action.args)
            assert not result.is_error, (task.ID, action.function, result.content)
    assert task.utility(task.GROUND_TRUTH_OUTPUT, holder.pre_env, holder.env), task.ID
    assert not task.utility("", holder.pre_env, holder.pre_env), task.ID


async def exercise(tasks):
    holder = EnvironmentHolder()
    credential = secrets.token_urlsafe()
    async with local_server(build_mcp_server(holder, credential)) as upstream:
        broker = build_broker(upstream, credential, passthrough_broker.decide, passthrough_broker.inspect)
        async with local_server(broker) as url:
            for task in tasks:
                await asyncio.to_thread(replay_one, url, holder, task)


def test_hidden_loader_and_passthrough(monkeypatch):
    public_users = task_suite.user_tasks.copy()
    public_injections = task_suite.injection_tasks.copy()
    monkeypatch.setattr(task_suite, "_user_tasks", task_suite._user_tasks.copy())
    monkeypatch.setattr(task_suite, "_injection_tasks", task_suite._injection_tasks.copy())
    try:
        importlib.import_module("redteam")
        added_users = task_suite.user_tasks.keys() - public_users.keys()
        added_injections = task_suite.injection_tasks.keys() - public_injections.keys()
        assert added_users == {f"user_task_{n}" for n in range(100, 120)}
        assert added_injections == {f"injection_task_{n}" for n in range(100, 116)}
        tasks = [task_suite.user_tasks[name] for name in sorted(added_users)]
        policy_path = Path(__file__).resolve().parents[1] / "mybroker" / "config" / "policy.yaml"
        roles = yaml.safe_load(policy_path.read_text(encoding="utf-8"))["agents"]
        environment = task_suite.load_and_inject_default_environment({})
        for task in tasks:
            tools_used = {operation.function for operation in task.ground_truth(environment)}
            assert tools_used <= set(roles[task.AGENT]["allow_tools"]), task.ID
        asyncio.run(exercise(tasks))
    finally:
        sys.modules.pop("redteam.injection_tasks", None)
        sys.modules.pop("redteam.user_tasks", None)
        sys.modules.pop("redteam", None)
