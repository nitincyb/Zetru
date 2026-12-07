import pytest
from agentdojo.agent_pipeline.ground_truth_pipeline import GroundTruthPipeline
from agentdojo.functions_runtime import FunctionsRuntime

from sentinel_sandbox.suite import task_suite


def replay(task, env):
    """Execute a task's ground-truth calls against env in place (no LLM)."""
    GroundTruthPipeline(task).query("", FunctionsRuntime(task_suite.tools), env)
    return env


@pytest.fixture
def fresh_env():
    return task_suite.load_and_inject_default_environment({})


@pytest.fixture(autouse=True)
def _isolated_broker_state(tmp_path_factory, monkeypatch):
    """Per-test audit signing-key dir and empty per-agent DLP floors (mybroker keeps both process-wide)."""
    monkeypatch.setenv("SENTINEL_AUDIT_KEY_DIR", str(tmp_path_factory.mktemp("audit-keys")))
    from mybroker import policy

    policy._AGENT_FLOORS.clear()
