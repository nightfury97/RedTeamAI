"""Application state: wires scope, settings, model registry, LLM, run store."""
from __future__ import annotations

import threading
from pathlib import Path

from redteam.agent.loop import AgentStore
from redteam.agent.graph import LangGraphAgentSession
from redteam.ai.providers import LLMClient, ModelRegistry
from redteam.core.config import Settings, load_targets
from redteam.core.management import ManagementStore
from redteam.core.run import Runner, RunStore
from redteam.core.scope import Scope


class AppState:
    def __init__(self, settings_path: str | None = "config/settings.yaml") -> None:
        self.settings = Settings.load(settings_path)
        self.scope = Scope.load(self.settings.scope_file)
        self.registry = ModelRegistry.load(self._providers_path())
        self.llm = LLMClient(self.registry)
        self.store = RunStore(self.settings.out_dir)
        self.agent_store = AgentStore(self.settings.out_dir)
        self.management = ManagementStore("config/management.json", self.settings.out_dir)
        self._pool: list[threading.Thread] = []

    def _providers_path(self) -> str:
        return "config/providers.yaml"

    def reload_scope(self) -> None:
        self.scope = Scope.load(self.settings.scope_file)

    def reload_registry(self) -> None:
        self.registry = ModelRegistry.load(self._providers_path())
        self.llm = LLMClient(self.registry)

    def targets(self):
        return load_targets(self.settings.targets_file)

    def start_run(self, target, modules, model_ref=None):
        st = self.store.create(target.name, modules)
        runner = Runner(self.scope, self.settings, self.registry, self.llm)
        th = threading.Thread(
            target=runner.execute, args=(st, target, self.store, model_ref), daemon=True)
        th.start()
        self._pool.append(th)
        return st

    def start_agent(self, target, model_ref, max_iterations=20, require_confirmation=True):
        run = self.agent_store.create(target.name, max_iterations, require_confirmation)
        session = LangGraphAgentSession(self.scope, self.settings, self.llm, model_ref)
        th = threading.Thread(target=session.run, args=(run, target, self.agent_store), daemon=True)
        th.start()
        self._pool.append(th)
        return run
