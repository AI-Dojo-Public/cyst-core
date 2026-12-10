import asyncio
import logging
import re

from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Tuple

from cyst.api.configuration.host.deployment import DeploymentHookConfiguration, DeploymentHookRunConfig
from cyst.api.host.deployment import DeploymentHook, DeploymentHookDescription, DeploymentHookError, \
    DeploymentHookResolutionError

from cyst.core.environment.plugins import LivePlugins


# What resolution decided for a service: the hook's name and the settings for its deploy(), or None for no hook
Decision = Optional[Tuple[str, Optional[Dict[str, Any]]]]


class Deployments:
    """
    The deployment hooks of an environment: one instance of each, created with the environment, the resolution of
    a service's hook, deploying, and releasing what was deployed.
    """

    def __init__(self, descriptions: Iterable[DeploymentHookDescription], live: LivePlugins) -> None:
        self._descriptions: Dict[str, DeploymentHookDescription] = {d.key: d for d in descriptions}
        for key, description in self._descriptions.items():
            live.add("cyst.deployment_hooks", key, description.creation_fn(), description)
        # The registry's own mapping
        self._hooks: Dict[str, DeploymentHook] = live.of("cyst.deployment_hooks")
        # The services whose hook is decided (configured ones are decided by configure())
        self.decided: set = set()
        # Successful deploy() calls, in order: the hook's name and the service's ID
        self._deployed: List[Tuple[str, str]] = []
        self._log = logging.getLogger("system")

    # ------------------------------------------------------------------------------------------------------------------
    # Resolution
    def resolve_configured(self, service_id: str, service_type: str, required: FrozenSet[str],
                           hook: Optional[DeploymentHookConfiguration],
                           run_config: DeploymentHookRunConfig) -> Decision:
        """The hook of a configured service: the one its configuration names, which must be usable, or none."""
        self.decided.add(service_id)
        if hook is None:
            if required:
                raise DeploymentHookResolutionError(service_id, _uncovered(service_type, required))
            return None

        if not required:
            raise DeploymentHookResolutionError(
                service_id, f"The service type '{service_type}' requires no capability, so no hook can be configured "
                            f"for it, yet '{hook.hook_name}' is.")
        description = self._descriptions.get(hook.hook_name)
        if description is None:
            raise DeploymentHookResolutionError(service_id, f"The deployment hook '{hook.hook_name}' is not installed.")
        if not any(_match(pattern, service_type) for pattern in description.service_types):
            raise DeploymentHookResolutionError(
                service_id, f"The deployment hook '{hook.hook_name}' doesn't cover the service type '{service_type}'.")
        missing = required - set(description.capabilities)
        if missing:
            raise DeploymentHookResolutionError(
                service_id, f"The deployment hook '{hook.hook_name}' doesn't provide what the service type "
                            f"'{service_type}' requires: {', '.join(sorted(missing))}.")
        if hook.hook_name in run_config.disabled_hooks:
            raise DeploymentHookResolutionError(service_id, f"The deployment hook '{hook.hook_name}' is disabled.")
        return hook.hook_name, hook.settings

    def resolve_spawned(self, service_id: str, service_type: str, required: FrozenSet[str],
                        run_config: DeploymentHookRunConfig) -> Decision:
        """The hook of a service created during the run: the most specific suitable one, or none."""
        self.decided.add(service_id)
        if not required:
            return None

        # Enabled hooks covering the type and providing everything required, with their most specific pattern
        candidates: Dict[str, Tuple[int, int, int]] = {}
        for name, description in self._descriptions.items():
            if name in run_config.disabled_hooks or not required <= set(description.capabilities):
                continue
            ranks = [_specificity(pattern) for pattern in description.service_types if _match(pattern, service_type)]
            if ranks:
                candidates[name] = max(ranks)
        if not candidates:
            raise DeploymentHookResolutionError(service_id, _uncovered(service_type, required))

        best = max(candidates.values())
        tied = [name for name, rank in candidates.items() if rank == best]
        for term in run_config.capability_preference:
            preferred = [name for name in tied if term in self._descriptions[name].capabilities]
            if preferred:
                tied = preferred
        if len(tied) > 1:
            raise DeploymentHookResolutionError(
                service_id, f"The deployment hooks {', '.join(sorted(tied))} are equally suitable for the service "
                            f"type '{service_type}'.")

        name = tied[0]
        entries = [entry for entry in run_config.configurations
                   if entry.hook_name == name and
                   (entry.service_types is None or any(_match(p, service_type) for p in entry.service_types))]
        if len(entries) > 1:
            raise DeploymentHookResolutionError(
                service_id, f"{len(entries)} configurations of the deployment hook '{name}' apply to the service "
                            f"type '{service_type}'.")
        return name, entries[0].settings if entries else None

    # ------------------------------------------------------------------------------------------------------------------
    # Deploying and releasing
    async def deploy(self, decision: Decision, run_id: str, service_id: str) -> None:
        """Deploys a service with the decided hook, if any. Any failure is a DeploymentHookError."""
        if decision is None:
            return
        name, settings = decision
        try:
            await self._hooks[name].deploy(run_id, service_id, settings)
        except DeploymentHookError:
            raise
        except Exception as e:
            raise DeploymentHookError(service_id, f"The deployment hook '{name}' failed: {e!r}") from e
        self._deployed.append((name, service_id))

    async def release(self, run_id: str) -> None:
        """Tears down every successful deployment, then shuts every hook down. Failures are logged."""
        teardowns = [self._hooks[name].teardown(run_id, service_id) for name, service_id in self._deployed]
        for (name, service_id), result in zip(self._deployed, await asyncio.gather(*teardowns, return_exceptions=True)):
            if isinstance(result, BaseException):
                self._log.error(f"The deployment hook '{name}' failed to tear down the service '{service_id}': "
                                f"{result!r}")
        self._deployed.clear()

        names = list(self._hooks)
        for name, result in zip(names, await asyncio.gather(*(self._hooks[n].shutdown() for n in names),
                                                             return_exceptions=True)):
            if isinstance(result, BaseException):
                self._log.error(f"The deployment hook '{name}' failed to shut down: {result!r}")


def _uncovered(service_type: str, required: FrozenSet[str]) -> str:
    return (f"No deployment hook provides what the service type '{service_type}' requires: "
            f"{', '.join(sorted(required))}.")


def _match(pattern: str, service_type: str) -> bool:
    """Whether a pattern covers a type: `*` matches any number of characters, `?` exactly one, the rest itself."""
    regex = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.fullmatch(regex, service_type, re.DOTALL) is not None


def _specificity(pattern: str) -> Tuple[int, int, int]:
    """Larger is more specific: an exact type beats any pattern, then more literal characters, then fewer wildcards."""
    wildcards = sum(1 for c in pattern if c in "*?")
    return (1 if wildcards == 0 else 0), len(pattern) - wildcards, -wildcards
