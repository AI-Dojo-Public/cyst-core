import asyncio
import logging

from typing import Any, Callable, Dict, List, Tuple

from cyst.api.environment.plugins import CheckablePlugin, EnvironmentPlugins, PluginReport

from cyst.core.environment.plugins import GROUPS


class EnvironmentPluginsImpl(EnvironmentPlugins):
    """
    The plugins of an environment. The environment gives the live instances of its plugins, by group and key, and
    whether a check can run now.
    """

    def __init__(self, report: PluginReport, instances: Callable[[], List[Tuple[str, str, Any]]],
                 loop: Callable[[], asyncio.AbstractEventLoop]) -> None:
        """
        :param instances: The live plugin instances: their group, their key, and the instance.
        :param loop: The environment's event loop, for the checks; it raises a RuntimeError if they can't run now.
        """
        self._report = report
        self._instances = instances
        self._loop = loop
        self._log = logging.getLogger("system")

    @property
    def loaded(self) -> PluginReport:
        return self._report

    def check(self, *groups: str) -> Dict[str, Dict[str, bool]]:
        for group in groups:
            if group not in GROUPS:
                raise ValueError(f"'{group}' is not a plugin group. The groups are: {', '.join(GROUPS)}.")
        checked = [(group, key, instance) for group, key, instance in self._instances()
                   if isinstance(instance, CheckablePlugin) and (not groups or group in groups)]

        async def check_all():
            return await asyncio.gather(*(instance.check() for _, _, instance in checked), return_exceptions=True)

        results: Dict[str, Dict[str, bool]] = {}
        for (group, key, _), outcome in zip(checked, self._loop().run_until_complete(check_all())):
            if isinstance(outcome, BaseException):
                self._log.error(f"The check of the plugin '{key}' ({group}) failed: {outcome!r}")
            results.setdefault(group, {})[key] = outcome is True
        return results
