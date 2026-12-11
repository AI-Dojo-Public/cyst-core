"""
External resources: I/O outside the simulation, in step with the platform's time.

- the operations are awaited: fetch and send, on a URL, opened for the operation, or on a resource opened with open()
  and used until close(),
- content is text or bytes; a file can be followed (what was added since the last fetch) and read in chunks,
- fetch on an opened resource is a poll: it returns what has arrived, possibly nothing,
- an operation takes at least its duration in the platform's time (timing itself is tested in test_run_loop.py),
- a failure raises to the caller; an unknown scheme is a ConfigurationError,
- cleanup() closes what is left open,
- the kinds of resources are plugins; "file", "http" and "https" are built in.
"""
import os
import tempfile
import threading
import unittest

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from pathlib import Path
from typing import Any, Callable, List, Optional, Tuple
from unittest import mock
from importlib.metadata import entry_points

import requests

from cyst.api.configuration import NodeConfig, ActiveServiceConfig, AccessLevel
from cyst.api.environment.control import EnvironmentState
from cyst.api.environment.environment import Environment
from cyst.api.environment.errors import ConfigurationError
from cyst.api.environment.external import ResourceDriver, ResourceDescription, Content
from cyst.api.environment.message import Request, Response, Status, StatusOrigin, StatusValue
from cyst.api.environment.platform_specification import PlatformType, PlatformSpecification
from cyst.api.host.service import ActiveService, ActiveServiceDescription
from cyst.api.logic.action import ActionDescription, ActionType
from cyst.api.utils.duration import Duration, secs

# What the drivers of a test did, in order
TRACE: List[Tuple] = []


class Ids(ResourceDriver):
    """A stand-in for an IDS: it keeps what was sent and gives an alert for each "attack" at the next poll."""

    def __init__(self) -> None:
        self.alerts: List[str] = []

    async def open(self, url, options) -> None:
        TRACE.append(("open", url.geturl()))

    async def close(self) -> None:
        TRACE.append(("close",))

    async def send(self, data: Content, options) -> None:
        if data == "attack":
            self.alerts.append(f"alert {len(self.alerts)}")

    async def fetch(self, options) -> Optional[Content]:
        alerts, self.alerts = self.alerts, []
        return "\n".join(alerts) or None


class FakeEntryPoint:

    def __init__(self, name: str, target: Any) -> None:
        self.name = name
        self.target = target

    @property
    def value(self) -> str:
        return f"tests.resources:{self.name}"

    def load(self) -> Any:
        return self.target


class Probe(ActiveService):
    """A service whose run() is given in its configuration."""

    def __init__(self, msg, res, id, args) -> None:
        self.msg = msg
        self.res = res
        self.on_run = (args or {}).get("run")

    async def run(self) -> None:
        if self.on_run:
            await self.on_run(self)

    async def process_message(self, message) -> None:
        pass


class ResourceTestCase(unittest.TestCase):

    def setUp(self) -> None:
        TRACE.clear()
        self._dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._dir.cleanup)
        self.path = Path(self._dir.name)

    def run_probe(self, run: Callable) -> Environment:
        """Creates an environment with the "ids" driver and runs a service with the given run()."""
        def lookup(group: str):
            extra = [FakeEntryPoint("ids", ResourceDescription("ids", "1.0.0", "A fake IDS", Ids))] \
                if group == "cyst.resources" else []
            return list(entry_points(group=group)) + extra

        with mock.patch("cyst.core.environment.plugins.entry_points", side_effect=lookup):
            env = Environment.create()
        self.addCleanup(env.control.commit)
        self.addCleanup(env.control.cleanup, True)
        # Bypassing private guards, like test_run_loop.py does
        env._service_store.add_service(ActiveServiceDescription("test_probe", "1.0.0", "A probe", Probe, frozenset()))
        env.configure(NodeConfig(active_services=[ActiveServiceConfig("test_probe", "probe", "root", AccessLevel.LIMITED,
                                                                      configuration={"run": run})],
                                 passive_services=[], interfaces=[], shell="", traffic_processors=[], id="box"))
        env.control.init()
        self.outcome = env.control.run()
        return env


class FileTest(ResourceTestCase):

    def test_0000_text_round_trip(self):
        url = (self.path / "notes.txt").as_uri()
        got = []

        async def run(s: Probe):
            await s.res.external.send(url, "hello")
            await s.res.external.send(url, " world", {"append": True})
            got.append(await s.res.external.fetch(url))

        self.run_probe(run)

        self.assertEqual(got, ["hello world"])

    def test_0001_bytes(self):
        url = (self.path / "weights.bin").as_uri()
        got = []

        async def run(s: Probe):
            await s.res.external.send(url, b"\x00\x01\xff")
            got.append(await s.res.external.fetch(url, {"binary": True}))

        self.run_probe(run)

        self.assertEqual(got, [b"\x00\x01\xff"])

    def test_0002_a_relative_path(self):
        got = []

        async def run(s: Probe):
            # Only for the operations: the environment's own files, e.g., logs, stay where they are
            cwd = os.getcwd()
            os.chdir(self._dir.name)
            try:
                await s.res.external.send("file:relative.txt", "here")
                got.append(await s.res.external.fetch("file:relative.txt"))
            finally:
                os.chdir(cwd)

        self.run_probe(run)

        self.assertEqual(got, ["here"])
        self.assertEqual((self.path / "relative.txt").read_text(), "here")


    def test_0003_following_a_file(self):
        log = self.path / "eve.json"
        log.write_text("")
        polls = []

        async def run(s: Probe):
            eve = await s.res.external.open(log.as_uri(), {"follow": True})
            polls.append(await s.res.external.fetch(eve))
            log.write_text("alert 1\n")
            polls.append(await s.res.external.fetch(eve))
            with open(log, "a") as f:
                f.write("alert 2\n")
            polls.append(await s.res.external.fetch(eve))
            polls.append(await s.res.external.fetch(eve))
            # Without the option, the whole file
            polls.append(await s.res.external.fetch(log.as_uri()))

        self.run_probe(run)

        self.assertEqual(polls, [None, "alert 1\n", "alert 2\n", None, "alert 1\nalert 2\n"])

    def test_0004_reading_in_chunks(self):
        (self.path / "big.txt").write_text("žluťoučký", encoding="utf-8")
        chunks = []

        async def run(s: Probe):
            big = await s.res.external.open((self.path / "big.txt").as_uri(), {"follow": True, "size": 3})
            while (chunk := await s.res.external.fetch(big)) is not None:
                chunks.append(chunk)

        self.run_probe(run)

        # A character split between two chunks comes out whole, in the later one
        self.assertEqual("".join(chunks), "žluťoučký")
        self.assertTrue(all(len(chunk.encode("utf-8")) <= 3 for chunk in chunks))


class IdsHandler(BaseHTTPRequestHandler):
    """A web IDS: POST /events takes events, GET /alerts gives an alert for each "attack" since the last GET."""

    alerts: List[str] = []
    headers_seen: List[str] = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        IdsHandler.headers_seen.append(self.headers.get("X-Sensor", ""))
        if self.path != "/events":
            self.send_error(404)
            return
        if body == "attack":
            IdsHandler.alerts.append(f"alert {len(IdsHandler.alerts)}")
        self.send_response(204)
        self.end_headers()

    def do_GET(self):
        if not self.path.startswith("/alerts"):
            self.send_error(404)
            return
        body = "\n".join(IdsHandler.alerts).encode()
        IdsHandler.alerts = []
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


class WebTest(ResourceTestCase):

    def setUp(self) -> None:
        super().setUp()
        IdsHandler.alerts, IdsHandler.headers_seen = [], []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), IdsHandler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def test_0000_send_and_poll(self):
        polls = []

        async def run(s: Probe):
            ids = await s.res.external.open(self.base + "/events", {"headers": {"X-Sensor": "dmz"}})
            await s.res.external.send(ids, "attack")
            await s.res.external.send(ids, "benign")
            await s.res.external.send(ids, "attack")
            await s.res.external.close(ids)
            polls.append(await s.res.external.fetch(self.base + "/alerts"))
            polls.append(await s.res.external.fetch(self.base + "/alerts"))

        self.run_probe(run)

        self.assertEqual(polls, ["alert 0\nalert 1", None])
        self.assertEqual(IdsHandler.headers_seen, ["dmz", "dmz", "dmz"])

    def test_0001_an_error_status_raises(self):
        errors = []

        async def run(s: Probe):
            try:
                await s.res.external.send(self.base + "/nowhere", "attack")
            except requests.HTTPError as e:
                errors.append(e.response.status_code)

        self.run_probe(run)

        self.assertEqual(errors, [404])


class OpenedResourceTest(ResourceTestCase):

    def test_0000_fetch_is_a_poll(self):
        polls = []

        async def run(s: Probe):
            ids = await s.res.external.open("ids://sensor")
            polls.append(await s.res.external.fetch(ids))
            await s.res.external.send(ids, "attack")
            await s.res.external.send(ids, "benign")
            await s.res.external.send(ids, "attack")
            polls.append(await s.res.external.fetch(ids))
            polls.append(await s.res.external.fetch(ids))
            await s.res.external.close(ids)

        self.run_probe(run)

        self.assertEqual(polls, [None, "alert 0\nalert 1", None])
        self.assertEqual(TRACE, [("open", "ids://sensor"), ("close",)])

    def test_0001_a_closed_resource_refuses_operations(self):
        errors = []

        async def run(s: Probe):
            ids = await s.res.external.open("ids://sensor")
            await s.res.external.close(ids)
            await s.res.external.close(ids)
            try:
                await s.res.external.send(ids, "attack")
            except RuntimeError as e:
                errors.append(str(e))

        self.run_probe(run)

        self.assertEqual(len(errors), 1)
        self.assertIn("closed", errors[0])
        self.assertEqual(TRACE.count(("close",)), 1)

    def test_0002_cleanup_closes_what_is_left_open(self):
        async def run(s: Probe):
            await s.res.external.open("ids://sensor")

        env = self.run_probe(run)
        self.assertNotIn(("close",), TRACE)

        env.control.cleanup()
        self.assertIn(("close",), TRACE)

    def test_0003_a_url_is_opened_for_one_operation(self):
        async def run(s: Probe):
            await s.res.external.send("ids://sensor", "attack")

        self.run_probe(run)

        self.assertEqual(TRACE, [("open", "ids://sensor"), ("close",)])


class ErrorTest(ResourceTestCase):

    def test_0000_an_unknown_or_missing_scheme(self):
        errors = []

        async def run(s: Probe):
            for url in ("nowhere://x", "no-scheme"):
                try:
                    await s.res.external.fetch(url)
                except ConfigurationError as e:
                    errors.append(str(e))

        self.run_probe(run)

        self.assertEqual(len(errors), 2)
        self.assertIn("'nowhere'", errors[0])
        self.assertIn("no scheme", errors[1])

    def test_0001_a_failed_operation_raises_to_the_caller(self):
        errors = []

        async def run(s: Probe):
            try:
                await s.res.external.fetch((self.path / "missing.txt").as_uri())
            except FileNotFoundError as e:
                errors.append(e)

        self.run_probe(run)

        self.assertEqual(len(errors), 1)
        self.assertEqual(self.outcome[1], EnvironmentState.COMPLETED)


# ----------------------------------------------------------------------------------------------------------------------
# A composite action using a resource
# ----------------------------------------------------------------------------------------------------------------------
class ReadingModel:
    """A behavioral model with a composite action that reads a file, taking 3 time units."""

    def __init__(self, env: Environment, url: str) -> None:
        self._env = env
        self._url = url
        self.read: List[Tuple[float, str]] = []
        env.resources.action_store.add(ActionDescription(
            id="reading:read", type=ActionType.COMPOSITE,
            platform=[PlatformSpecification(PlatformType.SIMULATED_TIME, "CYST")],
            description="Reads a file", parameters=[]))

    async def action_flow(self, message: Request) -> Tuple[Duration, Response]:
        data = await self._env.resources.external.fetch(self._url, duration=secs(3))
        self.read.append((self._env.resources.clock.current_time(), data))
        return secs(0), self._env.messaging.create_response(message, Status(StatusOrigin.SYSTEM, StatusValue.SUCCESS),
                                                            content=data)

    async def action_effect(self, message, node):
        raise NotImplementedError

    async def action_components(self, message):
        return []


class CompositeActionTest(ResourceTestCase):

    def test_0000_a_composite_action_reads_a_file(self):
        url = (self.path / "data.txt").as_uri()
        (self.path / "data.txt").write_text("hello")

        async def run(s: Probe):
            s.msg.send_message(s.msg.create_request("10.0.0.1", "", s.res.action_store.get("reading:read")))

        env = Environment.create()
        self.addCleanup(env.control.commit)
        self.addCleanup(env.control.cleanup, True)
        model = env._behavioral_models["reading"] = ReadingModel(env, url)
        env._service_store.add_service(ActiveServiceDescription("test_probe", "1.0.0", "A probe", Probe, frozenset()))
        env.configure(NodeConfig(active_services=[ActiveServiceConfig("test_probe", "probe", "root", AccessLevel.LIMITED,
                                                                      configuration={"run": run})],
                                 passive_services=[], interfaces=[], shell="", traffic_processors=[], id="box"))
        env.control.init()

        self.assertEqual(env.control.run()[1], EnvironmentState.COMPLETED)
        self.assertEqual(model.read, [(3.0, "hello")])


if __name__ == '__main__':
    unittest.main()
