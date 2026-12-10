"""
A mock SDN: three switches programmed by a controller, between a client and a server.

::

                         +----- s3 -----+
                         |   (inspect)  |
    client --- s1 -------+------------- s2 --- server
                \        |              /
                 +--- controller ------+        (the management network: a link from the controller to each switch)

The switches are nodes whose traffic processor is an :class:`SdnSwitch`. With the policy "direct", all the traffic
between the client and the server goes s1 - s2; with the policy "inspect", the requests for the web service go through
s3, and the others stay on the direct path. The controller applies "direct" when it starts, and can switch the policy
at any time.

The switch and the controller are ordinary active services. A package of your own makes its services available by
entry points in its pyproject.toml::

    [tool.poetry.plugins."cyst.services"]
        sdn_switch="cyst_examples.sdn.switch:service_description"
        sdn_controller="cyst_examples.sdn.controller:service_description"

This example isn't installed that way, so :func:`create_environment` adds them to the environment itself.

Run it by `python -m cyst_examples.sdn.scenario`.
"""
from typing import List

from netaddr import IPAddress, IPNetwork

from cyst.api.configuration import AccessLevel, ActiveServiceConfig, ConnectionConfig, InterfaceConfig, NodeConfig, \
    PassiveServiceConfig
from cyst.api.environment.environment import Environment

from cyst_examples.sdn import controller, switch
from cyst_examples.sdn.flows import Flow

CLIENT_IP = IPAddress("10.0.1.2")
SERVER_IP = IPAddress("10.0.2.2")
CLIENT_NET = IPNetwork("10.0.1.0/24")
SERVER_NET = IPNetwork("10.0.2.0/24")

# The ports of the switches
S1_CLIENT, S1_S2, S1_S3, S1_MGMT = 0, 1, 2, 3
S2_SERVER, S2_S1, S2_S3, S2_MGMT = 0, 1, 2, 3
S3_S1, S3_S2, S3_MGMT = 0, 1, 2

# Which way the traffic goes: the flows of each switch
DIRECT = {
    "s1": [Flow(SERVER_NET, S1_S2), Flow(CLIENT_NET, S1_CLIENT)],
    "s2": [Flow(SERVER_NET, S2_SERVER), Flow(CLIENT_NET, S2_S1)],
    "s3": [],
}
INSPECT = {
    # The web requests go to s3, the more specific flow; the rest goes the direct way
    "s1": [Flow(SERVER_NET, S1_S3, service="web"), *DIRECT["s1"]],
    "s2": [Flow(SERVER_NET, S2_SERVER), Flow(CLIENT_NET, S2_S3)],
    "s3": [Flow(SERVER_NET, S3_S2), Flow(CLIENT_NET, S3_S1)],
}


def interface(ip: str, net: str, index: int) -> InterfaceConfig:
    return InterfaceConfig(IPAddress(ip), IPNetwork(net), index=index)


def sdn_switch(id: str, interfaces: List[InterfaceConfig]) -> NodeConfig:
    # A node is a switch because its traffic processor forwards
    processor = ActiveServiceConfig(type="sdn_switch", name=controller.SWITCH_SERVICE, owner="root",
                                    access_level=AccessLevel.ELEVATED, id=f"{id}.{controller.SWITCH_SERVICE}")
    return NodeConfig(active_services=[], passive_services=[], traffic_processors=[processor], shell="",
                      interfaces=interfaces, id=id)


def create_configuration() -> List:
    client = NodeConfig(
        active_services=[ActiveServiceConfig(type="scripted_actor", name="client", owner="user",
                                             access_level=AccessLevel.LIMITED, id="client.client")],
        passive_services=[], traffic_processors=[], shell="",
        interfaces=[interface("10.0.1.2", "10.0.1.0/24", 0)], id="client")

    server = NodeConfig(
        active_services=[],
        passive_services=[PassiveServiceConfig(name=name, owner="root", version="1.0.0", local=False,
                                               access_level=AccessLevel.LIMITED) for name in ("web", "ssh")],
        traffic_processors=[], shell="",
        interfaces=[interface("10.0.2.2", "10.0.2.0/24", 0)], id="server")

    sdn_controller = NodeConfig(
        active_services=[ActiveServiceConfig(
            type="sdn_controller", name="controller", owner="root", access_level=AccessLevel.ELEVATED,
            configuration={
                "switches": {"s1": "10.255.1.1", "s2": "10.255.2.1", "s3": "10.255.3.1"},
                "policies": {"direct": DIRECT, "inspect": INSPECT},
                "policy": "direct",
            },
            id="controller.controller")],
        passive_services=[], traffic_processors=[], shell="",
        interfaces=[interface("10.255.1.2", "10.255.1.0/30", 0),
                    interface("10.255.2.2", "10.255.2.0/30", 1),
                    interface("10.255.3.2", "10.255.3.0/30", 2)],
        id="controller")

    s1 = sdn_switch("s1", [interface("10.0.1.1", "10.0.1.0/24", S1_CLIENT),
                           interface("10.254.12.1", "10.254.12.0/30", S1_S2),
                           interface("10.254.13.1", "10.254.13.0/30", S1_S3),
                           interface("10.255.1.1", "10.255.1.0/30", S1_MGMT)])
    s2 = sdn_switch("s2", [interface("10.0.2.1", "10.0.2.0/24", S2_SERVER),
                           interface("10.254.12.2", "10.254.12.0/30", S2_S1),
                           interface("10.254.23.2", "10.254.23.0/30", S2_S3),
                           interface("10.255.2.1", "10.255.2.0/30", S2_MGMT)])
    s3 = sdn_switch("s3", [interface("10.254.13.2", "10.254.13.0/30", S3_S1),
                           interface("10.254.23.1", "10.254.23.0/30", S3_S2),
                           interface("10.255.3.1", "10.255.3.0/30", S3_MGMT)])

    return [client, server, sdn_controller, s1, s2, s3,
            ConnectionConfig(client, 0, s1, S1_CLIENT),
            ConnectionConfig(server, 0, s2, S2_SERVER),
            ConnectionConfig(s1, S1_S2, s2, S2_S1),
            ConnectionConfig(s1, S1_S3, s3, S3_S1),
            ConnectionConfig(s3, S3_S2, s2, S2_S3),
            ConnectionConfig(sdn_controller, 0, s1, S1_MGMT),
            ConnectionConfig(sdn_controller, 1, s2, S2_MGMT),
            ConnectionConfig(sdn_controller, 2, s3, S3_MGMT)]


def create_environment() -> Environment:
    env = Environment.create()
    # What entry points would do for an installed package. It bypasses the environment's private guard.
    for description in (switch.service_description, controller.service_description):
        env._service_store.add_service(description)
    env.configure(*create_configuration())
    return env


def main() -> None:
    from cyst.api.host.service import Service
    from cyst_services.scripted_actor.main import ScriptedActorControl

    env = create_environment()
    env.control.init()
    # A run goes on until there is nothing to do, which ends it. Pausing on responses lets us act between them.
    env.control.add_pause_on_response("client.client")
    env.control.add_pause_on_response("controller.controller")

    def active(id: str):
        return env.configuration.general.get_object_by_id(id, Service).active_service

    client = env.configuration.service.get_service_interface(active("client.client"), ScriptedActorControl)
    sdn = active("controller.controller")
    echo = env.resources.action_store.get("cyst:test:echo_success")

    def settle() -> None:
        """Runs until every switch has answered the controller."""
        env.control.run()
        while sdn.pending:
            env.control.run()
        for id in ("s1", "s2", "s3"):
            active(f"{id}.switch").log.clear()

    def send(service: str) -> None:
        client.execute_action(str(SERVER_IP), service, echo)
        env.control.run()
        path = [id for id in ("s1", "s3", "s2") if any(entry[1] == service for entry in active(f"{id}.switch").log)]
        print(f"  {service}: {client.get_last_response().status}, through {' - '.join(path)}")

    # The controller applies its first policy as it starts
    settle()
    print(f"The switches' answers: {sdn.answers}")

    print("The policy 'direct':")
    send("web")
    send("ssh")

    sdn.apply("inspect")
    settle()

    print("The policy 'inspect':")
    send("web")
    send("ssh")

    # The run is paused after the last response. Running it once more lets it finish, and a finished run can be committed.
    env.control.run()
    env.control.commit()


if __name__ == "__main__":
    main()
