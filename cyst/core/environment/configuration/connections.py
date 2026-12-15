"""
Interfaces and connections: interfaces get their indices, and the ends of connections without a port get an interface.
"""
from typing import Any, Dict, List, Union
from uuid import uuid4

import netaddr

from cyst.api.configuration.network.elements import PortConfig, InterfaceConfig, ConnectionConfig
from cyst.api.configuration.network.node import NodeConfig
from cyst.api.configuration.network.router import RouterConfig
from cyst.api.configuration.network.switch import SwitchConfig
from cyst.api.environment.errors import ConfigurationError


def index_interfaces(cfg: Union[NodeConfig, RouterConfig], refs: Dict[str, Any]) -> None:
    """Gives the interfaces of a node or a router that have no index the lowest free one, in their order."""
    interfaces = [refs[ref] for ref in cfg.interfaces]
    taken = {interface.index for interface in interfaces if interface.index != -1}
    free = 0
    for interface in interfaces:
        if interface.index == -1:
            while free in taken:
                free += 1
            interface.index = free
            taken.add(free)


def complete_connections(connections: List[ConnectionConfig], nodes: List[NodeConfig],
                         interfaces: List[Union[InterfaceConfig, PortConfig]], refs: Dict[str, Any]) -> None:
    """Gives the end of a connection that has no port (-1) the first eligible interface: the lowest-index one that no
    other connection uses and that is in the net of the other end's interface. Only if there is none, a new interface
    is created and added to the interfaces and to the refs."""
    # A switch's ports, and the interfaces of nodes linked to it, are the platform's
    def switched(connection_cfg: ConnectionConfig) -> bool:
        return any(isinstance(refs[ref], SwitchConfig) for ref in (connection_cfg.src_ref, connection_cfg.dst_ref))

    # The ports given explicitly are taken, whatever the order of the connections
    used = set()
    for connection_cfg in connections:
        if switched(connection_cfg):
            continue
        for ref, port in ((connection_cfg.src_ref, connection_cfg.src_port),
                          (connection_cfg.dst_ref, connection_cfg.dst_port)):
            if port != -1:
                used.add((ref, port))

    for connection_cfg in connections:
        if switched(connection_cfg):
            continue
        if connection_cfg.dst_port == -1 or connection_cfg.src_port == -1:
            if connection_cfg.dst_port == -1:
                target_ref = connection_cfg.dst_ref
                source_ref = connection_cfg.src_ref
                source_port = connection_cfg.src_port
            else:
                target_ref = connection_cfg.src_ref
                source_ref = connection_cfg.dst_ref
                source_port = connection_cfg.dst_port

            target_config = refs[target_ref]
            source_config = refs[source_ref]

            source_interface = next((refs[ref] for ref in source_config.interfaces
                                     if refs[ref].index == source_port), None)
            if not source_interface:
                raise ConfigurationError(f"Attempting to connect a nonexistent port {source_port} of "
                                         f"{source_config.id}.")
            source_net = source_interface.net

            free_interfaces = sorted((refs[ref] for ref in target_config.interfaces
                                      if (target_ref, refs[ref].index) not in used and refs[ref].net == source_net),
                                     key=lambda interface: interface.index)
            if free_interfaces:
                set_port(connection_cfg, free_interfaces[0].index)
                used.add((target_ref, free_interfaces[0].index))
                continue

            new_interface_index = max((refs[ref].index for ref in target_config.interfaces), default=-1) + 1
            new_interface_ref = str(uuid4())

            # The port is on the leaf, use the first free address from the router
            if isinstance(target_config, NodeConfig):
                allocated_ips = []

                # The following is not pretty and not optimal, however...
                # Get all nodes connected to the same router we are trying to connect to now
                connected_refs = []
                for conn in connections:
                    if source_config.ref == conn.src_ref:
                        connected_refs.append(conn.dst_ref)
                    elif source_config.ref == conn.dst_ref:
                        connected_refs.append(conn.src_ref)

                for node_cfg in nodes:
                    if node_cfg.ref in connected_refs:
                        for iface_ref in node_cfg.interfaces:
                            iface_cfg = refs[iface_ref]
                            allocated_ips.append(iface_cfg.ip)

                # Add router addresses
                for iface in source_config.interfaces:
                    allocated_ips.append(refs[iface].ip)

                new_ip = None
                for ip in source_net.iter_hosts():
                    if ip not in allocated_ips:
                        new_ip = ip
                        break

                if not new_ip:
                    raise ConfigurationError(f"Cannot find a free IP for target in a connection {connection_cfg}.")

                iface = InterfaceConfig(
                    ip=new_ip,
                    net=source_net,
                    index=new_interface_index,
                    ref=new_interface_ref
                )

            # The port is on the router, just copy the configuration from the leaf node
            elif isinstance(target_config, RouterConfig):
                # Set the IP to the first address in the net
                iface = InterfaceConfig(
                    ip=netaddr.IPAddress(source_net.first + 1),
                    net=source_net,
                    index=new_interface_index,
                    ref=new_interface_ref
                )

            else:
                raise ConfigurationError(f"Attempting to connect something else than a node or router: "
                                         f"{target_config}.")

            interfaces.append(iface)
            refs[new_interface_ref] = iface
            target_config.interfaces.append(new_interface_ref)

            set_port(connection_cfg, new_interface_index)
            used.add((target_ref, new_interface_index))


def set_port(connection_cfg: ConnectionConfig, index: int) -> None:
    """Sets the port of the connection's end that has none."""
    if connection_cfg.dst_port == -1:
        connection_cfg.dst_port = index
    else:
        connection_cfg.src_port = index
