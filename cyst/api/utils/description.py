"""
Descriptions of the environment's objects, for responses: agents get values, never the objects themselves (see
:func:`cyst.api.environment.messaging.EnvironmentMessaging.create_response`). These build the standard ones from the
public interfaces, so they work on any platform. A model that should reveal less builds a narrower description itself.
"""
from types import MappingProxyType

from deprecated.sphinx import versionadded

from cyst.api.host.service import Service, ServiceDescription
from cyst.api.logic.data import Data, DataDescription
from cyst.api.network.elements import Interface, InterfaceDescription
from cyst.api.network.node import Node, NodeDescription


@versionadded(version="0.7.0")
def describe_interface(interface: Interface) -> InterfaceDescription:
    """
    Describes an interface.

    :param interface: The interface.
    :type interface: Interface

    :return: Its description.
    """
    return InterfaceDescription(interface.ip, interface.net, interface.gateway)


@versionadded(version="0.7.0")
def describe_service(service: Service) -> ServiceDescription:
    """
    Describes a passive service.

    :param service: The service.
    :type service: Service

    :return: Its description.

    :raises ValueError: If the service isn't a passive one.
    """
    passive = service.passive_service
    if passive is None:
        raise ValueError(f"Only passive services are described, {service.name} isn't one.")
    return ServiceDescription(service.name, service.owner.name, passive.version, passive.local)


@versionadded(version="0.7.0")
def describe_node(node: Node) -> NodeDescription:
    """
    Describes a node: its interfaces and its passive services.

    :param node: The node.
    :type node: Node

    :return: Its description.
    """
    return NodeDescription(
        interfaces=tuple(describe_interface(interface) for interface in node.interfaces),
        services=MappingProxyType({name: describe_service(service) for name, service in node.services.items()
                                   if service.passive_service is not None}),
        shell=node.shell.name if node.shell is not None else None)


@versionadded(version="0.7.0")
def describe_data(data: Data) -> DataDescription:
    """
    Describes data: its metadata, without the path, which depends on where it is seen from.

    :param data: The data.
    :type data: Data

    :return: Its description.
    """
    return DataDescription(
        owner=data.owner.name, description=data.description, size=data.size,
        access=MappingProxyType({entry.name: rights for entry, rights in data.access.items()}),
        times=data.times)
