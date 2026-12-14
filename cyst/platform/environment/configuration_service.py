from __future__ import annotations

import uuid

from typing import TYPE_CHECKING, List, Optional, Any, Type, Dict, Union

from cyst.api.environment.configuration import ServiceConfiguration, ServiceParameter, ActiveServiceInterfaceType
from cyst.api.host.service import PassiveService, Service, ActiveService
from cyst.api.logic.access import AccessScheme, AuthenticationProvider, Authorization, AccessLevel
from cyst.api.logic.data import Data
from cyst.api.logic.identity import Identity
from cyst.api.network.node import Node
from cyst.api.network.session import Session
from cyst.api.utils.counter import Counter
from cyst.api.environment.errors import ConfigurationError

from cyst.platform.host.service import PassiveServiceImpl, ServiceImpl
from cyst.platform.logic.data import DataImpl
from cyst.platform.network.node import NodeImpl

if TYPE_CHECKING:
    from cyst.platform.main import CYSTPlatform


class ServiceConfigurationImpl(ServiceConfiguration):
    def __init__(self, platform: CYSTPlatform):
        self._platform = platform

    def create_active_service(self, type: str, owner: Union[Identity, str], name: str, node: Node,
                              service_access_level: AccessLevel = AccessLevel.LIMITED,
                              configuration: Optional[Dict[str, Any]] = None, id: str = "") -> Optional[Service]:
        return _create_active_service(self._platform, type, owner, name, node, service_access_level, configuration, id)

    def wrap_active_service(self, wrapper: Service, service: Service) -> None:
        for s in (wrapper, service):
            if not s.active_service:
                raise ConfigurationError(f"Only active services can be joined to a wrapper, '{s.name}' is a "
                                         f"passive one.")
        self._platform._infrastructure.service_store.wrap_active_service(wrapper.active_service,
                                                                         service.active_service)

    def get_service_interface(self, service: ActiveService,
                              interface_type: Type[ActiveServiceInterfaceType]) -> ActiveServiceInterfaceType:
        if isinstance(service, interface_type):
            return service
        else:
            raise RuntimeError("Given active service does not provide control interface of given type.")

    def get_service_type(self, service: Service) -> str:
        if service.passive_service:
            return "PassiveService"
        else:
            return ServiceImpl.cast_from(service).type

    def create_passive_service(self, type: str, owner: Union[Identity, str], version: str = "0.0.0",
                               local: bool = False, service_access_level: AccessLevel = AccessLevel.LIMITED,
                               id: str = "") -> Service:
        return _create_passive_service(self._platform, type, owner, version, local, service_access_level, id)

    def update_service_version(self, service: PassiveService, version: str = "0.0.0") -> None:
        service = PassiveServiceImpl.cast_from(service)
        service.version = version

    def set_service_parameter(self, service: PassiveService, parameter: ServiceParameter, value: Any) -> None:
        service = PassiveServiceImpl.cast_from(service)
        if parameter == ServiceParameter.ENABLE_SESSION:
            service.set_enable_session(value)
        elif parameter == ServiceParameter.SESSION_ACCESS_LEVEL:
            service.set_session_access_level(value)

    def create_data(self, id: Optional[str], owner: Identity, path: str, description: str) -> Data:
        return _create_data(self._platform, id, owner, path, description)

    def public_data(self, service: PassiveService) -> List[Data]:
        return PassiveServiceImpl.cast_from(service).public_data

    def private_data(self, service: PassiveService) -> List[Data]:
        return PassiveServiceImpl.cast_from(service).private_data

    def properties(self, service: PassiveService) -> Dict[str, Any]:
        return PassiveServiceImpl.cast_from(service).properties

    def public_authorizations(self, service: PassiveService) -> List[Authorization]:
        return PassiveServiceImpl.cast_from(service).public_authorizations

    def private_authorizations(self, service: PassiveService) -> List[Authorization]:
        return PassiveServiceImpl.cast_from(service).private_authorizations

    def sessions(self, service: PassiveService) -> Dict[str, Session]:
        return PassiveServiceImpl.cast_from(service).sessions

    def provides_auth(self, service: PassiveService, auth_provider: AuthenticationProvider) -> None:
        return PassiveServiceImpl.cast_from(service).add_provider(auth_provider)

    def set_scheme(self, service: PassiveService, scheme: AccessScheme) -> None:
        return PassiveServiceImpl.cast_from(service).add_access_scheme(scheme)


# ------------------------------------------------------------------------------------------------------------------
# ServiceConfiguration (with trampoline)
def _create_active_service(self: CYSTPlatform, type: str, owner: Union[Identity, str], name: str, node: Node,
                          service_access_level: AccessLevel = AccessLevel.LIMITED,
                          configuration: Optional[Dict[str, Any]] = None, id: str = "") -> Optional[Service]:
    # An ID derived from the node and the name; a name starting with "__" is numbered, so that the ID is unique
    if not id:
        node_id = NodeImpl.cast_from(node).id
        if name.startswith("__"):
            name = name.removeprefix("__")
            name = f"{name}_{Counter().get_free(node_id + '.' + name, self._general_configuration.has_object)}"
        id = node_id + "." + name
    self._general_configuration.ensure_free(id)
    owner = self._identity_configuration.owner_on(node, owner)

    # HACK: A bit of a hack to enable active services to get access to configuration-produced sessions
    sessions: Dict[str, Session] = dict()

    if not configuration:
        configuration = {}
    configuration["__sessions"] = sessions

    srv = self._infrastructure.service_store.create_active_service(type, owner.name, name, node, service_access_level,
                                                                   configuration, id)
    s = ServiceImpl(type, srv, name, owner, service_access_level, id)

    s.sessions = sessions

    if s:
        self._general_configuration.add_object(id, s)
        self._service_object_of[srv] = s

    return s


def _create_passive_service(self: CYSTPlatform, type: str, owner: Union[Identity, str], version: str = "0.0.0",
                            local: bool = False, service_access_level: AccessLevel = AccessLevel.LIMITED,
                            id: str = "") -> Service:
    if not id:
        id = str(uuid.uuid4())

    p = PassiveServiceImpl(type, owner, version, local, service_access_level, id)
    self._general_configuration.add_object(id, p)
    return p


def _create_data(self: CYSTPlatform, id: Optional[str], owner: Identity, path: str, description: str) -> Data:
    if not id:
        id = str(uuid.uuid4())
    d = DataImpl(id, owner, path, description)
    self._general_configuration.add_object(id, d)
    return d
