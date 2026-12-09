from dataclasses import dataclass
from deprecated.sphinx import versionchanged
from typing import List


# ----------------------------------------------------------------------------------------------------------------------
# Actions
# Action model combines a request and related responses
@dataclass
class ActionParameterModel:
    name: str
    value: str


@versionchanged(version="0.7.0", reason="Removed from_request and set_response.")
@dataclass
class ActionModel:
    # Request part
    message_id: int
    action_id: str
    caller_id: str
    src_ip: str
    dst_ip: str
    dst_service: str
    session_in: str
    auth_in: str
    parameters: List[ActionParameterModel]
    # Response part
    session_out: str = ""
    auth_out: str = ""
    status_origin: str = ""
    status_value: str = ""
    status_detail: str = ""
    response: str = ""
