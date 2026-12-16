from cyst.api.environment.data_model import ActionModel, ActionParameterModel
from cyst.api.environment.message import Request, Response
from cyst.api.environment.platform_interface import PlatformMessage


def action_from_request(request: Request) -> ActionModel:
    """
    The record of an action, from its request. The response part is filled in by :func:`record_response`.

    :param request: The request of the action.
    :type request: Request

    :return: The record, without the response part.
    """
    parameters = [ActionParameterModel(name=param.name, value=str(param.value))
                  for param in request.action.parameters.values()]
    sender = PlatformMessage.cast_from(request).envelope.sender

    return ActionModel(
        message_id=request.id,
        action_id=request.action.id,
        caller_id=sender.service_id if sender else "",
        src_ip=str(request.src_ip) if request.src_ip else "",
        dst_ip=str(request.dst_ip),
        dst_service=request.dst_service,
        session_in=str(request.session.id) if request.session else "",
        auth_in="",  # TODO
        parameters=parameters
    )


def record_response(record: ActionModel, response: Response) -> None:
    """
    Fills in the response part of an action's record.

    :param record: The record of the action.
    :type record: ActionModel

    :param response: The response to the action's request.
    :type response: Response
    """
    # This can easily happen, as the request gets assigned source IP in the platform code, after the record was made
    if not record.src_ip:
        record.src_ip = str(response.dst_ip)
    record.session_out = str(response.session.id) if response.session else ""
    record.auth_out = ""  # TODO
    record.status_origin = str(response.status.origin)
    record.status_value = str(response.status.value)
    record.status_detail = str(response.status.detail) if response.status.detail else ""
    record.response = str(response.content)
