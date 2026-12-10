"""
Parametrization of a configuration: the parameters a configuration declares are filled in with the given values, or
with their defaults.
"""
from dataclasses import fields, is_dataclass
from typing import Any, Callable, Dict, Iterable

from cyst.api.configuration.configuration import ConfigItem, ConfigParametrization, ConfigParameterSingle, \
    ConfigParameterGroup, ConfigParameterGroupType, ConfigParameter, ConfigParameterValueType
from cyst.api.environment.errors import ConfigurationError


def apply_parameters(parametrization: ConfigParametrization, parameters: dict[str, Any] | None,
                     items: Iterable[ConfigItem], refs: Dict[str, Any], process: Callable[[Any], str]) -> None:
    """
    Fills in the parameter values in place of ConfigParameter instances in the configuration items.

    :param process: Processes a new configuration item, a copy made for a REF_COPY parameter.
    """
    # Check the correctness of group parameters and fill in the defaults if the parameters are missing
    parameters = _with_defaults(parametrization, parameters)

    # Parse parameters into the final form and fill out the right type of value
    parsed_parameters = _parsed(parametrization, parameters, refs, process)

    def set_config_parameters(obj):

        if isinstance(obj, ConfigParameter):
            # If it's a ConfigParameter, replace it with the value from parameters if available
            if (parameter_value := parsed_parameters.get(obj.id)) is not None:
                return parameter_value
            else:
                return obj
        elif isinstance(obj, dict):
            # Recursively handle dictionary items
            modified_dict = {key: set_config_parameters(value) for key, value in obj.items()}
            # Remove ConfigParameter instances from the dictionary
            return {k: v for k, v in modified_dict.items() if not isinstance(v, ConfigParameter)}
        elif isinstance(obj, list):
            # Recursively handle list elements
            modified_list = [set_config_parameters(item) for item in obj]
            # Remove ConfigParameter instances from the list
            return [item for item in modified_list if not isinstance(item, ConfigParameter)]
        elif is_dataclass(obj):
            # Handle dataclass objects by iterating through their fields
            for field in fields(obj):
                new_value = set_config_parameters(getattr(obj, field.name))
                if isinstance(new_value, ConfigParameter):
                    raise ConfigurationError(f"Parameter id of '{new_value.id}' is missing in parametrization "
                                             f"configuration")
                setattr(obj, field.name, set_config_parameters(getattr(obj, field.name)))
        return obj

    # Apply the set_config_parameters function to each item in the configuration
    for item in items:
        set_config_parameters(item)


def _parsed(parametrization: ConfigParametrization, parameters: dict[str, Any], refs: Dict[str, Any],
            process: Callable[[Any], str]) -> Dict[str, Any]:
    """The parameters in their final form, with the right type of value."""
    parsed_parameters = {}

    # Fill group parameters
    for parameter in parametrization.parameters:
        if isinstance(parameter, ConfigParameterGroup):
            for group_entry in parameter.options:
                if group_entry.parameter_id in parameters[parameter.parameter_id]:
                    parsed_parameters[group_entry.parameter_id] = _value(group_entry.value, parameter.value_type,
                                                                         refs, process)
        elif isinstance(parameter, ConfigParameterSingle):
            parameter_value = parameters[parameter.parameter_id]
            parsed_parameters[parameter.parameter_id] = _value(parameter_value, parameter.value_type, refs, process)

    return parsed_parameters


def _with_defaults(parametrization: ConfigParametrization, input_parameters: dict[str, Any] | None) -> dict[str, Any]:
    """The parameters with the defaults of the missing ones, the group parameters checked."""
    # Initialize parameters as an empty dictionary if it is None
    if input_parameters is None:
        input_parameters = {}

    def validate_group_entries(group_param, frontend_value):
        if group_param.group_type == ConfigParameterGroupType.ONE:
            if len(frontend_value) != 1:
                raise ConfigurationError(f"Group '{group_param.parameter_id}' must have exactly one value")
        elif group_param.group_type == ConfigParameterGroupType.ANY:
            if len(frontend_value) < 1:
                raise ConfigurationError(f"Group '{group_param.parameter_id}' must have at least one value")

    for parameter in parametrization.parameters:
        if isinstance(parameter, ConfigParameterSingle):
            if parameter.parameter_id not in input_parameters:
                input_parameters[parameter.parameter_id] = parameter.default
        elif isinstance(parameter, ConfigParameterGroup):
            if parameter.parameter_id not in input_parameters:
                input_parameters[parameter.parameter_id] = parameter.default
            validate_group_entries(parameter, input_parameters[parameter.parameter_id])
    return input_parameters


def _value(value: str, value_type: ConfigParameterValueType, refs: Dict[str, Any],
           process: Callable[[Any], str]) -> str | None:
    """The value of a configuration parameter, by its type."""
    match value_type:
        case ConfigParameterValueType.VALUE:
            return value
        case ConfigParameterValueType.REF:
            if value not in refs:
                raise ConfigurationError(f"Reference: '{value}' not found in configuration items")
            return value
        case ConfigParameterValueType.REF_COPY:
            try:
                config_item_copy = refs[value]()
                process(config_item_copy)
                return config_item_copy.ref
            except KeyError:
                raise ConfigurationError(f"Reference: '{value}' not found in configuration items")
