"""
The configuration of the run's logs: the defaults, overridden by the configured ones.
"""
import logging.config

from pathlib import Path
from typing import List

from cyst.api.configuration.infrastructure.log import LogConfig, LogSource, LogType, log_defaults
from cyst.api.environment.environment import Environment


def configure_logs(env: Environment, logs: List[LogConfig]) -> None:
    """Configures Python's logging for the run's log sources."""
    # The defaults
    log_configs = {}
    for log in log_defaults:
        log_configs[log.source] = log

    # Overwrite with user configuration
    for cfg in logs:
        log_configs[cfg.source] = cfg

    default_fields = {
        "virtual_time": env.resources.clock.current_time,
        "run_id": env.infrastructure.statistics.run_id
    }

    formatters = {
        '__text': {
            'format': "Real time: [%(asctime)s], Virtual time: [%(virtual_time).2f] :: %(name)s — %(levelname)s :: %(message)s",
            'class': 'cyst.core.environment.log.CYSTFormatter',
            'defaults': default_fields
        },
        '__json': {
            'format': '{"run_id": "%(run_id)s", "log_time": "%(asctime)s", "log_level": "%(levelname)s", '
                      '"virtual_time": "%(virtual_time).2f", "component": "%(name)s", "message": "%(message)s"}',
            'class': 'cyst.core.environment.log.CYSTFormatter',
            'defaults': default_fields
        },
    }

    handlers = {}
    loggers = {}

    log_source_map = {
        LogSource.SYSTEM: 'system',
        LogSource.MESSAGING: 'messaging',
        LogSource.MODEL: 'model',
        LogSource.SERVICE: 'service'
    }

    for cfg in log_configs.values():
        if not cfg.log_console and not cfg.log_file:
            continue

        handler_console = {}
        handler_file = {}

        if cfg.log_console:
            handler_console = {
                'class': 'logging.StreamHandler',
                'formatter': '__text' if cfg.log_type == LogType.TEXT else '__json',
                'level': cfg.log_level,
                'stream': 'ext://sys.stdout'
            }

        if cfg.log_file and cfg.file_path:
            if env.infrastructure.runtime_configuration.run_id_log_suffix:
                p = Path(cfg.file_path)
                path = p.parent / Path(f"{p.stem}-{env.infrastructure.runtime_configuration.run_id}{p.suffix}")
            else:
                path = Path(cfg.file_path)

            path.parent.mkdir(parents=True, exist_ok=True)

            handler_file = {
                'class': 'logging.FileHandler',
                'formatter': '__text' if cfg.log_type == LogType.TEXT else '__json',
                'level': cfg.log_level,
                'filename': path
            }


        if handler_console or handler_file:
            handler_list = []
            if handler_console:
                id = "__console__" + log_source_map[cfg.source]
                handlers[id] = handler_console
                handler_list.append(id)
            if handler_file:
                id = "__file__" + log_source_map[cfg.source]
                handlers[id] = handler_file
                handler_list.append(id)

            loggers[log_source_map[cfg.source]] = {
                'handlers': handler_list,
                'level': cfg.log_level
            }

    log_config_dict = {
        'version': 1,
        'formatters': formatters,
        'handlers': handlers,
        'loggers': loggers
    }

    logging.config.dictConfig(log_config_dict)
