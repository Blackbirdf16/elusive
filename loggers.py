import json
import logging
import os
import re
import time
import functools
from logging.handlers import RotatingFileHandler
from typing import Any, Dict, Optional

# =====================================================
# Redacción básica de secretos
# =====================================================

_REDACT_RX = re.compile(r"(?i)\b(password|passwd|pwd|token|secret|api_key|apikey)\b")

def _redact(obj: Any) -> Any:
    if isinstance(obj, dict):
        clean = {}
        for k, v in obj.items():
            if _REDACT_RX.search(str(k)):
                clean[k] = "<REDACTED>"
            else:
                clean[k] = _redact(v)
        return clean
    if isinstance(obj, list):
        return [_redact(x) for x in obj]
    return obj


# =====================================================
# Formatter JSON (una línea por evento)
# =====================================================

class JsonLineFormatter(logging.Formatter):
    def __init__(self, task: str) -> None:
        super().__init__()
        self.task = task

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname,
            "logger": record.name,
            "task": self.task,
            "message": record.getMessage(),
        }

        # Campos extra estructurados
        fields = getattr(record, "fields", None)
        if isinstance(fields, dict):
            payload["fields"] = _redact(fields)

        # Si hay excepción
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)

        return json.dumps(payload, ensure_ascii=False)


# =====================================================
# Factory de logger
# =====================================================

def get_logger(
    name: str,
    task: str,
    log_dir: str = "logs",
    level: int = logging.INFO,
    max_bytes: int = 2_000_000,
    backup_count: int = 5,
    console: bool = True,
) -> logging.Logger:

    logger = logging.getLogger(name)
    logger.setLevel(level)
    logger.propagate = False

    # Evitar duplicar handlers si ya está configurado
    if getattr(logger, "_configured", False):
        return logger

    os.makedirs(log_dir, exist_ok=True)
    log_path = os.path.join(log_dir, f"{name}.log")

    formatter = JsonLineFormatter(task)

    # Handler con rotación por tamaño
    file_handler = RotatingFileHandler(
        log_path,
        maxBytes=max_bytes,
        backupCount=backup_count,
        encoding="utf-8"
    )
    file_handler.setFormatter(formatter)
    file_handler.setLevel(level)
    logger.addHandler(file_handler)

    # Consola opcional
    if console:
        stream_handler = logging.StreamHandler()
        stream_handler.setFormatter(formatter)
        stream_handler.setLevel(level)
        logger.addHandler(stream_handler)

    setattr(logger, "_configured", True)

    return logger


# =====================================================
# Log estructurado manual
# =====================================================

def log_event(
    logger: logging.Logger,
    message: str,
    fields: Optional[Dict[str, Any]] = None,
    level: int = logging.INFO
) -> None:
    logger.log(level, message, extra={"fields": fields or {}})


# =====================================================
# Decorador para trazado automático
# =====================================================

def logged(
    logger: logging.Logger,
    level: int = logging.INFO,
    log_args: bool = False
):
    """
    Decorador para trazar llamadas a funciones.
    """

    def decorator(func):
        @functools.wraps(func)
        def wrapper(*args, **kwargs):

            start_time = time.time()

            start_fields = {
                "function": func.__name__
            }

            if log_args:
                start_fields["args"] = str(args)
                start_fields["kwargs"] = str(kwargs)

            logger.log(level, "function.start", extra={"fields": start_fields})

            try:
                result = func(*args, **kwargs)

                duration = round((time.time() - start_time) * 1000, 2)

                logger.log(
                    level,
                    "function.end",
                    extra={
                        "fields": {
                            "function": func.__name__,
                            "duration_ms": duration
                        }
                    }
                )

                return result

            except Exception:
                logger.exception(
                    "function.error",
                    extra={"fields": {"function": func.__name__}}
                )
                raise

        return wrapper

    return decorator
