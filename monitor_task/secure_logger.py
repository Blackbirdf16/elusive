import logging
import json
import functools
import uuid
import time
from datetime import datetime
from contextvars import ContextVar

# Para llevar la trazabilidad y agrupar los logs que pertenecen al mismo flujo de ejecucion
correlation_id: ContextVar[str] = ContextVar("correlation_id", default=None)

def generate_correlation_id():
    cid = str(uuid.uuid4())
    correlation_id.set(cid)
    return cid

def get_correlation_id():
    return correlation_id.get()


# Formateador en JSON
class JSONFormatter(logging.Formatter):
    def format(self, record):
        log_record = {
            "timestamp": datetime.utcnow().isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno,
            "correlation_id": get_correlation_id()
        }

        if record.exc_info:
            log_record["exception"] = self.formatException(record.exc_info)

        return json.dumps(log_record)


# Clase registro seguro
class SecureLogger:
    SENSITIVE_KEYS = {"password", "token", "secret", "authorization"}

    def __init__(self, name, log_file, level=logging.INFO):
        self.logger = logging.getLogger(name)
        self.logger.setLevel(level)

        formatter = JSONFormatter()

        file_handler = logging.FileHandler(log_file, mode='a')
        file_handler.setFormatter(formatter)

        stream_handler = logging.StreamHandler()
        stream_handler.setFormatter(formatter)

        self.logger.addHandler(file_handler)
        self.logger.addHandler(stream_handler)

    # Se filtran cadenas sensible para no mostrar valores criticos en los logs
    def sanitize(self, data):
        if isinstance(data, dict):
            return {
                k: ("***REDACTED***" if k.lower() in self.SENSITIVE_KEYS else v)
                for k, v in data.items()
            }
        return data

    def info(self, message, extra_data=None):
        if extra_data:
            extra_data = self.sanitize(extra_data)
            message = f"{message} | data={extra_data}"
        self.logger.info(message)

    def warning(self, message, extra_data=None):
        if extra_data:
            extra_data = self.sanitize(extra_data)
            message = f"{message} | data={extra_data}"
        self.logger.warning(message)

    def error(self, message, extra_data=None):
        if extra_data:
            extra_data = self.sanitize(extra_data)
            message = f"{message} | data={extra_data}"
        self.logger.error(message)


# Decorador de trazas
def trace(logger: SecureLogger):
    def decorator(func):
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            if not get_correlation_id():
                generate_correlation_id()

            start_time = time.time()

            logger.info(
                f"Entrando en la funcion {func.__name__}",
                {"args": args, "kwargs": kwargs}
            )

            try:
                result = func(*args, **kwargs)
                duration = time.time() - start_time

                logger.info(
                    f"Saliendo de la funcion {func.__name__}",
                    {"result": result, "duration_ms": round(duration * 1000, 2)}
                )

                return result

            except Exception as e:
                logger.error(
                    f"Exception in {func.__name__}",
                    {"error": str(e)}
                )
                raise

        return wrapper
    return decorator
