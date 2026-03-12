import time
from typing import List, Tuple, Dict

from Registry import Registry
from Event import Event

from secure_logger import SecureLogger, trace, generate_correlation_id


class Monitor:

    def __init__(self, log: Registry, reglas: List[Tuple[str, str, int]], frequency: int = 5):

        self.log = log
        self.reglas = reglas
        self.frequency = frequency
        self.running = False

        # Logger funcional del monitor
        self.logger = SecureLogger("monitor_logger", "monitor.log")

        # Logger de seguridad (violaciones)
        self.security_logger = SecureLogger("monitor_security", "monitor_security.log")

        # Logger de trazas
        self.trace_logger = SecureLogger("monitor_trace", "monitor_trace.log")

        # Eventos pendientes por regla
        self.pending: Dict[Tuple[str, str, int], List[Event]] = {
            regla: [] for regla in reglas
        }

        generate_correlation_id()

        self.logger.info(
            "Monitor inicializado",
            {
                "rules": reglas,
                "frequency": frequency
            }
        )

    # -------------------------
    # MODO BASE
    # -------------------------

    @trace(logger=SecureLogger("monitor_trace", "monitor_trace.log"))
    def start(self):

        self.running = True

        self.logger.info(
            "Monitor iniciado",
            {"frequency": self.frequency}
        )

        while self.running:
            self.check_timeouts()
            time.sleep(self.frequency)

    def stop(self):

        self.running = False

        self.logger.info("Monitor detenido")

    # -------------------------
    # COMPROBACIÓN DE TIMEOUTS
    # -------------------------

    def check_timeouts(self):

        if not self.log.events:
            return

        # tiempo actual (último evento del log)
        now = max(e.timestamp for e in self.log.events)

        for regla in self.reglas:

            evento1, evento2, tiempo_max = regla

            pendientes = self.pending[regla]

            for e1 in pendientes[:]:

                if now - e1.timestamp > tiempo_max:

                    self.security_logger.warning(
                        "Violacion de regla: evento esperado no encontrado",
                        {
                            "rule": f"{evento1}->{evento2}",
                            "device": e1.device_id,
                            "event1_time": e1.timestamp,
                            "max_wait": tiempo_max
                        }
                    )

                    pendientes.remove(e1)

    # -------------------------
    # MODO TIEMPO REAL
    # -------------------------

    def start_real_time(self):

        self.logger.info("Monitorizacion en tiempo real activada")

        self.log.register_observer(self.on_new_event)

    def stop_real_time(self):

        self.log.unregister_observer(self.on_new_event)

        self.logger.info("Monitorizacion en tiempo real detenida")

    # -------------------------
    # CALLBACK DE EVENTOS
    # -------------------------

    @trace(logger=SecureLogger("monitor_trace", "monitor_trace.log"))
    def on_new_event(self, event: Event):

        self.logger.info(
            "Evento recibido",
            {
                "device": event.device_id,
                "event_type": event.event_type,
                "timestamp": event.timestamp
            }
        )

        for regla in self.reglas:

            evento1, evento2, tiempo_max = regla
            pendientes = self.pending[regla]

            # -------------------------
            # Si llega evento A
            # -------------------------
            if event.event_type == evento1:

                pendientes.append(event)

                self.logger.info(
                    "Evento inicial registrado",
                    {
                        "rule": f"{evento1}->{evento2}",
                        "device": event.device_id,
                        "event_time": event.timestamp
                    }
                )

            # -------------------------
            # Si llega evento B
            # -------------------------
            elif event.event_type == evento2:

                for e1 in pendientes[:]:

                    diferencia = event.timestamp - e1.timestamp

                    if diferencia <= tiempo_max:

                        self.logger.info(
                            "Regla cumplida",
                            {
                                "rule": f"{evento1}->{evento2}",
                                "device": e1.device_id,
                                "event1_time": e1.timestamp,
                                "event2_time": event.timestamp,
                                "time_diff": diferencia
                            }
                        )

                        pendientes.remove(e1)

                    else:

                        self.security_logger.warning(
                            "Violacion de regla: timeout excedido",
                            {
                                "rule": f"{evento1}->{evento2}",
                                "device": e1.device_id,
                                "event1_time": e1.timestamp,
                                "event2_time": event.timestamp,
                                "time_diff": diferencia,
                                "max_allowed": tiempo_max
                            }
                        )

                        pendientes.remove(e1)

        # comprobar si hay timeouts pendientes
        self.check_timeouts()