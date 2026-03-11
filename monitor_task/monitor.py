import time
import logging
from typing import List, Tuple

from Registry import Registry
from Event import Event

from logger.loggers import get_logger, log_event


class Monitor:

    def __init__(self, log: Registry, reglas: List[Tuple[str, str, int]], frequency: int = 2):

        self.log = log
        self.reglas = reglas
        self.frequency = frequency
        self.running = False

        # Logger específico del monitor
        self.logger = get_logger(
            name="monitor",
            task="event_monitor"
        )

        log_event(
            self.logger,
            "monitor.initialized",
            {
                "rules": reglas,
                "frequency": frequency
            }
        )

    # -------------------------
    # MODO BASE
    # -------------------------

    def start(self):

        self.running = True

        log_event(
            self.logger,
            "monitor.started",
            {"frequency": self.frequency}
        )

        while self.running:
            self.verificar_reglas()
            time.sleep(self.frequency)

    def stop(self):

        self.running = False

        log_event(
            self.logger,
            "monitor.stopped"
        )

    # -------------------------
    # VERIFICACIÓN DE REGLAS
    # -------------------------

    def verificar_reglas(self):

        eventos = sorted(self.log.events, key=lambda e: e.timestamp)

        for evento1, evento2, tiempo_max in self.reglas:

            for i, e1 in enumerate(eventos):

                if e1.event_type != evento1:
                    continue

                encontrado = False

                for j in range(i + 1, len(eventos)):

                    e2 = eventos[j]

                    if e2.event_type == evento2:

                        diferencia = e2.timestamp - e1.timestamp

                        if diferencia <= tiempo_max:

                            log_event(
                                self.logger,
                                "rule.satisfied",
                                {
                                    "rule": f"{evento1}->{evento2}",
                                    "device": e1.device_id,
                                    "time_diff": diferencia
                                },
                                logging.DEBUG
                            )

                            encontrado = True

                        else:

                            log_event(
                                self.logger,
                                "rule.violation.timeout",
                                {
                                    "rule": f"{evento1}->{evento2}",
                                    "device": e1.device_id,
                                    "event1_time": e1.timestamp,
                                    "event2_time": e2.timestamp,
                                    "time_diff": diferencia,
                                    "max_allowed": tiempo_max
                                },
                                logging.WARNING
                            )

                        break

                if not encontrado:

                    log_event(
                        self.logger,
                        "rule.violation.missing_event",
                        {
                            "rule": f"{evento1}->{evento2}",
                            "device": e1.device_id,
                            "event1_time": e1.timestamp,
                            "max_wait": tiempo_max
                        },
                        logging.WARNING
                    )

    # -------------------------
    # MODO TIEMPO REAL
    # -------------------------

    def start_real_time(self):

        log_event(
            self.logger,
            "monitor.realtime.started"
        )

        self.log.register_observer(self.on_new_event)

    def stop_real_time(self):

        self.log.unregister_observer(self.on_new_event)

        log_event(
            self.logger,
            "monitor.realtime.stopped"
        )

    def on_new_event(self, event: Event):

        log_event(
            self.logger,
            "event.received",
            {
                "device": event.device_id,
                "event_type": event.event_type,
                "timestamp": event.timestamp
            },
            logging.INFO
        )

        self.verificar_reglas()