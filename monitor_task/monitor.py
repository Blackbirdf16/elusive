import time
from typing import List, Tuple
from Registry import Registry
from Event import Event


class Monitor:
    def __init__(self, log: Registry, reglas: List[Tuple[str, str, int]], frequency: int = 2):
        """
        log: registro de eventos
        reglas: lista de reglas (evento1, evento2, tiempo_max)
        frequency: tiempo entre consultas
        """
        self.log = log
        self.reglas = reglas
        self.frequency = frequency
        self.running = False

    # -------------------------
    # MODO BASE (análisis periódico)
    # -------------------------

    def start(self):
        self.running = True
        print("[Monitor] Iniciado")

        while self.running:
            self.verificar_reglas()
            time.sleep(self.frequency)

    def stop(self):
        self.running = False
        print("[Monitor] Detenido")

    # -------------------------
    # VERIFICACIÓN DE REGLAS
    # -------------------------

    def verificar_reglas(self):

        # ordenar eventos por timestamp
        eventos = sorted(self.log.events, key=lambda e: e.timestamp)

        for evento1, evento2, tiempo_max in self.reglas:

            # recorrer eventos buscando evento1
            for i, e1 in enumerate(eventos):

                if e1.event_type != evento1:
                    continue

                encontrado = False

                for j in range(i + 1, len(eventos)):
                    e2 = eventos[j]

                    if e2.event_type == evento2:

                        diferencia = e2.timestamp - e1.timestamp

                        if diferencia <= tiempo_max:
                            encontrado = True
                        else:
                            print("[!] Violación de regla:")
                            print(
                                f"{evento1} -> {evento2} excede tiempo máximo "
                                f"({diferencia} > {tiempo_max})"
                            )
                        break

                if not encontrado:
                    print("[!] Violación de regla:")
                    print(
                        f"Evento {evento1} en t={e1.timestamp} "
                        f"no tiene {evento2} dentro de {tiempo_max}"
                    )

    # -------------------------
    # MODO TIEMPO REAL
    # -------------------------

    def start_real_time(self):
        """
        Se registra como observador del Registry
        """
        print("[Monitor] Monitorización en tiempo real activada")
        self.log.register_observer(self.on_new_event)

    def stop_real_time(self):
        self.log.unregister_observer(self.on_new_event)
        print("[Monitor] Monitorización en tiempo real detenida")

    def on_new_event(self, event: Event):
        """
        Callback que recibe nuevos eventos del Registry
        """
        print(f"[Monitor] Nuevo evento recibido: {event.event_type}")
        self.verificar_reglas()