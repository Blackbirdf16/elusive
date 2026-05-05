import time

from Event import Event
from Registry import Registry
from Monitor import Monitor


class SimuladorApp:

    def __init__(self):

        self.log = Registry()

        # Reglas del monitor
        self.reglas = [
            ("LOGIN", "LOGOUT", 500),
            ("CONNECT", "DISCONNECT", 300)
        ]

        self.monitor = Monitor(self.log, self.reglas)

    def crear_evento(self, device, tipo, timestamp=None):

        event = Event(device, tipo)

        if timestamp is not None:
            event.timestamp = timestamp

        self.log.add_event(event)

        print(f"[APP] Evento generado: {tipo} - {device} - t={event.timestamp}")

    def escenario_correcto(self):
        """
        Regla cumplida
        LOGIN -> LOGOUT dentro del tiempo
        """

        print("\n========== ESCENARIO CORRECTO ==========")

        self.crear_evento("device1", "LOGIN", 1000)
        self.crear_evento("device1", "LOGOUT", 1200)

        time.sleep(1)

    def escenario_timeout(self):
        """
        LOGOUT llega demasiado tarde
        """

        print("\n========== ESCENARIO TIMEOUT ==========")

        self.crear_evento("device2", "LOGIN", 2000)
        self.crear_evento("device2", "LOGOUT", 3000)

        time.sleep(1)

    def escenario_evento_faltante(self):
        """
        LOGIN sin LOGOUT posterior
        """

        print("\n========== ESCENARIO EVENTO FALTANTE ==========")

        self.crear_evento("device3", "LOGIN", 4000)
        self.crear_evento("device3", "DATA", 4600)

        time.sleep(1)

    def escenario_secuencia_incorrecta(self):
        """
        Evento incorrecto entre medio
        """

        print("\n========== ESCENARIO SECUENCIA INCORRECTA ==========")

        self.crear_evento("device4", "CONNECT", 5000)
        self.crear_evento("device4", "DATA", 5050)
        self.crear_evento("device4", "DISCONNECT", 5400)

        time.sleep(1)

    def run_tests(self):

        print("\n========== EJECUTANDO ESCENARIOS ==========")

        self.monitor.start_real_time()

        self.escenario_correcto()
        self.escenario_timeout()
        self.escenario_evento_faltante()
        self.escenario_secuencia_incorrecta()


if __name__ == "__main__":
    app = SimuladorApp()
    app.run_tests()