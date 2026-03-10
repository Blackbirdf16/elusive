import time
import random
from Event import Event
from Registry import Registry
from Monitor import Monitor


class SimuladorApp:

    def __init__(self):

        self.log = Registry()

        # reglas
        self.reglas = [
            ("LOGIN", "LOGOUT", 500),
            ("CONNECT", "DISCONNECT", 300)
        ]

        self.monitor = Monitor(self.log, self.reglas)

    def generar_evento(self):

        dispositivos = ["device1", "device2", "device3"]

        tipos = [
            "LOGIN",
            "LOGOUT",
            "CONNECT",
            "DISCONNECT",
            "DATA"
        ]

        device = random.choice(dispositivos)
        tipo = random.choice(tipos)

        event = Event(device, tipo)

        self.log.add_event(event)

        print(f"[APP] Evento generado: {tipo} - {device}")

    def run(self):

        # activar monitor en tiempo real
        self.monitor.start_real_time()

        for _ in range(15):

            self.generar_evento()

            time.sleep(random.uniform(0.5, 1.5))


if __name__ == "__main__":

    app = SimuladorApp()

    app.run()