from Event import Event
from Registry import Registry
from monitor import Monitor


def main():
    # Crear el registro y la regla a comprobar
    log = Registry()
    rules = [("LOGIN", "LOGOUT", 1000)]

    # Crear el monitor en modo batch
    monitor = Monitor(log, rules)

    # Añadir eventos de prueba
    e1 = Event("device_1", "LOGIN")
    e1.timestamp = 1000
    log.add_event(e1)

    e2 = Event("device_1", "LOGOUT")
    e2.timestamp = 1500
    log.add_event(e2)

    e3 = Event("device_2", "LOGIN")
    e3.timestamp = 3000
    log.add_event(e3)

    e4 = Event("device_2", "LOGOUT")
    e4.timestamp = 4505
    log.add_event(e4)

    # Ejecutar la comprobación batch
    monitor.start()

    print("\n--- Real-time monitoring ---")

    # Crear un segundo registro para la prueba en tiempo real
    realtime_log = Registry()
    realtime_monitor = Monitor(realtime_log, rules)

    # Activar la monitorización en tiempo real
    realtime_monitor.start_realtime()
    realtime_monitor.start()

    # Añadir eventos en tiempo real
    r1 = Event("device_3", "LOGIN")
    r1.timestamp = 5000
    realtime_log.add_event(r1)

    r2 = Event("device_3", "LOGOUT")
    r2.timestamp = 5800
    realtime_log.add_event(r2)

    # Detener la monitorización en tiempo real
    realtime_monitor.stop_realtime()