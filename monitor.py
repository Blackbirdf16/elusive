class Monitor:
    def __init__(self, log, rules, frequency=1):
        # Registro de eventos a monitorizar
        self.log = log
        # Reglas temporales a comprobar
        self.rules = rules
        # Frecuencia de comprobación
        self.frequency = frequency

    def get_sorted_events(self):
        # Ordenar los eventos por timestamp
        return sorted(self.log.events, key=lambda event: event.timestamp)

    def verify_rules(self):
        # Verificar cada regla sobre los eventos ordenados
        events = self.get_sorted_events()

        for rule in self.rules:
            event1, event2, max_time = rule

            for i in range(len(events)):
                if events[i].event_type == event1:
                    found = False

                    for j in range(i + 1, len(events)):
                        if events[j].event_type == event2:
                            time_diff = events[j].timestamp - events[i].timestamp

                            if time_diff <= max_time:
                                found = True
                            else:
                                print(
                                    f"Violation of rule ({event1}, {event2}, {max_time}): "
                                    f"{event1} at t={events[i].timestamp} from device {events[i].device_id}, "
                                    f"but {event2} arrived too late at t={events[j].timestamp} "
                                    f"from device {events[j].device_id}"
                                )
                                found = True
                            break

                    if not found:
                        print(
                            f"Violation of rule ({event1}, {event2}, {max_time}): "
                            f"{event1} at t={events[i].timestamp} from device {events[i].device_id}, "
                            f"but no following {event2} was found in time"
                        )

    def start(self):
        # Iniciar la verificación batch
        self.verify_rules()

    def process_event(self, event):
        # Mostrar la llegada de un nuevo evento
        print(f"New event received: {event.event_type} at t={event.timestamp}")

    def start_realtime(self):
        # Registrar el monitor como observador
        self.log.register_observer(self.process_event)

    def stop_realtime(self):
        # Eliminar el monitor de los observadores
        self.log.unregister_observer(self.process_event)