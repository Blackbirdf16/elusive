import hashlib
import json
import random
import string
from typing import List, Dict, Callable, Any
from Event import Event


class Registry:
    def __init__(self):
        self.events = []
        self.observers = []  # Lista de callbacks a notificar

    def add_event(self, event: Event):
        """
        Añade un evento al registro y notifica a todos los observadores.
        """
        if self.events:
            event.prev_hash = self.events[-1].hash
        event.compute_hash()
        self.events.append(event)

        # Notificar a todos los observadores
        self._notify_observers(event)

    def register_observer(self, callback: Callable[[Event], Any]):
        """
        Registra un observador que será notificado cuando se añada un nuevo evento.

        Args:
            callback: Función que recibirá el evento como parámetro
        """
        if callback not in self.observers:
            self.observers.append(callback)
            print(f"[Registry] Observador registrado: {callback.__name__}")

    def unregister_observer(self, callback: Callable[[Event], Any]):
        """
        Elimina un observador previamente registrado.
        """
        if callback in self.observers:
            self.observers.remove(callback)
            print(f"[Registry] Observador eliminado: {callback.__name__}")

    def _notify_observers(self, event: Event):
        """
        Notifica a todos los observadores sobre un nuevo evento.
        """
        for observer in self.observers:
            try:
                observer(event)
            except Exception as e:
                print(f"[Registry] Error notificando a observador {observer.__name__}: {e}")

    def verify_integrity(self) -> bool:
        """
        Verifica la integridad de la cadena de eventos.
        """
        for i in range(1, len(self.events)):
            if self.events[i].prev_hash != self.events[i - 1].hash:
                return False
        return True

    def to_list(self):
        """
        Convierte el registro a una lista de diccionarios.
        """
        return [event.to_dict() for event in self.events]

    def get_events_by_device(self, device_id: str) -> List[Event]:
        """
        Obtiene todos los eventos de un dispositivo específico.
        """
        return [event for event in self.events if event.device_id == device_id]

    def get_events_by_description(self, description: str) -> List[Event]:
        """
        Obtiene todos los eventos con una descripción específica.
        """
        return [event for event in self.events if event.description == description]

    def clear_observers(self):
        """
        Elimina todos los observadores registrados.
        """
        self.observers.clear()
        print("[Registry] Todos los observadores eliminados")




