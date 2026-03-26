import random
import time
import uuid
from datetime import datetime
from typing import Optional, Tuple, Any, Dict

from logger.loggers import get_logger, logged, log_event #loggers.py

class BrokenBank:
    def __init__(
        self,
        bank_logger=None,
        audit_logger=None,
        log_dir: str = "logs",
    ):
        self.saldos = {
            "alice": 1000.0,
            "bob": 500.0,
            "charlie": 250.0,
            "mallory": 100.0
        }
        self.transaction_log = []

        # Loggers (dos ficheros distintos)
        self.bank_logger = bank_logger or get_logger(
            name="bank",
            task="brokenbank_core",
            log_dir=log_dir
        )
        self.audit_logger = audit_logger or get_logger(
            name="audit",
            task="brokenbank_audit",
            log_dir=log_dir
        )

    # Decorador: traza inicio/fin/error con duración (sin args para no ensuciar)
    @logged(logger=get_logger(name="bank", task="brokenbank_core", log_dir="logs"))
    def transfer(self, from_user: str, to_user: str, amount: float) -> Tuple[bool, str]:
        """
        Transferencia con fallos ocultos, pero con logging orientado a debugging.
        Devuelve (success, result) donde result es tx_id o motivo de error.
        """
        request_id = str(uuid.uuid4())[:8]
        tx_id = str(uuid.uuid4())[:8]

        # Evento de inicio (audit + core)
        log_event(
            self.audit_logger,
            "transfer.attempt",
            fields={
                "request_id": request_id,
                "tx_id": tx_id,
                "from_user": from_user,
                "to_user": to_user,
                "amount": amount,
            },
        )
        log_event(
            self.bank_logger,
            "transfer.start",
            fields={
                "request_id": request_id,
                "tx_id": tx_id,
                "from_user": from_user,
                "to_user": to_user,
                "amount": amount,
            },
        )

        # --- FALLO 1: Validación inconsistente ---
        if amount <= 0:
            log_event(
                self.bank_logger,
                "transfer.validation.error",
                fields={
                    "request_id": request_id,
                    "tx_id": tx_id,
                    "reason": "amount_non_positive",
                    "amount": amount,
                },
                level=40,  # ERROR
            )
            return False, "Cantidad debe ser positiva"

        # --- FALLO 2: Race condition simulada ---
        if random.randint(1, 3) == 1:
            log_event(
                self.bank_logger,
                "transfer.race_condition.warning",
                fields={
                    "request_id": request_id,
                    "tx_id": tx_id,
                    "from_user": from_user,
                    "observed_saldo": self.saldos.get(from_user, 0),
                },
                level=30,  # WARNING
            )

        # --- FALLO 3: Usuarios inexistentes ---
        if from_user not in self.saldos:
            log_event(
                self.bank_logger,
                "transfer.user_not_found",
                fields={
                    "request_id": request_id,
                    "tx_id": tx_id,
                    "which": "from_user",
                    "from_user": from_user,
                },
                level=40,
            )
            return False, "Usuario origen no encontrado"

        if to_user not in self.saldos:
            log_event(
                self.bank_logger,
                "transfer.user_not_found",
                fields={
                    "request_id": request_id,
                    "tx_id": tx_id,
                    "which": "to_user",
                    "to_user": to_user,
                },
                level=40,
            )
            return False, "Usuario destino no encontrado"

        # Captura de saldos antes
        old_from = self.saldos[from_user]
        old_to = self.saldos[to_user]

        # --- FALLO 4: Saldo insuficiente (con warning) ---
        if old_from < amount:
            log_event(
                self.bank_logger,
                "transfer.insufficient_funds",
                fields={
                    "request_id": request_id,
                    "tx_id": tx_id,
                    "from_user": from_user,
                    "saldo": old_from,
                    "needed": amount,
                },
                level=30,
            )
            return False, "Saldo insuficiente"

        # --- FALLO 5: Timeout/latencia aleatoria ---
        if amount > 500 and random.random() < 0.3:
            delay = random.uniform(2, 3)
            log_event(
                self.bank_logger,
                "transfer.latency.warning",
                fields={
                    "request_id": request_id,
                    "tx_id": tx_id,
                    "amount": amount,
                    "delay_seconds": round(delay, 2),
                },
                level=30,
            )
            time.sleep(delay)

        # Realizar transferencia
        self.saldos[from_user] -= amount
        self.saldos[to_user] += amount

        # Registro transacción (igual que tu base, pero más completa)
        transaction = {
            "id": tx_id,
            "request_id": request_id,
            "from": from_user,
            "to": to_user,
            "amount": amount,
            "timestamp": datetime.now().isoformat(),
            "saldos_before": {from_user: old_from, to_user: old_to},
            "saldos_after": {from_user: self.saldos[from_user], to_user: self.saldos[to_user]},
        }
        self.transaction_log.append(transaction)

        log_event(
            self.audit_logger,
            "transfer.completed",
            fields={
                "request_id": request_id,
                "tx_id": tx_id,
                "from_user": from_user,
                "to_user": to_user,
                "amount": amount,
                "from_before": old_from,
                "to_before": old_to,
                "from_after": self.saldos[from_user],
                "to_after": self.saldos[to_user],
            },
        )
        log_event(
            self.bank_logger,
            "transfer.end",
            fields={
                "request_id": request_id,
                "tx_id": tx_id,
                "status": "ok",
            },
        )
        return True, tx_id

    @logged(logger=get_logger(name="bank", task="brokenbank_core", log_dir="logs"))
    def get_saldo(self, user: str) -> float:
        request_id = str(uuid.uuid4())[:8]

        # Entrada
        log_event(
            self.bank_logger,
            "saldo.read.start",
            fields={"request_id": request_id, "user": user},
        )

        # --- FALLO 7: Cache inconsistente ---
        if user == "mallory" and random.random() < 0.2:
            cached_saldo = 100.0
            actual = self.saldos.get(user)
            log_event(
                self.bank_logger,
                "saldo.cache_stale.warning",
                fields={
                    "request_id": request_id,
                    "user": user,
                    "cached_saldo": cached_saldo,
                    "actual_saldo": actual,
                },
                level=30,
            )
            return cached_saldo

        saldo = self.saldos.get(user, 0)

        # Salida
        log_event(
            self.bank_logger,
            "saldo.read.end",
            fields={"request_id": request_id, "user": user, "saldo": saldo},
        )
        return saldo
