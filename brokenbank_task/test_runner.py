import random
import threading
import time

from logger.loggers import get_logger, logged
from brokenbank_task.brokenbank import BrokenBank

# Loggers del runner (opcional, útil para ver qué hilo hace qué)
runner_logger = get_logger(name="runner", task="test_runner", log_dir="logs")

@logged(runner_logger, log_args=False)
def cliente_aleatorio(bank: BrokenBank, nombre: str):
    """Simula un usuario haciendo operaciones aleatorias"""
    usuarios = ["alice", "bob", "charlie", "mallory", "eve"]  # eve no existe!

    for _ in range(5):
        time.sleep(random.uniform(0.1, 0.5))

        op = random.choice(["transfer", "saldo", "transfer", "transfer"])

        if op == "transfer":
            from_user = nombre
            to_user = random.choice(usuarios)
            amount = random.randint(10, 1000)

            success, result = bank.transfer(from_user, to_user, amount)
            if not success:
                print(f"✗ {nombre}: Transferencia falló: {result}")
            else:
                print(f"✓ {nombre}: Transferencia OK (ID: {result})")
        else:
            user = random.choice(usuarios)
            saldo = bank.get_saldo(user)
            print(f"ℹ {nombre}: saldo de {user} = ${saldo}")

if __name__ == "__main__":
    print("="*50)
    print("🏦 BROKENBANK - Simulador Bancario (con logging)")
    print("="*50)

    # Loggers del banco (dos ficheros .log separados)
    bank_logger = get_logger(name="bank", task="brokenbank_core", log_dir="logs")
    audit_logger = get_logger(name="audit", task="brokenbank_audit", log_dir="logs")

    bank = BrokenBank(bank_logger=bank_logger, audit_logger=audit_logger, log_dir="logs")

    print("\n" + "="*50)
    print("ESTADO INICIAL:")
    for user, saldo in bank.saldos.items():
        print(f"  {user}: ${saldo}")

    total = sum(bank.saldos.values())
    print(f"\n💰 Dinero total en el sistema: ${total}")

    print("\n" + "="*50)
    print("INICIO SIMULACIÓN:")

    clientes = []
    for nombre in ["alice", "bob", "charlie"]:
        t = threading.Thread(target=cliente_aleatorio, args=(bank, nombre), daemon=True)
        clientes.append(t)
        t.start()

    for t in clientes:
        t.join()

    print("\n" + "="*50)
    print("ESTADO FINAL:")
    for user, saldo in bank.saldos.items():
        print(f"  {user}: ${saldo}")

    total = sum(bank.saldos.values())
    print(f"\n💰 Dinero total en el sistema: ${total}")
    print("="*50)
