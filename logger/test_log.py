from logger.loggers import get_logger, logged, log_event

app_logger = get_logger(
    name="app",
    task="business_logic",
    log_dir="logs"
)

# ============================
# Logger de autenticación
# ============================

auth_logger = get_logger(
    name="auth",
    task="authentication",
    log_dir="logs"
)

@logged(app_logger, log_args=True)
def suma(a, b):
    return a + b

@logged(app_logger)
def divide(a, b):
    return a / b

@logged(auth_logger)  # <-- decorador aplicado aquí
def login(username: str, password: str) -> bool:
    """
    Simulación de inicio de sesión.
    El decorador traza la llamada.
    El logger redacciona la password.
    """

    log_event(
        auth_logger,
        "auth.login.attempt",
        fields={
            "username": username,
            "password": password  # será <REDACTED>
        }
    )

    if username == "jesus" and password == "1234":
        log_event(
            auth_logger,
            "auth.login.success",
            fields={"username": username}
        )
        return True
    else:
        log_event(
            auth_logger,
            "auth.login.failed",
            fields={"username": username}
        )
        return False

if __name__ == "__main__":

    log_event(app_logger, "application.start")

    print("Resultado suma:", suma(3, 5))

    print("Login correcto:")
    login("jesus", "1234")

    print("Login incorrecto:")
    login("jesus", "password_super_secreta")
