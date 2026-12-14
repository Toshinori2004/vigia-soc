# SPDX-License-Identifier: Apache-2.0
"""Acciones de contención manual.

Se aíslan aquí (fuera del servidor HTTP) para poder probarlas de forma
automática sin levantar un socket. El servidor solo las invoca después de
que el operador eligió y confirmó la acción: VIGÍA-SOC no actúa por su cuenta.
"""
import os
import subprocess

# PIDs del sistema que nunca se finalizan (0-4 en Windows: System Idle, System,
# etc.; 1 = init en Linux). El propio proceso del servidor también se protege.
PROTECTED_PIDS = {0, 1, 2, 3, 4}


def terminate_pid(pid):
    """Finaliza un proceso por PID. Devuelve (ok: bool, mensaje: str).

    No implementa política de confirmación: quien llama debe confirmar con el
    operador antes de invocarla. Protege los PID del sistema y el propio proceso.
    """
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False, 'PID inválido.'
    if pid in PROTECTED_PIDS or pid == os.getpid():
        return False, 'Proceso protegido del sistema; no se finaliza.'
    if os.name == 'nt':
        try:
            result = subprocess.run(['taskkill', '/PID', str(pid), '/F'],
                                    capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired) as ex:
            return False, str(ex)
        ok = result.returncode == 0
        message = (result.stdout or result.stderr or '').strip()
        if not message:
            message = 'Proceso finalizado.' if ok else 'No se pudo finalizar (¿requiere administrador?).'
        return ok, message
    # POSIX: señal nativa, sin depender del binario externo 'kill'.
    import signal
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        return False, 'El proceso ya no existe.'
    except PermissionError:
        return False, 'Sin permiso para finalizar el proceso.'
    except OSError as ex:
        return False, str(ex)
    return True, 'Proceso finalizado.'
