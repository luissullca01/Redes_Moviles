import subprocess
import sys
from pathlib import Path
from datetime import datetime

BASE = Path(__file__).resolve().parent
SERVIDOR = BASE / "doh_local.py"

VERDE = "\033[92m"
CIAN = "\033[96m"
AMARILLO = "\033[93m"
RESET = "\033[0m"

print(f"{CIAN}========================================{RESET}", flush=True)
print(f"{CIAN}         SERVIDOR DoH LOCAL{RESET}", flush=True)
print(f"{CIAN}========================================{RESET}", flush=True)

print("Direccion IP : 192.168.50.10")
print("Puerto HTTPS : 443")
print("Protocolo    : DNS over HTTPS")
print(f"Estado       : {AMARILLO}INICIANDO{RESET}", flush=True)
print("----------------------------------------", flush=True)

contador = 0

proceso = subprocess.Popen(
    [sys.executable, "-u", str(SERVIDOR)],
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    text=True,
    bufsize=1
)

try:
    for linea in proceso.stdout:
        linea = linea.strip()

        if linea.startswith("Esperando consultas"):
            print(f"Estado       : {VERDE}ACTIVO{RESET}", flush=True)
            print("----------------------------------------", flush=True)
            print("CONSULTAS RECIBIDAS:", flush=True)

        elif (
            linea.startswith("CONSULTA LEGITIMA:")
            or linea.startswith("DATOS RECIBIDOS:")
        ):
            contador += 1
            hora = datetime.now().strftime("%H:%M:%S")

            print(
                f"{VERDE}[{hora}] Consulta DoH "
                f"#{contador:02d} recibida{RESET}",
                flush=True
            )

        elif (
            "Error" in linea
            or "Traceback" in linea
            or "OSError" in linea
        ):
            print(linea, flush=True)

    codigo = proceso.wait()
    if codigo != 0:
        print(f"Servidor finalizado con codigo {codigo}")

except KeyboardInterrupt:
    print(f"\n{AMARILLO}DETENIENDO SERVIDOR...{RESET}")

finally:
    if proceso.poll() is None:
        proceso.terminate()
        try:
            proceso.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proceso.kill()
            proceso.wait()

    print("Servidor detenido.", flush=True)
