import subprocess
import sys
import tempfile
from pathlib import Path

import joblib
import pandas as pd
from sklearn.metrics import (
    confusion_matrix,
    accuracy_score,
    precision_score,
    recall_score,
    f1_score
)

base = Path.home() / "DoH-Lab"

pruebas = [
    (
        base / "dataset/legitimo/legitimo_google_sesion_05.pcap",
        "legitimo_05", 0
    ),
    (
        base / "dataset/simulado/tunel_simulado_google_02.pcap",
        "simulado_02", 1
    )
]

datos = []

with tempfile.TemporaryDirectory() as temporal:
    for pcap, sesion, etiqueta in pruebas:
        salida = Path(temporal) / f"{sesion}.csv"

        subprocess.run([
            sys.executable,
            str(base / "modelo/extraer_ventanas.py"),
            str(pcap),
            "--sesion", sesion,
            "--etiqueta", str(etiqueta),
            "--salida", str(salida)
        ], check=True)

        datos.append(pd.read_csv(salida))

df = pd.concat(datos, ignore_index=True)

resultados = []

for n in [5, 10]:
    paquete = joblib.load(
        base / f"modelo/detector_{n}_paquetes.pkl"
    )

    muestra = df[df["ventana"] == n]
    y_real = muestra["etiqueta"]
    y_pred = paquete["modelo"].predict(
        muestra[paquete["caracteristicas"]]
    )

    matriz = confusion_matrix(y_real, y_pred, labels=[0, 1])

    print(f"\n=== EVALUACION DE {n} PAQUETES ===")
    print("Matriz de confusion:")
    print(matriz)

    resultado = {
        "ventana": n,
        "registros": len(muestra),
        "exactitud": accuracy_score(y_real, y_pred),
        "precision": precision_score(y_real, y_pred, zero_division=0),
        "recall": recall_score(y_real, y_pred, zero_division=0),
        "f1": f1_score(y_real, y_pred, zero_division=0),
        "falsas_alarmas": int(matriz[0, 1])
    }

    resultados.append(resultado)

    for clave, valor in resultado.items():
        print(f"{clave}: {valor}")

salida = base / "resultados/evaluacion_preliminar.csv"
salida.parent.mkdir(parents=True, exist_ok=True)

pd.DataFrame(resultados).to_csv(salida, index=False)

print("\nREPORTE GENERADO:", salida)
