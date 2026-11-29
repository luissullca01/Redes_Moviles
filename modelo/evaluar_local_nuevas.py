import sys
import subprocess
import tempfile
from pathlib import Path

import pandas as pd
import joblib
from sklearn.metrics import (
    confusion_matrix,
    accuracy_score,
    precision_score,
    recall_score,
    f1_score
)

base = Path.home() / "DoH-Lab"

pruebas = [
    ("doh_local_legitimo_03.pcap", "legitimo_03", 0),
    ("doh_local_codificado_03.pcap", "codificado_03", 1)
]

datos = []

with tempfile.TemporaryDirectory() as temporal:
    for archivo, sesion, etiqueta in pruebas:
        pcap = base / "dataset/local" / archivo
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
predicciones_detalladas = []

print("\n=== EVALUACION CON SESIONES NUEVAS ===")

for ventana in [5, 10]:
    paquete = joblib.load(
        base / "modelo" /
        f"detector_local_{ventana}_paquetes.pkl"
    )

    muestra = df[df["ventana"] == ventana].copy()
    reales = muestra["etiqueta"]
    pred = paquete["modelo"].predict(
        muestra[paquete["caracteristicas"]]
    )

    matriz = confusion_matrix(reales, pred, labels=[0, 1])

    print(f"\n=== MODELO DE {ventana} PAQUETES ===")
    print("Conexiones evaluadas:", len(muestra))
    print("Matriz de confusion:")
    print(matriz)

    exactitud = accuracy_score(reales, pred)
    precision = precision_score(reales, pred, zero_division=0)
    recall = recall_score(reales, pred, zero_division=0)
    f1 = f1_score(reales, pred, zero_division=0)

    print("Exactitud:", round(exactitud * 100, 2), "%")
    print("Precision:", round(precision * 100, 2), "%")
    print("Recall:", round(recall * 100, 2), "%")
    print("F1-score:", round(f1 * 100, 2), "%")
    print("Falsas alarmas:", matriz[0, 1])

    resultados.append({
        "ventana": ventana,
        "registros": len(muestra),
        "exactitud": exactitud,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "falsas_alarmas": int(matriz[0, 1])
    })

    muestra["prediccion"] = pred
    predicciones_detalladas.append(
        muestra[["sesion", "flujo", "ventana",
                 "etiqueta", "prediccion"]]
    )

carpeta = base / "resultados"
carpeta.mkdir(parents=True, exist_ok=True)

pd.DataFrame(resultados).to_csv(
    carpeta / "evaluacion_local_nueva.csv",
    index=False
)

pd.concat(predicciones_detalladas).to_csv(
    carpeta / "predicciones_local_nuevas.csv",
    index=False
)

print("\nEVALUACION INDEPENDIENTE FINALIZADA")
print("Resultados guardados en:", carpeta)
