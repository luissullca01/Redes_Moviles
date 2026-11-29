import pandas as pd
import joblib
from pathlib import Path
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    confusion_matrix,
    classification_report,
    accuracy_score
)

base = Path.home() / "DoH-Lab"
procesado = base / "dataset/procesado"

archivos = [
    procesado / "doh_local_legitimo_01.csv",
    procesado / "doh_local_codificado_02.csv"
]

datos = pd.concat(
    [pd.read_csv(a) for a in archivos],
    ignore_index=True
)

columnas = [
    "duracion_ventana",
    "bytes_cliente",
    "bytes_servidor",
    "paquetes_cliente",
    "paquetes_servidor",
    "tamano_promedio"
]

datos["clave"] = (
    datos["sesion"].astype(str) + "_" +
    datos["flujo"].astype(str)
)

conexiones = datos[
    ["clave", "etiqueta"]
].drop_duplicates()

train_ids, test_ids = train_test_split(
    conexiones,
    test_size=0.30,
    random_state=42,
    stratify=conexiones["etiqueta"]
)

print("=== DATASET LOCAL ===")
print("Registros:", len(datos))
print("Conexiones:", len(conexiones))
print("Etiquetas:", datos["etiqueta"].value_counts().to_dict())

for ventana in [5, 10]:

    df = datos[datos["ventana"] == ventana].copy()

    train = df[df["clave"].isin(train_ids["clave"])]
    test = df[df["clave"].isin(test_ids["clave"])]

    modelo = RandomForestClassifier(
        n_estimators=200,
        max_depth=5,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=42
    )

    modelo.fit(train[columnas], train["etiqueta"])

    pred = modelo.predict(test[columnas])

    print(f"\n=== MODELO LOCAL: {ventana} PAQUETES ===")
    print("Entrenamiento:", len(train))
    print("Prueba:", len(test))
    print("Exactitud:", round(
        accuracy_score(test["etiqueta"], pred) * 100, 2
    ), "%")

    print("\nMatriz de confusion:")
    print(confusion_matrix(
        test["etiqueta"], pred, labels=[0, 1]
    ))

    print("\nMetricas:")
    print(classification_report(
        test["etiqueta"],
        pred,
        labels=[0, 1],
        zero_division=0
    ))

    salida = base / "modelo" / (
        f"detector_local_{ventana}_paquetes.pkl"
    )

    joblib.dump({
        "modelo": modelo,
        "caracteristicas": columnas,
        "ventana": ventana
    }, salida)

    print("Modelo guardado:", salida)

print("\nENTRENAMIENTO LOCAL FINALIZADO")
