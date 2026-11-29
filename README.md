# Prototipo DoH: clasificación experimental con Random Forest

Este proyecto académico implementa una demostración de **generación de tráfico DNS over HTTPS (DoH)**, servidor de prueba, captura mediante **Scapy** y clasificación mediante **Random Forest**. El detector observa metadatos de TCP cifrado: **no descifra las consultas DNS**.

> **Limitación:** la integración funcional está demostrada, pero los modelos aún no detectan túneles DoH maliciosos reales de manera fiable. La exactitud experimental fue 47,83 % para el modelo de 5 segmentos y 50 % para el de 10.

## Arquitectura

| Componente | Sistema | IP |
|---|---|---|
| Generador de consultas experimentales | Kali Linux | `192.168.50.20` |
| Servidor HTTPS DoH de laboratorio | Ubuntu Linux | `192.168.50.10:443` |
| Detector Scapy + Random Forest | Ubuntu Linux | captura en interfaz de `192.168.50.10` |

Kali envía 20 consultas DoH por sesión en modos `legitimo`, `control` o `codificado`. El servidor responde peticiones HTTPS de prueba. El detector analiza segmentos TCP con carga útil, extrae ocho características de ventanas de 5 y 10 segmentos y realiza predicciones por ventana. [Ver diagrama de flujo](docs/diagrama_flujo.md).

## Archivos esenciales

| Archivo | Función |
|---|---|
| `generadores/generar_sesion_balanceada.py` | Generación de tráfico en Kali |
| `servidor/doh_local.py` | Servidor HTTPS DoH de prueba en Ubuntu |
| `servidor/panel_servidor.py` | Panel visual del servidor |
| `modelo/procesar_balanceadas.py` | Extracción de características desde PCAP |
| `modelo/entrenar_balanceado.py` | Entrenamiento y evaluación |
| `modelo/monitor_doh_vivo.py` | Monitor técnico |
| `modelo/monitor_doh_demo.py` | Monitor visual de la exposición |
| `modelo/detector_balanceado_{5,10}_paquetes.pkl` | Modelos entrenados |
| `dataset/procesado/balanceadas_150.csv` | Dataset procesado |
| `resultados/metricas_balanceadas_151.csv` | Métricas experimentales |

Los demás programas Python se conservarán como pruebas preliminares; algunos requieren archivos de captura que no se incluyen. **Si falta alguno de estos archivos en GitHub, continúa pendiente de carga desde la copia revisada del laboratorio.**

## Preparación y ejecución

En una **instalación nueva** de Ubuntu, coloca este repositorio en `~/DoH-Lab` porque los scripts de entrenamiento usan esa ubicación. **No reemplaces una carpeta `~/DoH-Lab` ya existente.**

```bash
# Solo para una instalación nueva sin ~/DoH-Lab
git clone https://github.com/luissullca01/Redes_Moviles.git ~/DoH-Lab
cd ~/DoH-Lab
python3 -m venv modelo/venv
modelo/venv/bin/pip install -r requirements.txt
```

El servidor requiere un certificado autofirmado local, que **nunca debe subirse al repositorio**:

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
  -keyout ~/DoH-Lab/servidor/clave.pem \
  -out ~/DoH-Lab/servidor/certificado.pem \
  -subj '/CN=192.168.50.10'
chmod 600 ~/DoH-Lab/servidor/clave.pem
```

En **Ubuntu, terminal 1**:

```bash
sudo python3 -u ~/DoH-Lab/servidor/panel_servidor.py
```

En **Ubuntu, terminal 2**:

```bash
sudo ~/DoH-Lab/modelo/venv/bin/python ~/DoH-Lab/modelo/monitor_doh_demo.py
```

En **Kali**, con una copia de `generadores/generar_sesion_balanceada.py` en `~/DoH-Lab/generadores/`:

```bash
python3 ~/DoH-Lab/generadores/generar_sesion_balanceada.py control 313
python3 ~/DoH-Lab/generadores/generar_sesion_balanceada.py codificado 313
```

La semilla controla la generación pseudoaleatoria. `control` produce consultas sin datos codificados con longitudes comparables. `codificado` incorpora datos de prueba en nombres DNS mediante Base32 (**codificación, no cifrado**). HTTP 200 verifica la respuesta HTTP, **no** la exactitud del detector.

**Seguridad:** el cliente original utiliza `ssl._create_unverified_context()` para aceptar el certificado de prueba; **no utilizar fuera del laboratorio**. Los scripts usan direcciones fijas y necesitan adaptarse a otras redes. Los archivos `.pkl` son objetos Python serializados; **solo cargar modelos de origen confiable**. No se verificó una instalación reproducible desde cero con versiones fijadas.

## Dataset y evaluación

El CSV experimental contiene **312 ventanas de 18 sesiones** (semillas 301–306; modos legítimo, control y codificado). El entrenamiento principal compara control frente a codificado. Semillas de entrenamiento: **301–304**; evaluación: **305–306**.

| Métrica | 5 segmentos | 10 segmentos |
|---|---:|---:|
| Exactitud | 47,83 % | 50,00 % |
| Precisión clase codificada | 48,15 % | 50,00 % |
| Recall clase codificada | 56,52 % | 27,27 % |
| F1 clase codificada | 52,00 % | 35,29 % |

Los modelos muestran importantes limitaciones de generalización. La exclusión de los tres primeros segmentos con carga es una heurística aproximada, no un análisis exacto del handshake TLS. Cada clasificación se calcula por **ventana**, no por ataque real ni por conexión completa.

**Reentrenamiento desde el CSV** (sobrescribe modelos y reportes locales):

```bash
~/DoH-Lab/modelo/venv/bin/python ~/DoH-Lab/modelo/entrenar_balanceado.py
```

Los PCAP originales no se publican; reconstruir el CSV desde cero exige nuevas capturas.

## Evidencias visuales

- [Generador Kali](capturas/kali_generador.png)
- [Servidor Ubuntu](capturas/ubuntu_servidor.png)
- [Monitor Random Forest](capturas/ubuntu_monitor.png)

Estas imágenes estarán disponibles una vez cargada la carpeta `capturas/`.

## Alcance

Prototipo experimental de redes emuladas. No es una herramienta de detección validada para una red empresarial real. Nunca publicar `clave.pem`, otros secretos, respaldos completos de máquinas virtuales ni capturas con información personal.
