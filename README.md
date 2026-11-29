# Prototipo experimental de análisis de tráfico DNS over HTTPS (DoH)

**Proyecto académico — laboratorio de redes y aprendizaje automático**

> **Estado del repositorio:** documentación inicial. Los códigos originales, las evidencias y los modelos del laboratorio se incorporarán después de revisarlos. Este repositorio todavía **no** contiene una implementación ejecutable completa.

## Objetivo

Implementar y evaluar un prototipo que capture características observables de comunicaciones DNS over HTTPS (DoH) y las clasifique experimentalmente mediante modelos **Random Forest**. El propósito es estudiar patrones de tráfico asociado a datos codificados, **sin descifrar el contenido DNS** en el detector.

## Entorno del laboratorio

| Equipo | Función | Dirección del laboratorio |
| --- | --- | --- |
| Kali Linux | Cliente que genera consultas de control y codificadas | `192.168.50.20` |
| Ubuntu Linux | Servidor DoH local y monitor de tráfico | `192.168.50.10` |

Ambos equipos se ejecutan en VMware Workstation y se comunican mediante una red virtual. Las consultas se transportan por HTTPS sobre TCP/443.

## Funcionamiento general

1. Kali genera consultas DoH de control o con información codificada experimentalmente.
2. Ubuntu recibe y responde las solicitudes mediante el servidor DoH local.
3. El detector en Ubuntu captura segmentos TCP con Scapy y registra tamaño, dirección y tiempos.
4. A partir de ventanas de **5** y **10** segmentos con carga útil, obtiene características estadísticas.
5. Dos modelos Random Forest previamente entrenados producen predicciones: **clase 0** (control/no codificado) y **clase 1** (codificado experimental).
6. Un monitor presenta las predicciones y un historial de ventanas analizadas.

El servidor puede acceder al contenido tras la terminación TLS; el **detector** analiza metadatos observables y no descifra las consultas.

## Resultados y limitaciones

La comunicación, captura y generación de predicciones en vivo se demostraron en el laboratorio. En la evaluación experimental preliminar, los modelos mostraron precisión de clasificación limitada (exactitudes cercanas a **47,83 %** y **50,00 %**, respectivamente). **No se ha validado la detección confiable de ataques o túneles DoH maliciosos reales.**

Los resultados reproducibles y el código usado en esas pruebas se añadirán una vez revisados y verificados.

## Código y reproducción

**Pendiente de publicación:** los archivos fuente originales de Kali y Ubuntu, las dependencias, los modelos entrenados y las capturas auténticas. No se han subido todavía, por lo que los siguientes comandos son referencias de ejecución **en el laboratorio original**, no instrucciones para clonar este repositorio vacío.

- Servidor (Ubuntu): `sudo python3 -u ~/DoH-Lab/servidor/panel_servidor.py`
- Monitor (Ubuntu): `sudo ~/DoH-Lab/modelo/venv/bin/python ~/DoH-Lab/modelo/monitor_doh_demo.py`
- Tráfico de control (Kali): `python3 ~/DoH-Lab/generadores/generar_sesion_balanceada.py control 313`
- Tráfico codificado (Kali): `python3 ~/DoH-Lab/generadores/generar_sesion_balanceada.py codificado 313`

## Seguridad y publicación

No publicar claves privadas, contraseñas, certificados privados, entornos virtuales completos, respaldos integrales de máquinas virtuales ni capturas con información no anonimizada. Las exclusiones de `.gitignore` ayudan a evitar inclusiones accidentales, pero **todos los archivos deben revisarse antes de publicarse**.

---
Documentación en preparación para la demostración académica.
