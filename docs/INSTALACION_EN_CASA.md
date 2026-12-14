# Guía de instalación en casa (fácil)

VIGÍA-SOC vigila **tu red** (qué dispositivos están conectados a tu WiFi) y **tu
equipo** (qué puertos tiene abiertos y si alguien se conecta a ellos), y te avisa
en un panel sencillo. No necesitas ser experto. No instala nada raro: solo usa
**Python**, que es gratis.

> Lo que hace: te avisa de dispositivos nuevos en tu red, de servicios de riesgo
> abiertos (como Telnet) y de conexiones entrantes.
> Lo que **no** hace: no lee el contenido de lo que envías ni reemplaza a tu
> antivirus. Es un vigilante que te avisa; tú decides.

---

## Windows (lo más fácil)

1. **Instala Python** (una sola vez): entra a <https://www.python.org/downloads/>,
   descarga Python y, al instalarlo, **marca la casilla "Add Python to PATH"**.
2. **Descarga VIGÍA-SOC**: en la página del proyecto en GitHub, botón verde
   **Code → Download ZIP**. Descomprime la carpeta donde quieras.
3. **Ábrelo**: entra a la carpeta y haz **doble clic en `VIGIA-SOC.bat`**.
4. Elige en el menú:
   - **1) Vigilancia en vivo** → revisa tu red y tu equipo cada minuto y te avisa.
   - **2) Analizar ahora** → una sola foto de tu equipo y tu red.
   - **3) Ver demostración** → datos de ejemplo para conocer el panel.

El panel se abre solo en tu navegador (`http://127.0.0.1:8765`). Para detener la
vigilancia, pulsa **Ctrl+C** en la ventana negra.

---

## Linux (incluido Kali)

```bash
# 1) Python casi siempre ya viene; si no:  sudo apt install python3
# 2) Descarga y entra a la carpeta del proyecto, luego:
bash iniciar_linux.sh
```

Elige la opción **1** para vigilancia en vivo. El panel se abre en
`http://127.0.0.1:8765`.

---

## Con un solo comando (si te animas con la terminal)

Funciona igual en Windows y Linux (usa `py -3` en Windows o `python3` en Linux):

```bash
python3 -m vigia_soc vigilar --panel
```

Eso levanta el panel y vigila tu red y tus puertos sin parar. Otras acciones:

```bash
python3 -m vigia_soc escanear     # una foto de tu equipo y tu red
python3 -m vigia_soc aprender     # marca lo de ahora como "normal" (deja de avisarte de ello)
python3 -m vigia_soc demo         # datos de ejemplo
```

---

## Recibir avisos (también en el celular)

En **vigilancia en vivo**, VIGÍA-SOC te muestra un **aviso en tu pantalla**
cuando pasa algo importante, aunque tengas el panel cerrado. No hay que
configurar nada.

¿Quieres que también te **llegue al celular**, incluso fuera de casa? Usa un
"webhook" gratuito con la app **ntfy**:

1. Instala la app **ntfy** en tu celular (Android/iPhone) y **suscríbete** a un
   tema con un nombre difícil de adivinar, por ejemplo `vigia-casa-8821`.
2. En tu computadora, inicia la vigilancia así:

   ```bash
   python3 -m vigia_soc vigilar --panel --webhook https://ntfy.sh/vigia-casa-8821
   ```

   (En Windows, `py -3` en lugar de `python3`.) Cuando salte una alerta, te
   llegará una notificación al celular.

> Privacidad: el aviso de pantalla es **local**. El del celular solo se envía si
> tú pones la dirección; en ese caso el texto del aviso (que puede incluir una IP
> o MAC) viaja a ese servicio que **tú** elegiste. Elige un nombre de tema
> privado. También puedes guardar la configuración en `data/notificaciones.json`
> (copia el archivo `notificaciones.ejemplo.json`).

---

## Preguntas rápidas

**¿Es seguro?** Sí. Solo *lee* el estado de tu propio equipo y de tu red; no envía
tus datos a ningún sitio. El panel solo se ve en tu computadora (`127.0.0.1`).

**La primera vez me avisó de varias cosas.** La primera vez aprende qué es "lo
normal" en tu casa. A partir de ahí solo te avisa de lo **nuevo**. Si ves muchos
avisos de puertos, usa la opción **"Marcar todo como normal"** (`aprender`).

**¿Puedo ponerle nombre a un dispositivo?** Sí. Abre el archivo
`data/red_conocida.json` y escribe un nombre junto a su MAC, por ejemplo
`"a4:2b:8c:00:11:22": "Celular de Ester"`.

**Vi un dispositivo que no reconozco.** Si no es tuyo, cambia la clave de tu WiFi
y bloquéalo desde la configuración de tu router.
