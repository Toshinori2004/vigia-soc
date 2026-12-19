<!-- SPDX-License-Identifier: Apache-2.0 -->
# Guion de demostración en clase — VIGÍA-SOC

Este guion sirve para **mostrar en vivo, delante del profesor**, que VIGÍA-SOC
detecta de verdad lo que dice su documentación. Hay dos formas, complementarias:

- **Flujo A — Demostración total:** con un comando, VIGÍA-SOC genera telemetría
  de ejemplo y **dispara 20 reglas (R01–R11 y R21–R29) y las 7 fases** de la Cyber Kill
  Chain. Ideal para explicar el panel y el mapeo de fases.
- **Flujo B — Demostración en vivo sobre tu propia PC:** ejecutas un **comando
  inofensivo** (lo que haría un atacante, pero sin daño), vuelves a analizar el
  equipo y enseñas cómo **salta la alerta real**. Ideal para demostrar que la
  detección funciona sobre datos reales.

> ⚠️ **Todo lo de este guion es solo lectura o reversible.** Los comandos
> marcados con 🔑 requieren **administrador**. Cada disparador incluye su
> **limpieza**: ejecútala siempre para dejar la PC como estaba. **Nunca dejes tu
> antivirus o firewall apagados** después de la clase.

---

## Flujo A — Demostración total (todas las reglas)

```powershell
# 1) Genera telemetría de ejemplo y evalúa las reglas
python -m vigia_soc demo

# 2) Abre el panel local (solo lectura) en el navegador
python -m vigia_soc serve
```

Luego abre **http://127.0.0.1:8765**. Deberías ver:

- **20 alertas** cubriendo **R01–R11 y R21–R29**.
- Las **7 fases** de la Kill Chain en el mapa de fases.
- Eventos legítimos que **no** se marcan como amenaza (demuestra que no es un
  detector que "chilla con todo").

> Para cerrar el panel: `Ctrl + C` en la terminal.

---

## Flujo B — Demostración en vivo sobre tu PC

**Paso 1 — Analiza tu equipo (foto inicial):**

```powershell
.\analizar_mi_pc.bat
```

Esto recolecta (solo lectura) procesos, red, accesos, PowerShell, servicios,
cuentas, defensas, registros, arranque, exclusiones y WMI; luego abre el panel.
Cierra el panel con `Ctrl + C` antes de cada nuevo análisis.

**Paso 2 — Ejecuta un disparador** (tabla de abajo). **Paso 3 —** vuelve a correr
`.\analizar_mi_pc.bat` y muestra la alerta. **Paso 4 —** ejecuta la **limpieza**.

### Disparadores inofensivos por regla

| Regla | Disparador (inofensivo) | Limpieza | Admin |
|---|---|---|---|
| **R26** · arranque automático | `New-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'DemoVigia' -Value 'powershell -enc ZQBjAGgAbwA=' -PropertyType String -Force` | `Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'DemoVigia'` | No |
| **R21** · descarga/memoria | `Start-Process powershell -ArgumentList '-NoProfile','-Command','Start-Sleep -Seconds 300 # DownloadString Net.WebClient demo'` | Cierra esa ventana de PowerShell (o espera 5 min) | No |
| **R27** · exclusión de antivirus | `Add-MpPreference -ExclusionPath 'C:\Users\Public\tmp_demo'` | `Remove-MpPreference -ExclusionPath 'C:\Users\Public\tmp_demo'` | 🔑 |
| **R23** · cuenta nueva | `net user demo_vigia P@ssw0rd!23 /add` | `net user demo_vigia /delete` | 🔑 |
| **R25** · borrado de registros | `Clear-EventLog -LogName Application` | (no aplica; solo vacía el log de Aplicación) | 🔑 |
| **R22** · PowerShell ofuscado | `powershell -Command "$x='Net.WebClient DownloadString demo'; $x"` *(necesita Script Block Logging activo, ver abajo)* | — | 🔑 (activar logging) |

> **R24 (defensa desactivada)** y **R28 (persistencia WMI)**: mejor **mostrarlas
> en el Flujo A (demo)**. Apagar tu antivirus/firewall real o crear una
> suscripción WMI no es recomendable en una clase. Si tu firewall ya está
> gestionado por otro producto, R24 puede aparecer sola en el análisis real (es
> honesto: el panel avisa con la nota "normal si usas otro producto").

### Activar el *Script Block Logging* para R22 (opcional, 🔑 una sola vez)

```powershell
$k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
New-Item $k -Force | Out-Null
Set-ItemProperty $k -Name EnableScriptBlockLogging -Value 1
```

Para revertirlo: `Set-ItemProperty $k -Name EnableScriptBlockLogging -Value 0`.

---

## Qué mostrar según la regla

| Se prueba bien **en vivo** | Mejor en **modo demo** |
|---|---|
| R21, R22, R23, R25, R26, R27 | R24 (no apagues tu defensa real) |
| R03 (proceso hijo de Office), R20 (servicio/arranque) | R28 (persistencia WMI) |
| Red/puertos: R13, R14, R15 (si expones un puerto en el lab) | R01, R05, R10, R18, R19 (telemetría de red/IOC) |

---

## Notas honestas (dilas en la sustentación)

- Varias reglas rinden mejor con **administrador** (R23, R25, R27 y parte de R28)
  y R22 exige el **Script Block Logging** activo. Sin esos permisos/registros, la
  sección se **omite sin fallar** — es una limitación real, no un error.
- Las alertas son **hipótesis con evidencia**, no una acusación: VIGÍA-SOC
  **no ejecuta ni bloquea nada**; propone un plan que un humano aprueba.
- Los filtros son **estrechos a propósito** para evitar falsos positivos (por eso
  un `notepad` normal en el arranque **no** dispara R26, pero sí uno con ruta
  temporal o PowerShell codificado).

---

## Checklist para la sustentación

- [ ] `python -m vigia_soc demo` + `serve` → se ven las **28 reglas** y **7 fases**.
- [ ] `.\analizar_mi_pc.bat` sobre tu equipo real (foto inicial).
- [ ] Disparar **R26** (sin admin) y mostrar la alerta tras re-analizar.
- [ ] Si tienes admin: disparar **R23**, **R25** o **R27** y mostrar la alerta.
- [ ] Ejecutar **todas las limpiezas** y confirmar que el equipo quedó igual.
- [ ] Explicar una **nota honesta** (permisos, falsos positivos, no ejecuta nada).
