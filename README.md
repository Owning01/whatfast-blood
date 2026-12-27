# Whatfast

Cliente de escritorio de WhatsApp nativo para Windows, escrito en **Blood**. Dibuja directo por GPU (**D3D12 + DirectWrite**), sin Chromium, sin WebView y sin DOM.

## Qué trae

- Historial y búsqueda **100% locales** (SQLite en tu disco).
- Chats en **pestañas**, paleta de comandos y atajos globales.
- **Álbumes en cuadrícula** (3+ fotos con descarga individual o completa), **Zaps** de 24 h, encuestas, stickers, estados, canales y llamadas.
- **Respuestas automáticas**, mensajes programados e integración **MCP** para agentes de IA.
- Tema **oscuro y claro**, en español, inglés y chino (`es`, `en`, `zh`).

## Whatfast vs. WhatsApp normal

| | WhatsApp normal | Whatfast |
|---|---|---|
| Motor | WebView2 / Chromium | Nativo GPU (D3D12 + DirectWrite) |
| Peso interfaz | Cientos de MB | **~10,5 MB** (release) |
| Historial | Dependiente de sesión web | SQLite local |
| Pestañas | No | Sí |
| Respuestas automáticas | Solo Business | Integradas |
| Agentes de IA (MCP) | No | Sí |
| Modo demo sin cuenta | No | Sí (`--fake-backend`) |

## Compilar e instalar

Requisitos: Blood `0.0.23`, LLVM (`clang`) y Windows SDK.

```bat
scripts\build-win.cmd --release all
```

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\instalar-blood.ps1
```

Probar sin cuenta:

```bat
build\whatfast-blood.exe --fake-backend
```

> Cliente **no oficial** de WhatsApp (beta), sin afiliación con Meta.
