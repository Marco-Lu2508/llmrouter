# LLM Router Media for Blender (`llmrouter-blender`)

Generate images, video and 3D objects from inside Blender through your own
LLM Router instance, drive the scene with a local MCP server over
127.0.0.1, and record camera moves with your phone.

## Install

Requires Blender 4.2 LTS or newer (verified against real Blender 5.2.6 LTS headless).

1. Build the package (or use a release ZIP):
   `python3 integrations/blender/scripts/build_zip.py`
   → `integrations/blender/dist/llmrouter_blender.zip`
2. In Blender: **Edit → Preferences → Add-ons → Install from Disk…**
   and pick the ZIP. Or use the command line:
   `blender --command extension install-file llmrouter_blender.zip`
3. Enable **LLM Router Media** in the add-on list.
4. Open the **LLM Router** tab in the 3D Viewport sidebar (shortcut **N**).

No extra Python dependencies: everything beyond Blender's own standard
library is included in the package.

## Settings (Preferences → Add-ons → LLM Router Media)

| Setting | Meaning |
|---|---|
| Router address | Base URL of your LLM Router, e.g. `https://router.example` |
| API key | Router API key. Stored only in Blender's preferences — never in the `.blend` file, never in logs, never in the project folder |
| Endpoint (generation) | Default `/v1/media/generations` |
| Endpoint (models) | Default `/v1/media/models` |
| Endpoint (estimate) | Default `/v1/media/estimate` |
| Target folder | Folder inside the project for results (relative, default `llmrouter`) |
| MCP server | Enable + port (default 8765). Binds to 127.0.0.1 only |
| Phone camera | Enable + port (default 8443) + smoothing amount |

The key field is a password field. Saving a `.blend` file does not embed it.

## Generating media (sidebar)

- **Image / Video / 3D generate** — enter a prompt, model (optional, empty =
  router default for the kind) and aspect ratio. The add-on first asks the
  router for a **cost estimate** and shows it, then submits with an
  idempotency key, polls progress in a background thread, and downloads the
  result through the router (provider URLs never reach Blender).
- **Estimate costs** — only fetches the estimate, without starting anything.
- **Cancel** — stops the background job and asks the router to cancel.
- Images are loaded into the scene (image data block; an image empty is
  placed at the 3D cursor when possible). 3D results (`.glb`) are imported
  at the 3D cursor automatically. Video/audio files land in the target
  folder and appear in the library list.

Progress and errors show in the panel's status line. All network work runs
in background threads; `bpy` is only touched on the main thread.

Router API used (see the router's media API):

- `GET /v1/media/models`, `GET /v1/media/models/{author}/{name}` — capabilities per model
- `POST /v1/media/estimate` — cost estimate before starting
- `POST /v1/media/generations` (with `Idempotency-Key`), `GET …/{id}` (poll),
  `POST …/{id}/cancel`, `GET …/{id}/content/{n}` (download via router proxy)
- Request body: `model`, `mode`, `prompt`, `params`, `inputs` (`[{role, url}]`), `n`;
  local input files (viewport still, playblast) are uploaded via `POST /v1/files`
  first and referenced as `file_…` — never sent as local paths.
- A `409` on cancel means the provider did not confirm: the job keeps running
  and is billed normally. The add-on shows this instead of claiming success.
- Plain HTTP with the API key goes to loopback hosts only, unless
  "Allow HTTP with key" is explicitly enabled in settings. Redirects are
  never followed, so the key cannot leak to another host.
- A contract test against the real router binary lives in
  `scripts/contract_test.py` (skips cleanly without a binary).

### Scene blocking (clay)

**Scene blocking (clay)** turns a text description into simple placeholders
(cubes, spheres, cylinders, …) in a `Blocking` collection. Recognised shape
words (German and English) and position words (*left/right, front/back,
above/below, centre*) place the objects; everything else becomes a named
cube in a row. This is a regular Blender operation — **Ctrl+Z** undoes it.

### View → Image, Playblast, Hero frame

- **View → Image** renders the current viewport to the target folder.
- **Playblast → Video** renders a real MP4/H.264 video of the timeline:
  OpenGL of the active 3D View with a window, a normal render animation
  at 75% without a window (headless). The returned path is checked with
  `os.path.isfile`; all changed render settings are restored afterwards.
- **Playblast + hero frame → video** renders the playblast and a hero
  still, uploads both with the roles the chosen model offers in
  `capabilities.inputs` (`video`/`start_frame`/`reference`); a missing
  role is reported clearly instead of silently dropped. Depth/normal
  passes are sent the same way when the model offers matching roles.
- **Hero frame** renders the current frame at full quality — the still
  counterpart to the playblast.

### Library

**Refresh** lists generated media in the target folder; **Import** loads a
file into the scene (GLB at the cursor, images as data blocks, video as a
reference clip file). **Router jobs** loads your own finished generations
from the router (`GET /v1/media/generations`, which the real router
provides); **Download** fetches content through the router proxy and
imports it the same way.

## Local MCP server

The add-on can serve a small MCP (Model Context Protocol) server for local
agents/tools. It binds to **127.0.0.1 only**, requires a Bearer token
(the panel's **Copy connection** button puts a ready-made JSON client
configuration with address and full token on the clipboard — or shows it
in a dialog when no clipboard is available; a new token is generated per
start), and checks the `Host` and `Origin` headers. Turn it off in
settings or with the panel button — it is **disabled by default**.

Endpoint: `POST http://127.0.0.1:8765/mcp` (JSON-RPC 2.0:
`initialize`, `ping`, `tools/list`, `tools/call`).

Fixed tools instead of free-form Python. Every parameter is validated
strictly; paths may only point inside the project folder; every change is
a normal Blender undo step:

| Tool | What it does |
|---|---|
| `scene_info` | Active scene, camera, objects, timeline, project folder |
| `block_scene` | Clay blocking from a description (`description`, optional explicit `items`, `collection`, `clear_existing`) |
| `camera_move` | Dolly / orbit / crane / rail keyframes (`kind`, `target`, `start`, `end`, `path`, `radius`, `height`, `angle_deg`, `frame_start`, `frame_end`, `create_camera`) |
| `check_renders` | Small check renders at start/middle/end (`percent`, optional `frames`) |
| `playblast` | Playblast video in the project folder (`output`, `playblast_type`) |
| `depth_normal_pass` | Depth + normal passes for one frame (`frame`, `output_dir`) |
| `import_glb` | Import a `.glb`/`.gltf` from the project folder, at the cursor (`path`, `at_cursor`) |
| `generate_media` | Start an image/video/audio/3D generation via the router (`kind`, `model`, `mode`, `prompt`, `aspect_ratio`, `params`, `inputs`, `n`, `input_image`, `input_video`) — with a cost estimate first and a confirmation in Blender before any paid start (or a daily limit in settings) |

Example (curl):

```sh
curl -s http://127.0.0.1:8765/mcp \
  -H 'Authorization: Bearer <token-from-panel>' -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

Network handling runs in background threads; the actual Blender work is
queued to the main thread and answered back to the client.

## Phone camera tracking

1. Enable **Phone camera** in settings, then press **Start tracking (QR)**
   in the sidebar. The link is active **only while you keep it running**
   (10-minute limit, one phone at a time, one-time token in the URL).
2. Scan the QR code shown in the panel with your phone camera. It opens
   `https://<this-computer's-LAN-IP>:8443/?t=<one-time-token>` in the phone
   browser. Allow motion-sensor permission when asked.
3. Point the phone at the scene view you want: the Blender camera follows
   (smoothed). Press **Set zero point** to make the current pose the
   reference.
4. Toggle **Record** to write the movement as keyframes on the timeline.

### HTTPS is required for phone sensors

Browsers only expose `DeviceOrientation` in a secure context. The add-on
therefore generates a **self-signed certificate** once (in
`<project>/.llmrouter-phone/`, key file permissions `0600`) and serves the
page over HTTPS. On the phone you will see a certificate warning — accept
it once ("Advanced → Proceed"). This is expected for a self-signed LAN
certificate; the certificate never leaves this machine.

Manual alternative:

```sh
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout phone.key -out phone.crt -days 825 \
  -subj "/CN=<LAN-IP>" -addext "subjectAltName=IP:<LAN-IP>"
```

and place `phone.crt`/`phone.key` in `<project>/.llmrouter-phone/`.

The phone streams `alpha/beta/gamma` over a WebSocket (RFC 6455). Samples
are smoothed (settings), zeroed against the reference pose, applied to
the active camera in the main thread, and optionally recorded as
keyframes. Stopping the tracking (or its time limit) closes the link.

## Project folder rule

Everything the add-on writes — and everything MCP/import tools may read —
stays inside the project folder (the `.blend` folder, or
`~/llmrouter-blender` for unsaved files). Absolute paths and `..` escapes
are rejected with a readable message.

## Development & tests

Pure logic (camera math, protocol validation, scene planning, media
client, MCP + phone servers, QR encoder) has no `bpy` dependency and is
tested without Blender:

```sh
cd integrations/blender
python3 -m unittest discover -s tests -v
```

Real-Blender tests (require `import bpy` to work, otherwise skipped with
reason). With a headless Blender-as-module install this is
<your headless-Blender runner> -m unittest tests.test_blender -v
(for example the `run.sh` wrapper of a Blender Python module); with a
regular Blender the equivalent is running the same unittest discovery
inside Blender's Python. These tests drive the real `bpy` API: preferences annotations,
register/unregister cycles, playblast MP4 with settings restore,
depth/normal pixel checks, panel `draw()` against a signature-checked
fake layout, orbit radius, GLB parent import twice, phone certificate
location, and an end-to-end run (blocking → orbit → playblast →
generation → GLB import) over the local MCP server with token.

Headless test inside Blender (needs Blender 4.2+; start the fake router
first for the generation check):

```sh
python3 scripts/run_fake.py 8766 &          # prints http://127.0.0.1:<port>
LLMR_FAKE_URL=http://127.0.0.1:8766 \
LLMR_PKG_PARENT=$PWD \
  blender -b --factory-startup --python scripts/blender_headless_test.py
```

Build the install ZIP:

```sh
python3 scripts/build_zip.py   # → dist/llmrouter_blender.zip
```

## Security notes

- MCP: loopback only, per-start token, constant-time comparison,
  Host/Origin checks, disabled by default, stoppable from the panel.
- Phone: one-time token, 10-minute limit, single device, HTTPS with a
  locally generated certificate, active only on button press.
- Router API key: preferences only (password field), never logged, never
  written to the `.blend` or the project.
- Paths: validated relative paths under the project folder for all tools.
- No free-form Python over MCP: only the fixed tools above.
