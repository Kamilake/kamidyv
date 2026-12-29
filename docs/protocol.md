# Skydive v1 Wire Protocol Specification

Reverse-engineered from `/Applications/ChatGPT.app/Contents/Resources/Skydive.app` (`com.openai.sky.dive`, v26.1213.1002518, commit `8669f6d18f21afd95f8c96c3555a3cce6f89c687`) using REA (`morluto/rea`).

## 1. Authentication & Account Discovery

Skydive authenticates via the local Codex CLI / ChatGPT OAuth session:

1. **Primary (`codex app-server`)**: Spawns `codex app-server` (found via `CODEX_CLI_PATH`, bundled helper, or `PATH`) and exchanges JSON-RPC requests (`initialize`, `account/read`, `account/login/start`, `configRequirements/read`) to obtain `accessToken` and `accountId`.
2. **Fallback (`$CODEX_HOME/auth.json` or `~/.codex/auth.json`)**: Reads `tokens.access_token` and `tokens.account_id`.
3. **Access / Engine / Usage Endpoints**:
   - `GET https://chatgpt.com/backend-api/tbo/primary`
     - Headers: `Authorization: Bearer <token>`, `ChatGPT-Account-ID: <account_id>`, `Accept: application/json`, `OAI-Client-Version: <version>`, `X-OpenAI-Product-Sku: <sku>`
   - `GET https://chatgpt.com/backend-api/wham/usage`
     - Headers: `Authorization: Bearer <token>`, `ChatGPT-Account-ID: <account_id>`
   - opendyv derives both endpoints from the base `https://chatgpt.com/backend-api`. `opendyv probe --backend-url <base>` (or `OPENDYV_BACKEND_URL`) and `BackendClient::with_base_url` replace that base, so requests go to `<base>/tbo/primary` and `<base>/wham/usage`.

## 2. WebRTC Signaling (`SkydiveTransceiver`)

- **Default signaling URL**: `https://chatgpt.com/realtime/sd` (internal scheme `https+skydive-v1://chatgpt.com/realtime/sd`; local/alternate path `/v1/connect`).
- **Credential-bearing targets**: Every backend and signaling request carries the bearer token, so opendyv never follows a redirect. It accepts an `https://` URL for any host and a plain `http://` URL only for a loopback host (`127.0.0.0/8`, `::1`, `localhost`), and requests to a loopback host bypass any configured proxy, with `localhost` pinned to `127.0.0.1` and `::1`. Response text that opendyv prints or logs (`probe` output, session ids, the debug answer log) has the access token replaced with `<redacted>`, and parsed values stay unchanged. An HTTP error body is shown only when it is JSON of at most 64 KiB, decoded and redacted; any other error body is withheld, a malformed answer is reported by error position, and a rejected SDP answer is reported without its content.
- **HTTP Request**:
  - Method: `POST`
  - Headers:
    - `Content-Type: application/json`
    - `User-Agent: Skydive/1.0 (<OS>) SkydiveEvents/1`
    - `Authorization: Bearer <token>`
    - `ChatGPT-Account-Id: <account_id>` (when present)
    - `X-Skydive-Preview: ...` (optional preview header)
  - Body (max 10 MiB total; `session` max 8 MiB):
    ```json
    {
      "session": {
        "type": "skydive",
        "computer": {
          "platform": "macos",
          "reasoning_effort": "medium",
          "command_extensions": ["confirm", "hangup"],
          "timing": {
            "sleep_mode": "relative",
            "client_monotonic": true,
            "client_action_freshness": true
          },
          "keyboard": {
            "keys": ["f1", "...", "f12"],
            "symbolic_hotkeys": []
          },
          "drawing": {
            "supported": ["ink", "annotations.clear"]
          },
          "previews": ["label_text"],
          "inspect": true
        },
        "model": "...",
        "context": "...",
        "frame_telemetry": true
      },
      "transport": {
        "type": "webrtc",
        "dcid": 0,
        "sdp": "v=0\r\n..."
      }
    }
    ```
- The default endpoint requires `session.type`, nested `session.computer` capabilities, and `transport.dcid` matching the pre-negotiated DataChannel stream ID (`0`). Because the live endpoint rejected `"linux"` for `session.computer.platform` during testing on 2026-12-15 (listing only `"macos"` and `"windows"`), Linux builds report `"macos"` for now; macOS and Windows report their build target.
- **HTTP Response** (`200 OK`):
  ```json
  {
    "session": { "id": "..." },
    "transport": { "type": "answer", "sdp": "v=0\r\n..." }
  }
  ```

### Bootstrap context limit

Before sending the HTTP offer, the client enforces two separate JSON size caps on serialized payloads.
`MAX_BOOTSTRAP_BYTES` caps the serialized `session` object at `8 MiB`, or `8,388,608` bytes, and returns `ProtocolError::BootstrapTooLarge`.
`MAX_OFFER_BYTES` caps the full HTTP offer body at `10 MiB`, or `10,485,760` bytes, and returns `ProtocolError::OfferTooLarge`.
Neither local cap is specific to `session.context`.

On 2026-12-28 UTC, live tests against `https://chatgpt.com/realtime/sd` using `opendyv 0.47.0` with `opendyv mcp --dry-run --audio --no-discovery --no-desktop-overlay --context-file` established a live server limit of `32,768` decoded UTF-8 bytes for `session.context`.
All runs used synthetic text, local credentials, no injected input, and an isolated environment with no microphone or speaker devices accessible.
No run hit HTTP `429`.

| Probe | Decoded UTF-8 bytes | Characters | Runs | HTTP signaling | DataChannel and `session.created` | Result |
| --- | --- | --- | --- | --- | --- | --- |
| Control with `--no-audio` | `0` | `0` | 1 | `400` | Never opened | `invalid_offer` with `"Offer did not have an audio media section."` |
| Control with `--audio --no-video` | `0` | `0` | 1 | `200` | `session.created` and `input.accepted` | Timed out at 45 s with zero commands and zero `ink` output |
| ASCII with `--audio --no-video` | `4,096` to `32,768` | `4,096` to `32,768` | 1 each at 4, 8, 16 KiB; 2 at 32 KiB | `200` | `session.created` and `input.accepted` | Accepted with no later error; timed out with zero commands under `--no-video` |
| Multibyte UTF-8 with `--audio --no-video` | `32,768` | `13,172` to `13,184` | 2 | `200` | `session.created` and `input.accepted` | Accepted with no later error |
| ASCII with newlines, `--audio --no-video` | `32,768` | `32,768` chars, `34,819` JSON bytes | 1 | `200` | `session.created` and `input.accepted` | Accepted; limit applies to decoded UTF-8 bytes |
| ASCII prose and repeated `a`, `--audio --no-video` | `32,769` | `32,769` | 3 | `200` | Error before `session.created` | `invalid_session` with `"Invalid value for session.context."` and `param` `"session.context"` |
| Multibyte UTF-8, `--audio --no-video` | `32,769` | `13,185` | 2 | `200` | Error before `session.created` | `invalid_session` with `"session.context exceeds 32768 UTF-8 bytes."` and `param` `"session.context"` |
| Larger ASCII, `--audio --no-video` | `65,536` and `1,048,576` | `65,536` and `1,048,576` | 1 each | `200` | Error before `session.created` | `invalid_session` with `"Invalid value for session.context."` and `param` `"session.context"` |
| Control on blank `1280x720` Xvfb | `0` | `0` | 1 | `200` | `session.created` and `input.accepted` | `ink_text` returned `NONE` |
| Marker recall on blank `1280x720` Xvfb, ASCII | `4,096` and `32,768` | `4,096` and `32,768` | 1 at 4 KiB; 2 at 32 KiB | `200` | `session.created` and `input.accepted` | Start, middle, and end markers recalled verbatim in all runs |
| Marker recall on blank `1280x720` Xvfb, multibyte UTF-8 | `32,768` | `13,190` | 1 | `200` | `session.created` and `input.accepted` | Start, middle, and end markers recalled verbatim |

- **Largest accepted size.** The live server accepted up to `32,768` decoded UTF-8 bytes, or `32 KiB`, across repeated ASCII prose runs, repeated multibyte UTF-8 runs, and a newline-containing ASCII run whose JSON-escaped string reached `34,819` bytes.
- **Smallest rejected size.** The live server rejected `32,769` decoded UTF-8 bytes across repeated ASCII prose runs, a low-token repeated `a` run, and repeated `13,185`-character multibyte UTF-8 runs.
- **Rejection stage and sanitized errors.** Every oversized payload up to `1 MiB` passed the client's local checks, received HTTP `200 OK` with an SDP answer, and opened the WebRTC DataChannel. The server rejected it over the DataChannel before `session.created` with `code` `"invalid_session"` and `param` `"session.context"`. Inputs above `32,768` characters returned `"Invalid value for session.context."`, while multibyte inputs of at most `32,768` characters above `32,768` UTF-8 bytes returned `"session.context exceeds 32768 UTF-8 bytes."`.
- **Unit.** The observed cutoff counts decoded UTF-8 bytes. Low-token repeated `a` failed at `32,769` bytes just as prose did, and `13,185`-character multibyte text failed at `32,769` UTF-8 bytes with the explicit byte message, so `32,768` UTF-8 bytes is the effective ceiling for these inputs. These runs do not test whether an additional token limit applies to higher-token inputs within `32,768` bytes.
- **Marker recall and truncation.** Under `--no-video`, accepted sessions received `input.accepted` and emitted zero commands before timeout. On a blank `1280x720` Xvfb desktop with `--dry-run --audio` and no audio devices, the no-file control returned `NONE`, while `4,096`-byte ASCII, two `32,768`-byte ASCII runs, and one `32,768`-byte multibyte UTF-8 run all returned their start, middle, and end markers verbatim within 12 s. We observed no truncation up to `32,768` UTF-8 bytes. Because model recall is probabilistic, a missed marker in another run would be insufficient on its own to prove server truncation.
- **Client preflight decision.** The client keeps its `8 MiB` `session` limit and `10 MiB` offer limit unchanged and adds no client-side `32 KiB` refusal. The `32,768`-byte cap is an undocumented backend validation rule on `chatgpt.com/realtime/sd`. Keeping enforcement on the server avoids breaking future backend increases or alternate signaling endpoints, while oversized contexts already fail quickly before `session.created` with an `invalid_session` error for `session.context` and execute no prompt or desktop action.

## 3. WebRTC Media & DataChannel Configuration

Extracted directly from `SkydiveTransceiver.LocalPeer` (`0x100bd5478` and `0x100bd5cc0..0x100bd5d04`):

- **Video track**: Track ID `"screen"`, codec **H.264** (`profile-level-id`, `packetization-mode=1`, `level-asymmetry-allowed=1`), Annex-B frames.
- **Audio track**: Codec **Opus** (48 kHz stereo PCM).
- **DataChannel**:
  - **Pre-negotiated**: `negotiated = true`, `id = 0`, `ordered = true`, `label = ""` (empty string), paired with `"dcid": 0` in the offer's `transport` object. (Setting `PeerConfig.negotiated_channel_id = None` switches to in-band DCEP negotiation and omits `transport.dcid`.)
  - Startup can fail after a successful SDP exchange. The client reads both nested `error.{code,message,param}` and flat top-level error fields.
  - Message size limit: 65,536 bytes (`64 KiB`) UTF-8 JSON.
- **ICE servers**: opendyv defaults to `stun:stun.l.google.com:19302`. `opendyv run --ice-server stun:<host>[:<port>]` (repeatable, STUN only) replaces it. `--no-ice-servers` (`PeerConfig.ice_servers = vec![]`) uses none and gathers host candidates only, loopback included, for offline local use.

Skydive can reply with ink commands alone. In the
[18-second probe for issue #130](https://github.com/OttoOps/opendyv/issues/130#issuecomment-7754296584),
the client negotiated bidirectional audio. The client received drawing
commands without a remote audio track callback or a single Opus packet at
the receiver. Spoken replies remain unverified for this interaction mode.

The `--audio-summary` flag on `run` and `gui` reports local receive and playback
counts at disconnect. It adds no DataChannel events.

### Ultrawide video reception

On 2026-12-28 the default endpoint returned the correct color of a random
rectangle in a synthetic H.264 picture at the following boundaries. Each
trial used a fresh session, the same color-neutral prompt and a repeated
keyframe at 4 fps. No desktop, microphone or input executor was opened.
`input.accepted` alone was not evidence of video reception: some sessions
acknowledged the prompt and then closed after the first frame, with no
video-timestamped telemetry. Both sides of each boundary were retested.

| Source | Largest successful picture with even rounding | Next picture (closed) | Largest exact ratio | Next exact ratio (closed) |
| --- | --- | --- | --- | --- |
| 3440x1440 (43:18) | 3136x1312 | 3138x1314 | 3096x1296 | 3182x1332 |
| 5120x1440 (32:9) | 3840x1080 | 3842x1080 | 3840x1080 | 3904x1098 |

The 3440 sweep started at 3072 (success) and 3440 (closed), then tested
every even width from 3136 through 3152. Caps 3136 and 3137 both produced
3136x1312. The 5120 sweep started at 3584 and 3840 (success). The app's
OpenH264 path caps the long edge at 3840, so an independent libx264 probe
checked 3840 (success) and 5120, 4096, 3904, 3872, 3856, 3848 and 3842
(closed). An odd cap of 3841 also produced 3840x1080. A larger app cap
on this source still sends 3840x1080, not the failing picture.

Reproduce from the workspace root (the last command needs FFmpeg with
libx264). Omit `--live` for local encoding only. Live trials use the signed-in
account. `MATCH` means a correct color reply, `CLOSED` a disconnect, not
an explicit size error. These measurements do not establish the server's
internal limit or the resolution retained for inference.

```sh
cargo run -p opendyv-app --example resolution_probe -- --live 3440 3096 3136 3137 3138 3182
cargo run -p opendyv-app --example resolution_probe -- --live 5120 3584 3840
cargo run -p opendyv-app --example resolution_probe -- --live --x264 5120 3840 3841 3842 3904
```

### 4K video reception

On 2026-12-29 the same 4 fps color test with a synthetic 3840x2160 source
and OpenH264 returned the correct color in all three sessions at 2720x1530
(exactly 16:9). Both sessions at the next even width, 2722x1532, closed
after one frame. The next exact 16:9 size, 2752x1548, and native 3840x2160
also closed after one frame. These observations are not a service guarantee.

```sh
cargo run -p opendyv-app --example resolution_probe -- --live 3840 2720 2722 2752 3840
```

### Task recall after a video wait

On 2026-12-29, a synthetic desktop reproduced a spontaneous `ink` question
after a wait. Each trial opened a fresh live Skydive session, sent H.264
keyframes at 4 fps and asked for two random numbers: a reference in the task
and a receipt shown only after completion. The wait started on the first
button hit. No desktop, microphone or input executor was opened. This tests
the peer directly, without the MCP idle or written-reply timers.

With the K menu instructions in `session.context` and the task in one text
event, Skydive clicked Export, waited 20.19 s (82 frames sent before the
completion picture, including startup), then wrote **"What would you like me
to do?"** 1.72 s after that picture. No follow-up input was sent. The next
move came about 3 s after the question. In another trial with only a static
K button, it asked the same question and quoted the correct receipt but not
the reference. Some trials asked before clicking (`EARLY`); those are not
evidence of a wait-related failure.

| 3136x1312, working K menu, Export | Completed waits tested | First reply |
| --- | --- | --- |
| Task in text only | 20 s | Question, neither number |
| Task in both context and text | 10, 20, 30 s | Both numbers each time |
| Task in context only, no text event | 10, 20 s | Both numbers each time |

These are individual observations, not success rates or a fixed timeout.
Without K instructions, a 1280x720 installation retained both numbers at
40 s, while 3136x1312 sometimes went silent at 20 s. With a neutral follow-up
immediately after completion, the latter recalled both at 18 s but asked for
the original task at 20 s. At 2 fps it recalled both at 30 s but asked at
40 s. Ten seconds of preparation followed by a click and ten seconds of
waiting also succeeded. Neither elapsed time nor the total number of frames
alone identifies a threshold. The server's internal state is unknown.

Reproduce with the signed-in account (one live session per delay):

```sh
cargo run -p opendyv-app --example osd_probe -- --live --wait --wide --export --osd 10 20
cargo run -p opendyv-app --example osd_probe -- --live --wait --wide --export --osd --context 10 20
cargo run -p opendyv-app --example osd_probe -- --live --wait --wide --export --osd --context-only 10 20
```

`--osd` uses a snapshot of the K instructions and enables the synthetic menu
after completion. `--on-complete` and `--nudge` explicitly send a second
message immediately or after 20 s of silence; do not count those replies as
spontaneous. `MATCH` checks for both numbers, not exact formatting. `OTHER`
means neither number was found, not necessarily that the task was forgotten.
`TIMEOUT` is the probe's observation limit, not a disconnect. Duplicating
the task in both channels sometimes produced duplicate replies without K.
Context-only delivery starts work without `input.accepted` and remains
experimental. MCP now uses both channels: it appends the complete prompt to
`session.context` after any K menu, supervision and file instructions when
the combined context fits in 32,768 UTF-8 bytes. Otherwise it keeps the
existing context unchanged. Either way it sends the original text event once.

### Pacing a synthetic video wait

On 2026-12-29, `osd_probe` varied only the video pacing during the wait
after a click. It sampled the synthetic scene at a target 4 fps, using the
same pre-encoded keyframes at each rate. The first waiting picture and the
completion picture always bypassed throttling. `wait_frames` includes the
first but not the completion picture. Outside the wait, video stayed at
the normal rate. No follow-up message was sent.

- `--dedup` sends changed scenes and refreshes an unchanged scene after 2 s.
- `--adaptive` targets 4 fps for the first second, then 1 fps during motion
  and one refresh per 5 s after 2 s without change. A change after at least
  1 s of stillness wakes the stream on the next sample.
- `--pulse` moves a small progress indicator every 250 ms. The probe knows
  the animation step, not the amount of pixel change on a real desktop.

The export trials used the 4K display preset (2720x1530 **encoded**, not
native 3840x2160). The first six sent the task as text only. The last two
also supplied the task in context and used the synthetic K menu. Reply time
starts at the completion tick, not at the click.

| Scene | Wait | Pacing | Wait frames | Skipped | First reply | Reply time |
| --- | ---: | --- | ---: | ---: | --- | ---: |
| Still | 30 s | Fixed | 115 | 0 | Asked for task | 14.50 s |
| Still | 30 s | Dedup | 15 | 100 | MATCH | 0.51 s |
| Still | 30 s | Adaptive | 10 | 105 | MATCH | 0.66 s |
| Pulse | 30 s | Dedup | 115 | 0 | Asked for task | 16.56 s |
| Pulse | 30 s | Adaptive | 31 | 84 | MATCH | 0.60 s |
| Still | 120 s | Adaptive | 26 | 433 | MATCH | 0.74 s |
| Pulse, K + context | 60 s | Fixed | 230 | 0 | MATCH | 1.51 s |
| Pulse, K + context | 60 s | Adaptive | 60 | 170 | MATCH | 1.23 s |

The last trial also repeated the correct reply. Completion ticks occurred
0.10 to 0.27 s after the nominal wait. In a separate 3136x1312 report task
with the task in both channels and notes off, six numbers appeared only on
the first page. After a 30 s wait, all three sessions returned those numbers
and the new audit number in order. Fixed pacing (115 waiting frames) reopened
the first page once; dedup (15) and adaptive (9) did not reopen it.

Each row is **one** live session. Revisiting a page does not prove forgetting.
Sent frames are not a measurement of model tokens, and this does not establish
a context duration. Variable modes pass the elapsed gap as sample duration;
the experiment does not isolate transport timing from frame count. These
options only affect the probe. Desktop `mcp` uses a separate pixel-based
policy before H.264 encoding, after privacy processing and compositing.
It requires no knowledge of the progress indicator or completion time.
The local `four_k_preset_tracks` test selected 19 of 120 synthetic samples
at 2720x1530 with a rotating indicator, a clock-like change and a blinking
caret. It selected the first sample with a six-pixel check mark. This is
a deterministic frame selection test, not another live recall trial.
Use `mcp --fixed-fps` for a fixed-rate comparison.

Reproduce with the signed-in account (one session per delay):

```sh
cargo run -p opendyv-app --example osd_probe -- --live --wait --4k --export 30
cargo run -p opendyv-app --example osd_probe -- --live --wait --4k --export --dedup 30
cargo run -p opendyv-app --example osd_probe -- --live --wait --4k --export --adaptive 30 120
cargo run -p opendyv-app --example osd_probe -- --live --wait --4k --export --pulse --dedup 30
cargo run -p opendyv-app --example osd_probe -- --live --wait --4k --export --pulse --adaptive 30
cargo run -p opendyv-app --example osd_probe -- --live --wait --4k --export --osd --context --pulse 60
cargo run -p opendyv-app --example osd_probe -- --live --wait --4k --export --osd --context --pulse --adaptive 60
cargo run -p opendyv-app --example osd_probe -- --live --notes off
cargo run -p opendyv-app --example osd_probe -- --live --notes off --dedup
cargo run -p opendyv-app --example osd_probe -- --live --notes off --adaptive
```

## 4. DataChannel JSON Events (`SkydiveAppEvent`)

### Server -> Client
| `type` | Purpose |
| --- | --- |
| `session.created` | Confirms session ID matches WebRTC answer and signals readiness |
| `input.accepted` | Confirms receipt of client input / submission |
| `computer.commands` | Batch of desktop/drawing/task commands (`batch_seq`, `updates[]` with `command_id` and `op`: `begin`/`delta`/`ready`/`cancelled`; `command.type` is `"computer.<kind>"`) |
| `computer.label.updated` | Status/label text update (`label_id`, `title`) |
| `computer.safety.started` | Safety/guardian check started (`check_id`) |
| `computer.safety.finished` | Safety/guardian outcome (`check_id`, `outcome`: `allowed`/`blocked`/`cancelled`/`unavailable`, `explanation`) |
| `computer.inspect.started` | Desktop/UI inspection started |
| `tool.call` | Tool invocation (`call_id`, payload) |
| `telemetry.frame` | Inference token & frame timing metrics (`frame_id`, `input_video_capture_ntp_ms`, `metrics`, optional `frame_token_totals`) |
| `memory.update` | Sealed task/history state mutations (inline `update` or chunked `chunk`) |
| `memory.history.request` | Server requests paginated local history |
| `memory.attachment.request` / `.chunk` / `.unavailable` | Sealed attachment transfer |
| `audio_clear` | Interrupt/clear queued assistant audio playback |
| `error` | Protocol or service error (`code`, `message`, optional `param`) |
| `session.closed` | Session termination (`reason`: `client_closed`/`expired`/`protocol_error`/`server_closed`) |

A `delta` in `computer.commands` carries an `append` value whose shape depends on `field`.
For `"points"`, send an array of ink points, even for a single point. For `"text"`,
other fields, or an omitted `field`, send a string. A `ready` update carries the
complete command. If any update fails to decode, the client rejects the whole batch.

```json
{
  "type": "computer.commands",
  "batch_seq": 1,
  "updates": [
    {"command_id": "c", "op": "delta", "field": "points", "append": ["10,20"]},
    {"command_id": "c", "op": "delta", "field": "text", "append": "test"},
    {"command_id": "c", "op": "ready", "command": {"type": "computer.ink", "tool": "text1", "points": ["10,20"], "text": "test"}}
  ]
}
```

### Client -> Server
| `type` | Purpose |
| --- | --- |
| `input.text.append` | Send user prompt/message (`event_id`, `source: "typed"`, `text`, optional `submission_id`) |
| `computer.command.results` | Report executed command outcomes (`event_id`, `results[]` with `command_id`/`status`/`code` (omitted when `succeeded`; required and matching `^[a-z][a-z0-9._-]{0,31}$` when `failed`)/optional `output` on `succeeded`, optional `held_modifiers`) |
| `computer.input.nack` | Reject stale/conflicting command batch (`event_id`, `nack`, optional `held_modifiers`) |
| `tool.result.submit` | Submit tool execution result (`event_id`, `call_id`, `status`, `output`) |
| `audio_clear` | Interrupt/clear queued assistant audio playback (`{"type":"audio_clear"}`) |
| `telemetry.report` | Batched client startup/command/guardian telemetry (`event_id`, `records[]`) |

### Command result outputs

Static inspection of `Skydive.app` (`com.openai.sky.dive`, v26.1222.1002638,
commit `559411cb4ea59507c487f110ab3cbad1780654fb`) shows two valid `output`
objects on `status: "succeeded"` entries in `computer.command.results`:

- `{"review": "continued"}` or `{"review": "elapsed"}` for a completed `confirm`
  review.
- `{"canvases": [{"canvas_id": "...", "status": "open"}]}` for `canvas.list`,
  where each canvas `status` is `"open"` or `"closed"`.

Failed results and all other commands omit `output`. The serializer drops local
diagnostic strings such as `"dry-run"` or `"confirmed"`, and it drops other
JSON objects so the server does not reject the event with `invalid_event`.

When the user approves a Skydive `confirm` command, or when `--dry-run`
auto-approves it without injecting input, `opendyv` sends:

```json
{"command_id": "c1", "status": "succeeded", "output": {"review": "continued"}}
```

`opendyv` never sends `{"review": "elapsed"}` for an unanswered prompt because
Skydive treats `elapsed` as a succeeded review and continues the action. When
the user denies a Skydive `confirm` command or the confirmation is cancelled,
`opendyv` blocks the guarded action and sends `status: "failed"` with
`code: "confirmation_denied"` or `code: "confirmation_cancelled"` and no
`output`. `Skydive.app` sends `status: "interrupted"` with
`code: "review_cancelled"` when its timed review is cancelled or dismissed.
Local privacy confirmation gates send no `confirm` wire output. Live server
verification of both approved and denied `confirm` results against
`chatgpt.com/realtime/sd` remains separate from static inspection and offline
mock-peer tests.

### Privacy refusals

The client's privacy firewall (ADR-0005) checks every input command before
any input reaches the desktop, `--dry-run` included. A command it refuses
reports `status: "failed"` in `computer.command.results` with one of the
codes below and no `output`, and the client releases held keys and buttons.
On the client the result's error reads `blocked_by_privacy_policy:<code>`;
the wire `code` is `<code>` alone. No code carries a window title, app ID,
rule label, region or matched text. The client logs those, when it logs
them at all, only on its own machine.

| `code` | The firewall refused the command because |
| --- | --- |
| `curtain_active` | the privacy curtain is up, including after a screen lock |
| `mask_source_unavailable` | a required source failed or is unavailable, including unreadable password focus for `confirm_on_password_field` |
| `lens_paused` | the App Lens that `--app-lens` or `--workspace-lens` set is paused because its target is hidden, closed, on a workspace that isn't shown, or off the display |
| `lens_unanchored` | the App Lens streams a window that the XDG Desktop Portal shares on its own and never places on the desktop, so the session is watch-only and every command except `release` is refused. A refusal that the gate checks first, such as `curtain_active` or `lens_paused`, takes its place while it applies. `--app-lens portal` turns it on |
| `window_tracking_unavailable` | the policy or the App Lens needs window positions and the latest window snapshot is missing, failed, stale, or taken before the previous command's input settled, or the App Lens moved, resized or ended after the command's coordinates were mapped |
| `pointer_unknown` | the command acts at the pointer, a spatial rule is active, and the input backend can't read the pointer |
| `masked_region` | a point the command reaches is in a masked region, notification, hidden workspace or display, or under a mask the last frame drew |
| `outside_geofence` | a point the command reaches is outside the spotlight that `--spotlight` or `--geofence` set, or outside the App Lens, or a keyboard command would reach a focused window the App Lens doesn't hold |
| `denied_app` | the window under the point, or the focused window for keyboard input, is denied, outside the allowlist, or owned by one of those |
| `unknown_window` | that window opened during the session and is masked until the user accepts it |
| `self_window` | that window is the client's own and `mask_self` is on |
| `denied_hotkey` | the chord, with the keys already held, is a denied hotkey |
| `confirmation_denied` | a confirmation gate, `confirm_on_app_switch` or `confirm_on_terminal_type`, asked the user on the client's machine and the user declined |
| `confirmation_unavailable` | a confirmation gate had to ask and couldn't: no terminal or handler to ask, a key still held, too many asks for one command, or the target changed while the user answered |
| `release_uncertain` | an earlier release of held input failed, so every command except `release` is refused until a release succeeds |

The service doesn't take part in a confirmation gate's question, and no
wire event reports one. A refusal ends the batch as any failed command does.

## 5. Desktop & Drawing Commands (`Command.Kind`)

- **Pointer / Keyboard**: `move`, `click`, `drag`, `scroll`, `press`, `hold`, `hotkey`, `text`, `release`
- **Flow / Control**: `sleep`, `wait`, `stop`, `hangup`, `inspect`, `confirm`, `confirm.cancel`
- **Overlay / Ink**: `box`, `fill`, `rect`, `line`, `platter`, `circle`, `arc`, `polyline`, `label`, `canvas`, `canvas.list`, `ink`, `angle`, `annotations.clear`
- **Tasks**: `task.activate`, `task.dismiss`, `task.finish`

For `computer.ink`, each point in `points`, nested `ink.points`, or a point delta
can be a string such as `"10,20"`, a numeric pair such as `[10,20]`, or an object
such as `{"x":10,"y":20}`. The string must contain exactly two finite numbers
separated by one comma. A top-level ink command defaults to the `stroke` gesture
when it omits `gesture`.

An ink command with `tool: "eraser"` removes every drawing its path touches.
It removes each drawing whole and never splits a stroke. The path runs through
the eraser's points, and its width in picture pixels is `size`, else
`style.width`, else 20. The eraser touches a pen stroke, line or polyline along
its line. It touches a label, `text1` included, anywhere in the box its text
fills at the 20-pixel size the video uses. It touches a filled rectangle or
circle anywhere inside the shape, and an outline-only rectangle or circle only
on its outline. Fully transparent drawings never count. The client tests the
newest drawings first and skips any drawing that would take one command past
about 4 million line-segment comparisons, so that one eraser cannot stall the
session. A skipped drawing stays, and the log warns about it. The client
reports `overlay_updated` when the eraser removed a drawing, and succeeds
without a change when it removed none. The tools `bg` and `selection` still
fail with `unsupported_drawing`. This repository holds no reverse-engineered
notes on the macOS Skydive eraser, so whole-drawing erase is opendyv's own
choice, and nobody has checked it against the macOS app.
`session.computer.drawing.supported` is unchanged, since it names command kinds
such as `ink` and no ink tools.

Desktop pointer commands require numeric coordinates. The client rejects coordinate
strings in `move`, `click`, `drag`, and `scroll`, including in `at`, `from`, `to`,
`origin`, and `center`.

Once the client has sent video, `move`, `click`, and `drag` coordinates address
pixels of the last picture it sent, which can be smaller than the desktop. The client
moves the pointer to the desktop point under each pixel and scales relative offsets
by the same ratio. A point with both coordinates between `0` and `1` stays a fraction
of the display. Pixel coordinates in drawing commands address the same picture, and
the launcher preview, the desktop overlay window and the video draw them there. The eraser compares
points in pixels of that picture, so it treats a point between `0` and `1` as the
same fraction of the picture. Before the client sends video, the eraser uses the
display's own size as the picture size.
