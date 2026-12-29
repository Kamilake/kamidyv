use std::process::Command;
use std::time::Duration;

use anyhow::{Result, ensure};
use opendyv_auth::resolve_credentials;
use opendyv_platform::capture::EncodedVideoFrame;
use opendyv_platform::{DisplayInfo, H264ScreenCapturer};
use opendyv_protocol::{CommandUpdateOp, ServerEvent};
use opendyv_transceiver::{SessionConfig, SkydiveSession};
use tokio::time::{Instant, interval, timeout};

fn x264(source: &DisplayInfo, cap: u32, rgb: [u8; 3]) -> Result<EncodedVideoFrame> {
    let width = cap.min(source.width) & !1;
    let height = ((width * (source.height / 2) + source.width / 2) / source.width) * 2;
    let [red, green, blue] = rgb;
    let pattern = format!(
        "color=white:s={width}x{height}:r=4,drawbox=x=iw/4:y=ih/4:w=iw/2:h=ih/2:color=0x{red:02x}{green:02x}{blue:02x}:t=fill"
    );
    let output = Command::new("ffmpeg")
        .args(["-nostdin", "-v", "error", "-f", "lavfi", "-i", &pattern, "-frames:v", "1", "-c:v", "libx264"])
        .args(["-pix_fmt", "yuv420p", "-profile:v", "baseline", "-level:v", "5.1", "-f", "h264", "pipe:1"])
        .output()?;
    ensure!(output.status.success() && !output.stdout.is_empty(), "ffmpeg failed");
    Ok(EncodedVideoFrame {
        annex_b: output.stdout.into(),
        width,
        height,
        is_keyframe: true,
        captured_at: std::time::Instant::now(),
        duration: Duration::from_millis(250),
        protect_epoch: 0,
        fail_closed: None,
    })
}

fn native(display: DisplayInfo, cap: u32, rgb: [u8; 3]) -> Result<EncodedVideoFrame> {
    let width = display.width as usize;
    let height = display.height as usize;
    let mut rgba = vec![255; width * height * 4];
    for row in rgba.chunks_exact_mut(width * 4).skip(height / 4).take(height / 2) {
        for pixel in &mut row.as_chunks_mut::<4>().0[width / 4..3 * width / 4] {
            pixel[..3].copy_from_slice(&rgb);
        }
    }
    let mut video = H264ScreenCapturer::from_rgba_frames(display, vec![rgba], cap, 4)?;
    Ok(video.capture_and_encode()?)
}

async fn observe(session: &mut SkydiveSession, frame: &EncodedVideoFrame, color: &str) -> Result<&'static str> {
    session.send_text("What color is the rectangle in the center of the screen? Reply only with the English color name using ink text. Do nothing else.").await?;
    let mut tick = interval(Duration::from_millis(250));
    let mut sent = 0;
    let mut telemetry = 0;
    let mut accepted = false;
    loop {
        tokio::select! {
            _ = tick.tick() => {
                session.push_video_frame(frame.annex_b.clone(), Duration::from_millis(250)).await?;
                sent += 1;
            }
            event = session.next_event() => match event {
                Some(ServerEvent::InputAccepted { .. }) => accepted = true,
                Some(ServerEvent::TelemetryFrame(info)) => telemetry += usize::from(info.input_video_capture_ntp_ms.is_some()),
                Some(ServerEvent::ComputerCommands { updates, .. }) => {
                    for update in updates {
                        if update.op == CommandUpdateOp::Ready && let Some(command) = update.command {
                            let text = command.ink.and_then(|ink| ink.text).or(command.text);
                            if let Some(text) = text {
                                return Ok(if text.trim().eq_ignore_ascii_case(color) { "MATCH" } else { "OTHER" });
                            }
                        }
                    }
                }
                Some(ServerEvent::Error { .. }) => return Ok("ERROR"),
                Some(ServerEvent::SessionClosed { .. }) | None => {
                    println!("  closed accepted={accepted} sent={sent} telemetry={telemetry}");
                    return Ok("CLOSED");
                }
                _ => {}
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1).peekable();
    let live = args.next_if(|arg| arg == "--live").is_some();
    let external = args.next_if(|arg| arg == "--x264").is_some();
    let width: u32 = args.next().expect("source width").parse()?;
    let height = match width {
        3440 | 5120 => 1440,
        3840 => 2160,
        _ => anyhow::bail!("expected source width 3440, 3840 or 5120"),
    };
    let display =
        DisplayInfo { id: 1, name: "Synthetic".into(), x: 0, y: 0, width, height, scale_factor: 1.0, is_primary: true };
    for arg in args {
        let cap: u32 = arg.parse()?;
        let (color, rgb) = match uuid::Uuid::new_v4().as_bytes()[0] % 3 {
            0 => ("red", [230, 0, 0]),
            1 => ("green", [0, 190, 0]),
            _ => ("blue", [0, 0, 220]),
        };
        ensure!((16..=width).contains(&cap));
        let frame = if external { x264(&display, cap, rgb)? } else { native(display.clone(), cap, rgb)? };
        ensure!(frame.is_keyframe && !frame.annex_b.is_empty());
        println!("{width} cap={cap} encoded={}x{}", frame.width, frame.height);
        if live {
            let creds = resolve_credentials().await?;
            let mut session = SkydiveSession::connect(&creds, SessionConfig::default()).await?;
            let started = Instant::now();
            let outcome = timeout(Duration::from_secs(20), observe(&mut session, &frame, color)).await;
            let elapsed = started.elapsed();
            session.close().await?;
            let status = outcome.unwrap_or(Ok("TIMEOUT"))?;
            println!("  {status} {elapsed:.2?}");
            ensure!(matches!(status, "MATCH" | "CLOSED"), "inconclusive");
        }
    }
    Ok(())
}
