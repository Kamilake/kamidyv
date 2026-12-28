use super::*;

#[tokio::test]
async fn a_pause_cancels_stale_commands_and_holds_their_results_until_resume() {
    let (events, rx) = mpsc::channel(8);
    let (mut session, _closed) = FakeSession::new(rx);
    let mut reported = session.results_watcher();
    let results = Arc::clone(&session.sent_results);
    let runner = FakeRunner::default();
    let (pause, paused) = watch::channel(false);
    let (mut config, mut observed) = observed_config();
    config.pause = Some(paused);
    let (_input, mut input) = mpsc::channel(1);
    let batch = |seq, id: &str, commands: [&str; 2]| {
        let update = |(i, dsl): (usize, &str)| ready_update(&format!("{id}{i}"), parse_dsl_line(dsl).unwrap());
        super::commands(seq, commands.into_iter().enumerate().map(update).collect())
    };
    events.send(batch(1, "old", ["sleep 10000", "click 10,10"])).await.unwrap();

    let overlay = OverlayState::new();
    let mut frames = mpsc::channel(1).1;
    let run = run_event_loop_with_config(
        &mut session,
        &runner,
        &overlay,
        None,
        None,
        &mut frames,
        &mut input,
        config,
        std::future::pending::<()>(),
    );
    let drive = async {
        while !runner.executed.lock().unwrap().contains(&CommandKind::Sleep) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        pause.send_replace(true);
        while !matches!(observed.recv().await.unwrap(), SessionEvent::Paused(true)) {}
        events.send(batch(2, "queued", ["click 20,20", "click 30,30"])).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(results.lock().unwrap().is_empty(), "results must wait for the resume");
        assert_eq!(*runner.executed.lock().unwrap(), [CommandKind::Sleep]);
        assert!(runner.release_calls.load(Ordering::SeqCst) > 0);

        pause.send_replace(false);
        reported.wait_for(|&count| count >= 2).await.unwrap();
        assert_eq!(*runner.executed.lock().unwrap(), [CommandKind::Sleep]);
        assert!(results.lock().unwrap().iter().flat_map(|(_, batch)| batch).all(|result| !result.ok));

        events.send(batch(3, "new", ["click 40,40", "click 50,50"])).await.unwrap();
        reported.wait_for(|&count| count >= 3).await.unwrap();
        assert!(results.lock().unwrap().last().unwrap().1.iter().all(|result| result.ok));
        drop(events);
    };
    let (ended, ()) = tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(run, drive) }).await.unwrap();
    ended.unwrap();
    assert_eq!(*session.sent_texts.lock().unwrap(), [RESUMED_PROMPT]);
}

#[test]
fn supervision_keeps_the_users_own_context() {
    assert_eq!(supervised_context(None), SUPERVISED_CONTEXT);
    assert_eq!(supervised_context(Some("Use Edge.".into())), format!("{SUPERVISED_CONTEXT}\n\nUse Edge."));
}

#[tokio::test]
async fn a_paused_session_can_still_be_cancelled() {
    let (_events, rx) = mpsc::channel(1);
    let (mut session, _closed) = FakeSession::new(rx);
    let (_pause, paused) = watch::channel(true);
    let config = EventLoopConfig { pause: Some(paused), quiet_stdout: true, ..Default::default() };
    let (_input, mut input) = mpsc::channel(1);
    let run = run_event_loop_with_config(
        &mut session,
        &FakeRunner::default(),
        &OverlayState::new(),
        None,
        None,
        &mut mpsc::channel(1).1,
        &mut input,
        config,
        tokio::time::sleep(Duration::from_millis(50)),
    )
    .await;
    run.unwrap();
}
