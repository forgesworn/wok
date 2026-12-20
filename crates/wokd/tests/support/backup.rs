use super::*;
use std::process::Command;

#[tokio::test]
async fn live_backup_keeps_signed_grants_revocations_and_exact_event_ids_together() {
    let tmp = TempDir::new().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let data = tmp.path().join("live");
    let backup = tmp.path().join("backup");
    let dest = tmp.path().join("restore");
    let config = tmp.path().join("wokd.toml");
    let (keeper, guest, revoked, device) = (
        Keys::generate(),
        Keys::generate(),
        Keys::generate(),
        Keys::generate(),
    );
    let server = start(&data, &[&keeper]).await;
    let url = server.url.clone();
    std::fs::write(&config, config_text(&data, &[&keeper], &url, "")).unwrap();
    let room = "11".repeat(32);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut admin = member(&url, &keeper).await;
    let other_device = Keys::generate();
    for event in [
        room_grant(
            &keeper,
            &url,
            &room,
            &revoked,
            &other_device,
            now,
            "active",
            now + 3600,
        ),
        room_grant(
            &keeper,
            &url,
            &room,
            &revoked,
            &other_device,
            now + 1,
            "revoked",
            now + 3600,
        ),
        room_grant_named(
            &"42".repeat(16),
            &keeper,
            &url,
            &room,
            &guest,
            &device,
            now,
            "active",
            now + 3600,
        ),
    ] {
        assert_eq!(publish(&mut admin, &event).await[2], true);
    }
    let mut reader = member(&url, &guest).await;
    let before = room_note(&device, &room, "before");
    assert_eq!(publish(&mut reader, &before).await[2], true);
    assert!(
        Command::new(env!("CARGO_BIN_EXE_wokd"))
            .args(["backup", "--config"])
            .arg(&config)
            .arg("--to")
            .arg(&backup)
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(
        publish(&mut reader, &room_note(&device, &room, "after")).await[2],
        true
    );
    drop((admin, reader));
    server.stop().await;
    assert!(
        Command::new(env!("CARGO_BIN_EXE_wokd"))
            .args(["restore", "--from"])
            .arg(&backup)
            .arg("--data")
            .arg(&dest)
            .status()
            .unwrap()
            .success()
    );
    let server = restart(&dest, &[&keeper], &url).await;
    let mut reader = member(&url, &guest).await;
    let records = query(&mut reader, json!({"kinds":[1460],"#d":[room]}))
        .await
        .unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["id"], before.id.to_hex());
    let (mut denied, challenge) = connect(&url).await;
    assert_eq!(
        auth(&mut denied, &url, &challenge, &revoked).await[2],
        false
    );
    drop((reader, denied));
    server.stop().await;
}
