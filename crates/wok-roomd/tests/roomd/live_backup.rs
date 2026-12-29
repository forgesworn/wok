use super::*;

async fn bytes(node: &Node) -> u64 {
    command(&node.socket(), json!({"v":1,"op":"status"}))
        .await
        .unwrap()["result"]["usedBytes"]
        .as_u64()
        .unwrap()
}

#[tokio::test]
async fn live_backup_preserves_room_isolation_and_closed_rooms_but_requires_fresh_sync() {
    let node = Node::new();
    let daemon = node.start().await;
    let (a, b, closed) = ("01".repeat(32), "02".repeat(32), "03".repeat(32));
    let (inviter, alice, bob) = (Keys::generate(), Keys::generate(), Keys::generate());
    let mut state = snapshot(&a, &inviter, &alice);
    let more = snapshot(&b, &inviter, &bob);
    for key in ["rooms", "grants"] {
        state[key]
            .as_array_mut()
            .unwrap()
            .push(more[key][0].clone());
    }
    sync(&node, &state).await;
    let mut first = open(&node, &a, &alice, 0).await;
    let mut second = open(&node, &b, &bob, 1).await;
    let (one, two) = (message(&alice, 1), message(&bob, 2));
    publish(&mut first, &one).await;
    publish(&mut second, &two).await;
    assert_eq!(
        command(&node.socket(), json!({"v":1,"op":"purge","room":closed}))
            .await
            .unwrap()["ok"],
        true
    );
    let charged = bytes(&node).await;
    assert!(charged > 0);
    let backup = node.private().join("backup");
    assert!(
        spawn(
            Command::new(env!("CARGO_BIN_EXE_wok-roomd"))
                .args(["backup", "--data"])
                .arg(node.private().join("rooms"))
                .arg("--to")
                .arg(&backup)
        )
        .wait()
        .unwrap()
        .success()
    );
    publish(&mut first, &message(&alice, 3)).await;
    assert!(bytes(&node).await > charged);
    drop((first, second));
    daemon.signal("-TERM");
    assert!(daemon.wait().success());

    let restored = Node::new();
    assert!(
        spawn(
            Command::new(env!("CARGO_BIN_EXE_wok-roomd"))
                .args(["restore", "--from"])
                .arg(&backup)
                .arg("--data")
                .arg(restored.private().join("rooms"))
        )
        .wait()
        .unwrap()
        .success()
    );
    let _relay = restored.start().await;
    assert_eq!(bytes(&restored).await, charged);
    assert_eq!(login(&restored, &a, &alice).await[2], false);
    assert_eq!(
        command(&restored.socket(), snapshot(&closed, &inviter, &alice))
            .await
            .unwrap()["error"],
        "room closed"
    );
    sync(&restored, &state).await;
    assert_eq!(login(&restored, &b, &alice).await[2], false);
    let mut first = open(&restored, &a, &alice, 2).await;
    let mut second = open(&restored, &b, &bob, 3).await;
    assert_eq!(
        history(&mut first).await,
        [one.id.to_hex()].into_iter().collect()
    );
    assert_eq!(
        history(&mut second).await,
        [two.id.to_hex()].into_iter().collect()
    );
}
