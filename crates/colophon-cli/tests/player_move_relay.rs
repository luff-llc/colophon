//! Continue the account.replace-player chain on a second reference home, from an empty directory.
//! Run with Bun and COLOPHON_HOME_WASM as in scripts/test-cli.sh:
//! cargo test -p colophon-cli --test player_move_relay -- --ignored
#![allow(clippy::unwrap_used)]

mod relay_support;

use colophon_cli::error::CliResult;
use colophon_cli::transport::{home_result, local_home, HttpRequest, Transport};
use colophon_cli::{args, commands};
use colophon_core::v05::engine::exchange::{Method, Response};
use relay_support::{env, start_peering, strs, ORIGIN, TOKEN};
use serde_json::{json, Value};
use std::cell::Cell;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SECOND: &str = "https://second.example";
const PODCASTS: &str = "listening.podcasts";

struct Homes(Box<dyn Transport>, Box<dyn Transport>, Rc<Cell<bool>>);
impl Transport for Homes {
    fn send(&mut self, request: &HttpRequest) -> Result<Response, String> {
        let target = if request.url.starts_with(SECOND) {
            &mut self.1
        } else {
            &mut self.0
        };
        let mut reply = target
            .send(request)
            .map_err(|e| format!("{:?} {}: {e}", request.method, request.url))?;
        // The other home may still be waiting for the primary to forward its signed head.
        // Only retry the same authority upload. Never supply the head from the client.
        if request.method == Method::Post && request.url.ends_with("/authority") {
            for _ in 0..60 {
                if reply.status != 421 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
                reply = target.send(request)?;
            }
        }
        if request.url.starts_with(SECOND)
            && reply.status == 403
            && home_result(&reply).as_deref() == Some("refused:revoked")
        {
            self.2.set(true);
        }
        Ok(reply)
    }
}

struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
#[ignore = "needs bun and the home module's wasm build"]
fn a_new_device_reads_the_mark_and_the_removed_players_position_from_the_new_home() {
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let root = std::env::temp_dir().join(format!("colophon-player-{tag}"));
    fs::create_dir(&root).unwrap();
    let tmp = Temp(root);
    let (owner, player, fresh) = (
        tmp.0.join("owner"),
        tmp.0.join("player"),
        tmp.0.join("fresh"),
    );
    let clock = tmp.0.join("clock");
    let now = Cell::new(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64,
    );
    let advance = |ms| {
        now.set(now.get() + ms);
        let next = clock.with_extension("next");
        fs::write(&next, now.get().to_string()).unwrap();
        fs::rename(next, &clock).unwrap();
    };
    advance(0);
    let routes = tmp.0.join("routes.json");
    let first = start_peering(&tmp.0.join("first"), ORIGIN, &clock, &routes, 0);
    let mut second = start_peering(&tmp.0.join("second"), SECOND, &clock, &routes, 0);
    let first_port = first.port;
    let revoked_at_second = Rc::new(Cell::new(false));
    let act = |dir: &Path, words: &[&str]| -> CliResult<Value> {
        advance(5_000);
        let mut e = env(dir, first_port);
        e.transport = Box::new(Homes(
            e.transport,
            local_home(SECOND, second.port.try_into().unwrap()),
            revoked_at_second.clone(),
        ));
        let time = now.get();
        e.clock = Box::new(move || time);
        let reply = commands::run(&mut e, &args::parse(&strs(words))?)?;
        assert_eq!(reply.exit, 0, "{words:?}: {}", reply.value);
        Ok(reply.value)
    };
    let run = |dir: &Path, words: &[&str]| {
        act(dir, words).unwrap_or_else(|e| panic!("{}: {e}", words[0]))
    };
    let marks = |dir: &Path| {
        run(
            dir,
            &["read", PODCASTS, "marks", r#"{"limit":200,"offset":0}"#],
        )["value"]["items"]
            .clone()
    };
    let episode = |dir: &Path| {
        run(dir, &["read", PODCASTS, "episode", r#"{"id":"ep"}"#])["value"]["value"].clone()
    };
    let note = |dir: &Path| {
        run(dir, &["read", PODCASTS, "note", r#"{"id":"moment"}"#])["value"]["value"].clone()
    };

    std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN);
    let made = run(&owner, &["create", "--home", ORIGIN]);
    let account = made["account"].as_str().unwrap();
    let original = made["home"].as_str().unwrap();
    run(
        &owner,
        &[
            "write",
            PODCASTS,
            "episode",
            r#"{"id":"ep","show":"s","title":"Two clocks"}"#,
        ],
    );
    run(
        &owner,
        &[
            "write",
            PODCASTS,
            "addNote",
            r#"{"id":"moment","episode":"ep","show":"s","seconds":754,"text":"Keep this moment"}"#,
        ],
    );
    let saved = marks(&owner);
    assert_eq!(saved[0]["note"], "Keep this moment");
    assert_eq!(saved[0]["place"], "12:34");
    assert_eq!(saved[0]["ref"]["anchor"]["seconds"], json!(754.0));
    let original_note = note(&owner);
    assert_eq!(original_note["note"]["seconds"], 754);
    assert!(!original_note["note"]["revision"]
        .as_str()
        .unwrap()
        .is_empty());

    let join = |dir: &Path, home: &str, label: &str, access: &str| {
        let asked = run(
            dir,
            &[
                "request",
                "--account",
                account,
                "--home",
                home,
                "--role",
                "device",
                "--label",
                label,
                access,
                PODCASTS,
            ],
        );
        let approved = run(
            &owner,
            &["approve", asked["request"].as_str().unwrap(), "--yes"],
        );
        assert_eq!(approved["approved"], asked["memberId"]);
        approved["approved"].as_str().unwrap().to_owned()
    };
    let member = join(&player, original, "Player", "--write");
    assert_eq!(marks(&player), saved);
    assert_eq!(note(&player), original_note);
    let posted = run(
        &player,
        &[
            "write",
            PODCASTS,
            "position",
            r#"{"id":"ep","show":"s","seconds":785}"#,
        ],
    );
    assert_eq!(posted["published"], true);
    let before = episode(&owner);
    assert_eq!(before["row"]["seconds"], json!(785.0));
    assert!(!before["heads"]["position"].is_null());
    run(&owner, &["revoke", &member]);
    let removed_at = |dir: &Path| {
        let members = run(dir, &["members"]);
        let player = members["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["member"]["id"] == member)
            .expect("removed player remains in the library history");
        player["member"]["revokedAt"].clone()
    };
    let revocation = removed_at(&owner);
    assert!(!revocation.is_null());
    let denied = act(
        &player,
        &[
            "write",
            PODCASTS,
            "position",
            r#"{"id":"ep","show":"s","seconds":800}"#,
        ],
    )
    .unwrap_err();
    assert_eq!(denied.reason(), "revoked");

    // A second local member misses the whole move. Only its companion on this
    // computer will have the newer history when the first home is gone.
    let missed = join(&owner, original, "Missed", "--read");
    let as_missed = |words: &[&str]| run(&owner, &[&["--as", "missed"][..], words].concat());
    let missed_status = || {
        let status = run(&owner, &["status"]);
        status["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["memberId"] == missed)
            .unwrap()
            .clone()
    };
    as_missed(&["sync"]);
    let last_sync = missed_status()["lastSyncMs"].as_i64().unwrap();
    assert_eq!(as_missed(&["address"])["home"], original);

    // This reader will miss the move too, without another member in its directory.
    let isolated = tmp.0.join("isolated");
    let existing = join(&isolated, original, "Isolated", "--read");
    assert_eq!(note(&isolated), original_note);

    // A reader that knows the new main home goes offline before the first one retires.
    let returning = tmp.0.join("returning");
    join(&returning, original, "Returning reader", "--read");
    assert_eq!(note(&returning), original_note);
    let replacement = format!("{SECOND}/v1/libraries/{account}");
    // Both slots are known before either home can see a peer. Only the transport addresses
    // change. Each relay signs and forwards its own heads through its scheduler.
    let local = |port| format!("http://127.0.0.1:{port}/v1/libraries/{account}");
    fs::write(
        &routes,
        json!({
            (original): local(first_port),
            (&replacement): local(second.port),
        })
        .to_string(),
    )
    .unwrap();
    // Allow each home change to take effect under the library's normal three-day delay.
    for change in [
        &["home", "add", SECOND][..],
        &["homes", "main", &replacement, "--yes"],
        &["homes", "remove", original, "--yes"],
    ] {
        run(&owner, change);
        advance(4 * 86_400_000);
        run(&owner, &["--as", "owner", "sync"]);
        run(&owner, &["--as", "owner", "sync"]);
        if change[1] == "main" {
            run(&returning, &["sync"]);
            let known = run(&returning, &["homes"]);
            assert!(known["syncFault"].is_null(), "{known}");
            assert_eq!(known["homes"].as_array().unwrap().len(), 2, "{known}");
            assert!(
                known["homes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|home| home["main"] == true
                        && home["endpoints"][0] == format!("{replacement}/")),
                "{known}"
            );
        }
    }
    std::env::remove_var("COLOPHON_PROVISION_TOKEN");
    let homes = run(&owner, &["homes"]);
    assert_eq!(homes["homes"].as_array().unwrap().len(), 1, "{homes}");
    assert_eq!(homes["homes"][0]["endpoints"][0], format!("{replacement}/"));
    // A successful client sync alone does not prove either relay forwarded anything.
    // The scheduler records a head digest only after its peer accepts the upload.
    for relay in [&first, &second] {
        let path = relay.dir.join("data").join(account).join("forward.json");
        let state: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let peers = state["peers"].as_object().unwrap();
        assert_eq!(peers.len(), 1);
        let head = peers.values().next().unwrap()["head"].as_str().unwrap();
        assert_eq!(head.len(), 64);
    }
    drop(first);
    assert_eq!(missed_status()["lastSyncMs"], last_sync);
    as_missed(&["sync"]);
    let recovered = as_missed(&["homes"]);
    assert!(recovered["syncFault"].is_null(), "{recovered}");
    assert_eq!(recovered["homes"], homes["homes"]);
    assert_eq!(
        as_missed(&["read", PODCASTS, "note", r#"{"id":"moment"}"#])["value"]["value"],
        original_note
    );
    assert_eq!(
        as_missed(&["read", PODCASTS, "episode", r#"{"id":"ep"}"#])["value"]["value"]["heads"]
            ["position"],
        before["heads"]["position"]
    );
    assert!(missed_status()["lastSyncMs"].as_i64().unwrap() > last_sync);
    let address = as_missed(&["address"]);
    assert_eq!(address["home"], replacement);
    assert_eq!(address["address"], format!("{account} {SECOND}"));
    assert_eq!(run(&owner, &["address"]), address);
    // Plain sync knows only the retired home. Supply the current address from another
    // device without copying its directory or asking the owner to admit a new member.
    assert_eq!(act(&isolated, &["sync"]).unwrap_err().reason(), "transport");
    let supplied = address["address"].as_str().unwrap();
    let other = format!("{} {SECOND}", "0".repeat(64));
    for invalid in [SECOND, other.as_str()] {
        assert_eq!(
            act(&isolated, &["sync", "--address", invalid])
                .unwrap_err()
                .reason(),
            "usage"
        );
    }
    assert_eq!(run(&isolated, &["address"])["home"], original);
    run(&isolated, &["sync", "--address", supplied]);
    assert_eq!(run(&isolated, &["address"]), address);
    let status = run(&isolated, &["status"]);
    assert_eq!(status["members"].as_array().unwrap().len(), 1);
    assert_eq!(status["members"][0]["memberId"], existing);
    assert_eq!(note(&isolated), original_note);
    assert_eq!(
        episode(&isolated)["heads"]["position"],
        before["heads"]["position"]
    );
    run(&returning, &["sync"]);
    let caught_up = run(&returning, &["homes"]);
    assert!(caught_up["syncFault"].is_null(), "{caught_up}");
    assert_eq!(caught_up["homes"], homes["homes"]);
    assert_eq!(note(&returning), original_note);
    assert_eq!(
        episode(&returning)["heads"]["position"],
        before["heads"]["position"]
    );

    // The original player never learned the replacement address. A second player joins
    // there, goes offline and misses its own removal. Its next sync must reach that home.
    let offline = tmp.0.join("offline");
    let removed = join(&offline, &replacement, "Offline player", "--read");
    assert_ne!(removed, member);
    assert_eq!(note(&offline), original_note);
    assert_eq!(
        episode(&offline)["heads"]["position"],
        before["heads"]["position"]
    );
    run(&owner, &["revoke", &removed]);

    // Only the owner approves the request. No member directory is copied to the new device.
    assert!(!fresh.exists());
    let invite = colophon_cli::join::parse_invite(address["address"].as_str().unwrap()).unwrap();
    let reader = join(&fresh, &invite.home, "Reader", "--read");
    assert_ne!(reader, member);
    assert_ne!(reader, missed);
    // The reader has only requested access. Restart before its first sync, with no further
    // owner calls that could put missing records back on the replacement home.
    second.child.kill().unwrap();
    second.child.wait().unwrap();
    let restarted = start_peering(&second.dir, SECOND, &clock, &routes, second.port);
    assert_eq!(restarted.port, second.port);
    // The original writer now has the current address too. Its old grant stays revoked.
    revoked_at_second.set(false);
    let denied = act(&player, &["sync", "--address", supplied]).unwrap_err();
    assert_eq!(denied.reason(), "revoked");
    assert!(
        revoked_at_second.get(),
        "the replacement must refuse the original writer"
    );
    assert_eq!(run(&player, &["address"])["home"], original);
    revoked_at_second.set(false);
    let denied = act(&offline, &["sync"]).unwrap_err();
    assert_eq!(denied.reason(), "revoked");
    assert!(
        revoked_at_second.get(),
        "the restarted home must refuse the sync"
    );
    assert_eq!(marks(&fresh), saved);
    assert_eq!(note(&fresh), original_note);
    let after = episode(&fresh);
    assert_eq!(after["row"]["seconds"], json!(785.0));
    assert_eq!(after["heads"]["position"], before["heads"]["position"]);
    assert_eq!(removed_at(&fresh), revocation);
}
