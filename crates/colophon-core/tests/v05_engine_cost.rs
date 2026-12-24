//! What the engine costs, opt in: `cargo test -p colophon-core --release --test v05_engine_cost
//! -- --ignored --nocapture`. For N = 1,000, 10,000 and 100,000 held records (`COST_SIZES`, a
//! comma-separated list, picks others) it prints cold open, resumed open, one write, a refresh
//! adding 100 records, a first sync from a home (up to 10,000 records) and a live write with
//! 2,000 slots, each as signature checks, decryptions, fold applications, wall time and the
//! resident set of the process, with the bytes the account holds, computed. Nothing here
//! asserts a time; the assertions are the counts that must not depend on N.
#![allow(clippy::unwrap_used, clippy::too_many_arguments)]
#[path = "v05_engine_support/mod.rs"]
mod support;
use colophon_core::v05::engine::{Engine, EngineStats};
use serde_json::json;
use std::time::Instant;
use support::*;

const NOW: i64 = T0 + 3 * HOUR;
const NS: &str = "notes";

/// The resident set of this process in MiB, from `ps` (portable to macOS and Linux).
/// Counts the bytes live on the heap, so one engine's memory can be read as a difference (RSS never shrinks).
struct Counting;
static LIVE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
// SAFETY: forwards every call to the system allocator unchanged and only counts sizes.
unsafe impl std::alloc::GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: std::alloc::Layout) -> *mut u8 {
        LIVE.fetch_add(l.size(), std::sync::atomic::Ordering::Relaxed);
        unsafe { std::alloc::System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: std::alloc::Layout) {
        LIVE.fetch_sub(l.size(), std::sync::atomic::Ordering::Relaxed);
        unsafe { std::alloc::System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: std::alloc::Layout, n: usize) -> *mut u8 {
        LIVE.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
        LIVE.fetch_sub(l.size(), std::sync::atomic::Ordering::Relaxed);
        unsafe { std::alloc::System.realloc(p, l, n) }
    }
}
#[global_allocator]
static ALLOC: Counting = Counting;
fn live_mib() -> f64 {
    LIVE.load(std::sync::atomic::Ordering::Relaxed) as f64 / (1024.0 * 1024.0)
}
fn rss_mib() -> f64 {
    std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.trim().parse::<f64>().ok())
        .map_or(0.0, |kib| kib / 1024.0)
}

fn row(label: &str, before: &EngineStats, after: &EngineStats, t: Instant) {
    println!(
        "  {label:<34} {:>9.1} ms  sig {:>6}  dec {:>6}  fold {:>6}  walked {:>6}  rss {:>7.1} MiB",
        t.elapsed().as_secs_f64() * 1e3,
        after.signatures_verified - before.signatures_verified,
        after.payloads_decrypted - before.payloads_decrypted,
        after.folds_applied_last,
        after.walked_last,
        rss_mib(),
    );
}

fn run(n: usize) {
    println!("N = {n}");
    let (mut s, ids) = setup(NS, &[("Writer", 31, "write")]);
    let writer = ids[0].clone();
    let src = device_source(&s);
    let mut host = std::mem::replace(&mut s.f.host, Host::new());
    let mut e = member_engine(&s.f, &host, &src, &writer, NOW);
    let t = Instant::now();
    for i in 0..n {
        engine_write(
            &mut e,
            &mut host,
            &src,
            NS,
            "createNotebook",
            json!({"id": format!("n{i}"), "title": format!("Notebook {i}")}),
        );
    }
    println!(
        "  (building {n} records by {n} writes took {:.1} s)",
        t.elapsed().as_secs_f64()
    );
    let t = Instant::now();
    let saved = e.save([1; 32]).unwrap();
    println!(
        "  first save of {n} records                {:>7.1} ms",
        t.elapsed().as_secs_f64() * 1000.0
    );
    let mem = saved.parts.values().map(Vec::len).sum::<usize>() + saved.checkpoint.len();

    // Cold open.
    let t = Instant::now();
    let cold = member_engine(&s.f, &host, &src, &writer, NOW);
    row(
        "cold open + unlock + load",
        &EngineStats::default(),
        &cold.stats(),
        t,
    );
    let held = cold.account().held_bytes();
    println!(
        "  held by the account: {} B envelopes + {} B plaintext + {} B fold = {:.0} B per record",
        held.records,
        held.plaintext,
        held.folds,
        (held.records + held.plaintext + held.folds) as f64 / n as f64,
    );
    drop(cold);
    // Resumed open, nothing new.
    let memory = std::env::var("COST_MEMORY").is_ok();
    let mut e = Some(e);
    if memory {
        e = None;
    }
    let live_before = live_mib();
    let t = Instant::now();
    let mut r = Engine::open(
        src.clone(),
        src.listing(),
        colophon_core::v05::account::Identity::Member(writer.clone()),
        colophon_core::v05::engine::EngineOptions::new(s.f.account.id().as_str(), DEVICE_KEY)
            .with_modules(support::data_modules::registry()),
        Some(&saved),
        NOW,
    )
    .unwrap();
    let t_open = t.elapsed();
    let steps = r.begin_unlock_epochs();
    r.unlock_epochs_before_load(host.answer_epochs(&writer, steps))
        .unwrap();
    let t_keys = t.elapsed();
    let early = r.query_saved(NS, "notebooks", json!({})).unwrap();
    let t_first = t.elapsed();
    r.load().unwrap();
    let after = r.query(NS, "notebooks", json!({})).unwrap();
    assert_eq!(
        early, after,
        "the first rows from the saved fold are the rows after the load"
    );
    println!(
        "  first rows before the load           {:>7.1} ms  (open {:.1} ms + keys {:.1} ms + query {:.1} ms; load after {:.1} ms)",
        t_first.as_secs_f64() * 1000.0,
        t_open.as_secs_f64() * 1000.0,
        (t_keys - t_open).as_secs_f64() * 1000.0,
        (t_first - t_keys).as_secs_f64() * 1000.0,
        (t.elapsed() - t_first).as_secs_f64() * 1000.0,
    );
    if memory {
        // Only the resumed engine is new since `rss_before` (the writer's engine was dropped before it opened).
        println!(
            "  one resumed, loaded engine holds about {:.1} MiB ({:.1} KiB per record)",
            live_mib() - live_before,
            (live_mib() - live_before) * 1024.0 / n as f64
        );
        return;
    }
    let mut e = e.expect("the writer's engine");
    let _ = &mut e;
    row(
        "resumed open (nothing new)",
        &EngineStats::default(),
        &r.stats(),
        t,
    );
    assert_eq!(r.stats().signatures_verified, 0);
    assert_eq!(r.stats().folds_applied_last, 0);
    // One write.
    let before = r.stats();
    let t = Instant::now();
    engine_write(
        &mut r,
        &mut host,
        &src,
        NS,
        "createNotebook",
        json!({"id": "one", "title": "One"}),
    );
    row("one write (prepare + finish)", &before, &r.stats(), t);
    assert!(r.stats().signatures_verified - before.signatures_verified <= 2);
    // What a save after one write puts on disk: the parts the last save did not have, plus the header.
    let mut last = saved.clone();
    for i in 0..3u8 {
        if i > 0 {
            let id = format!("one{i}");
            engine_write(
                &mut r,
                &mut host,
                &src,
                NS,
                "createNotebook",
                json!({"id": id, "title": "One"}),
            );
        }
        let t = Instant::now();
        let next = r.save([9 + i; 32]).unwrap();
        let new: usize = next
            .parts
            .iter()
            .filter(|(k, _)| !last.parts.contains_key(*k))
            .map(|(_, v)| v.len())
            .sum();
        println!(
            "  save after one write: {:>7.1} ms, {} KiB new parts + {} KiB header + {} KiB verifier ({} parts)",
            t.elapsed().as_secs_f64() * 1000.0,
            new / 1024,
            next.checkpoint.len() / 1024,
            next.verifier.len() / 1024,
            next.parts.len()
        );
        last = next;
    }
    // A refresh adding 100 records (written by another session of the same writer's chain).
    let mut other = member_engine(&s.f, &host, &src, &writer, NOW);
    let other_src = src.clone();
    for i in 0..100 {
        engine_write(
            &mut other,
            &mut host,
            &other_src,
            NS,
            "createNotebook",
            json!({"id": format!("m{i}"), "title": "M"}),
        );
    }
    let before = r.stats();
    let t = Instant::now();
    r.refresh(src.listing()).unwrap();
    row("refresh adding 100 records", &before, &r.stats(), t);
    assert_eq!(
        r.stats().signatures_verified - before.signatures_verified,
        100
    );

    // First sync from a home that holds everything (measured up to 10,000 records).
    if n <= 10_000 {
        let mut files = 0;
        for p in src.listing() {
            if p.starts_with("ops/") {
                s.sim.files.insert(p.clone(), src.get(&p).unwrap());
                s.sim.log.push(p);
                files += 1;
            }
        }
        let fresh_src = device_source(&s);
        let mut fresh = member_engine(&s.f, &host, &fresh_src, &writer, NOW);
        let home = s.home.clone();
        let before = fresh.stats();
        let t = Instant::now();
        let faults = sync_pass(
            &mut fresh,
            &fresh_src,
            &home,
            &mut s.sim,
            &host,
            NOW + 1_000,
        );
        row(
            &format!("first sync of {files} records"),
            &before,
            &fresh.stats(),
            t,
        );
        assert!(
            faults
                .iter()
                .all(|f| matches!(f, colophon_core::v05::engine::exchange::Fault::More { .. })),
            "{faults:?}"
        );
    }

    println!("  sealed checkpoint: {} KiB for {n} records", mem / 1024);
}

fn live(slots: usize) {
    let (mut s, ids) = setup("listening.podcasts", &[("Phone", 31, "write")]);
    let id = ids[0].clone();
    let src = device_source(&s);
    let mut host = std::mem::replace(&mut s.f.host, Host::new());
    let mut e = member_engine(&s.f, &host, &src, &id, NOW);
    engine_write(
        &mut e,
        &mut host,
        &src,
        "listening.podcasts",
        "follow",
        json!({"id": "show", "url": "https://example.org/f", "title": "T"}),
    );
    let t = Instant::now();
    for i in 0..slots {
        engine_live(
            &mut e,
            &mut host,
            &src,
            json!({"id": format!("ep{i}"), "show": "show", "seconds": 1.0}),
        );
    }
    println!(
        "L = {slots} live slots (built in {:.1} s)",
        t.elapsed().as_secs_f64()
    );
    let before = e.stats();
    let t = Instant::now();
    engine_live(
        &mut e,
        &mut host,
        &src,
        json!({"id": "ep0", "show": "show", "seconds": 2.0}),
    );
    row("one live write", &before, &e.stats(), t);
}

/// What real sessions do besides one write in the busiest namespace: a write in a second
/// namespace (a lower clock), a record merged from another device (it sorts before the last
/// one), an immutable write once a live slot is held, and a live position update.
fn sessions(n: usize) {
    const SCRATCH: &str = "scratch";
    const LISTEN: &str = "listening.podcasts";
    println!("N = {n} (sessions)");
    let mut f = create(&[LISTEN, NS, SCRATCH]);
    let both = terms_for(&[(NS, "write"), (SCRATCH, "write"), (LISTEN, "write")]);
    let a = f.host.identity(31);
    let b = f.host.identity(32);
    admit(&mut f, &a, "A", "device", both.clone(), both.clone());
    admit(&mut f, &b, "B", "device", both.clone(), both);
    let src = MemSource::new();
    src.store_account(&f.account);
    let mut host = std::mem::replace(&mut f.host, Host::new());
    let mut ea = member_engine(&f, &host, &src, &a, NOW);
    let mut eb = member_engine(&f, &host, &src, &b, NOW);
    for i in 0..n {
        engine_write(
            &mut ea,
            &mut host,
            &src,
            NS,
            "createNotebook",
            json!({"id": format!("n{i}"), "title": format!("Notebook {i}")}),
        );
    }
    let before = ea.stats();
    let t = Instant::now();
    engine_write(
        &mut ea,
        &mut host,
        &src,
        SCRATCH,
        "createNotebook",
        json!({"id": "s1", "title": "S"}),
    );
    row("write in a second namespace", &before, &ea.stats(), t);
    // Another device wrote at a low clock; this one merges it.
    engine_write(
        &mut eb,
        &mut host,
        &src,
        NS,
        "createNotebook",
        json!({"id": "b1", "title": "B"}),
    );
    let before = ea.stats();
    let t = Instant::now();
    ea.refresh(src.listing()).unwrap();
    row("late record, device far behind", &before, &ea.stats(), t);
    let before = ea.stats();
    let t = Instant::now();
    ea.refresh(src.listing()).unwrap();
    row("refresh, nothing new", &before, &ea.stats(), t);
    // A device a few records behind: its record sorts before the last three.
    for i in 0..5 {
        engine_write(
            &mut ea,
            &mut host,
            &src,
            NS,
            "createNotebook",
            json!({"id": format!("x{i}"), "title": "X"}),
        );
    }
    eb.refresh(src.listing()).unwrap();
    for i in 0..3 {
        engine_write(
            &mut ea,
            &mut host,
            &src,
            NS,
            "createNotebook",
            json!({"id": format!("y{i}"), "title": "Y"}),
        );
    }
    engine_write(
        &mut eb,
        &mut host,
        &src,
        NS,
        "createNotebook",
        json!({"id": "b2", "title": "B"}),
    );
    let before = ea.stats();
    let t = Instant::now();
    ea.refresh(src.listing()).unwrap();
    row(
        "late record, device nearly current",
        &before,
        &ea.stats(),
        t,
    );
    // A live slot is held.
    engine_write(
        &mut ea,
        &mut host,
        &src,
        LISTEN,
        "follow",
        json!({"id": "show", "url": "https://example.org/f", "title": "T"}),
    );
    engine_live(
        &mut ea,
        &mut host,
        &src,
        json!({"id": "ep0", "show": "show", "seconds": 1.0}),
    );
    let before = ea.stats();
    let t = Instant::now();
    engine_write(
        &mut ea,
        &mut host,
        &src,
        NS,
        "createNotebook",
        json!({"id": "after", "title": "A"}),
    );
    row("immutable write, live slot held", &before, &ea.stats(), t);
    let before = ea.stats();
    let t = Instant::now();
    engine_live(
        &mut ea,
        &mut host,
        &src,
        json!({"id": "ep0", "show": "show", "seconds": 2.0}),
    );
    row("live position update", &before, &ea.stats(), t);
    // The clock moves a second.
    let before = ea.stats();
    let t = Instant::now();
    ea.advance(NOW + 1_000).unwrap();
    row("advance one second", &before, &ea.stats(), t);
}

/// The listening app's realistic session: N durable records in the listening namespace, a
/// position written, then a durable action, then another position (a live head before a durable
/// operation). The live update and the view that follows it, five times.
fn listening_session(n: usize) {
    const LISTEN: &str = "listening.podcasts";
    println!("N = {n} (listening, live heads before durable operations)");
    let (mut s, ids) = setup(LISTEN, &[("Phone", 31, "write")]);
    let id = ids[0].clone();
    let src = device_source(&s);
    let mut host = std::mem::replace(&mut s.f.host, Host::new());
    let mut e = member_engine(&s.f, &host, &src, &id, NOW);
    engine_write(
        &mut e,
        &mut host,
        &src,
        LISTEN,
        "follow",
        json!({"id": "show", "url": "https://example.org/f", "title": "T"}),
    );
    for i in 0..n {
        engine_write(
            &mut e,
            &mut host,
            &src,
            LISTEN,
            "follow",
            json!({"id": format!("f{i}"), "url": "https://example.org/f", "title": "T"}),
        );
    }
    for k in 0..6 {
        // A position, then a durable action: the head sits before a durable operation.
        engine_live(
            &mut e,
            &mut host,
            &src,
            json!({"id": "ep0", "show": "show", "seconds": k as f64}),
        );
        engine_write(
            &mut e,
            &mut host,
            &src,
            LISTEN,
            "follow",
            json!({"id": format!("g{k}"), "url": "https://example.org/f", "title": "T"}),
        );
        let before = e.stats();
        let t = Instant::now();
        engine_live(
            &mut e,
            &mut host,
            &src,
            json!({"id": "ep0", "show": "show", "seconds": 100.0 + k as f64}),
        );
        row("live update (head before ops)", &before, &e.stats(), t);
        let t = Instant::now();
        let v = e.view(LISTEN).unwrap();
        let ms = t.elapsed().as_secs_f64() * 1e3;
        drop(v);
        println!("  {:<34} {:>9.1} ms", "view after the live update", ms);
        let t = Instant::now();
        let r = e.revision(LISTEN);
        println!(
            "  {:<34} {:>9.3} ms (token {})",
            "change token",
            t.elapsed().as_secs_f64() * 1e3,
            r
        );
        let t = Instant::now();
        let q = e.query(LISTEN, "read", json!({})).unwrap();
        drop(q);
        println!(
            "  {:<34} {:>9.1} ms",
            "query, same state (cached)",
            t.elapsed().as_secs_f64() * 1e3
        );
    }
}

#[test]
#[ignore]
fn cost_of_a_listening_session_with_heads_before_durable_operations() {
    let sizes: Vec<usize> = std::env::var("COST_SIZES")
        .unwrap_or_else(|_| "1000,10000".into())
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    for n in sizes {
        listening_session(n);
    }
}

#[test]
#[ignore]
fn cost_of_what_real_sessions_do() {
    let sizes: Vec<usize> = std::env::var("COST_SIZES")
        .unwrap_or_else(|_| "1000,10000".into())
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    for n in sizes {
        sessions(n);
    }
}
#[test]
#[ignore]
fn cost_of_open_resume_write_refresh_sync_for_the_sizes_asked() {
    let sizes: Vec<usize> = std::env::var("COST_SIZES")
        .unwrap_or_else(|_| "1000,10000".into())
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    for n in sizes {
        run(n);
    }
}
#[test]
#[ignore]
fn cost_of_a_live_write_with_1000_and_2000_slots() {
    live(1_000);
    live(2_000);
}

/// One library of `n` notes written by a member engine, keys distinct per `v`.
fn filled_library(v: u8, n: usize) -> (Fixture, Host, MemSource, Engine<MemSource>) {
    let saved = std::env::var("COST_KIND").is_ok_and(|k| k == "saved");
    let ns = if saved { "reading.saved" } else { NS };
    let mut f = create_v(&[ns], v);
    let _home = appoint_home(&mut f);
    let writer = f.host.identity(31 + v);
    admit(
        &mut f,
        &writer,
        "Writer",
        "device",
        terms_for(&[(ns, "write")]),
        terms_for(&[(ns, "write")]),
    );
    let src = MemSource::new();
    src.store_account(&f.account);
    let mut host = std::mem::replace(&mut f.host, Host::new());
    let mut e = member_engine(&f, &host, &src, &writer, NOW);
    for i in 0..n {
        if saved {
            engine_write(
                &mut e,
                &mut host,
                &src,
                ns,
                "capture",
                json!({"id": format!("l{v}-{i}"), "url": format!("https://example.org/{v}/{i}"), "title": format!("Link {i}")}),
            );
        } else {
            engine_write(
                &mut e,
                &mut host,
                &src,
                ns,
                "createNotebook",
                json!({"id": format!("n{v}-{i}"), "title": format!("Notebook {i}")}),
            );
        }
    }
    (f, host, src, e)
}

/// What a bring-in plan costs for an earlier library and a kept library of N records each (`COST_SIZES`), the
/// preview the phone's journey reads: opt in, like the rest of this file.
#[test]
#[ignore]
fn cost_of_a_bring_in_plan_for_the_sizes_asked() {
    let sizes: Vec<usize> = std::env::var("COST_SIZES")
        .unwrap_or_else(|_| "1000".into())
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    for n in sizes {
        let (_fa, _ha, _sa, earlier) = filled_library(1, n);
        let (_fb, _hb, _sb, kept) = filled_library(2, n);
        let saved = std::env::var("COST_KIND").is_ok_and(|k| k == "saved");
        let spaces = vec![if saved { "reading.saved" } else { NS }.to_owned()];
        for round in 1..=2 {
            let t = Instant::now();
            let plan = colophon_core::v05::account::Account::bring_in_plan(
                earlier.account(),
                kept.account(),
                &spaces,
            )
            .unwrap();
            println!(
                "N = {n} bring-in plan #{round}: {:.1} ms (already imported {}, review {})",
                t.elapsed().as_secs_f64() * 1e3,
                plan.already_imported,
                plan.review.is_some()
            );
        }
    }
}
