//! The `colophon` program.
use colophon_cli::args::{self, Command};
use colophon_cli::{commands, dir, error::CliError, host::Env, mcp};
use std::io::{IsTerminal, Write};

/// The process's environment, with members kept in `--dir` or the default root.
fn process_env(a: &args::Args, interactive: bool) -> Result<Env, CliError> {
    let root = match &a.dir {
        Some(d) => std::path::PathBuf::from(d),
        None => approve_root(a)?.unwrap_or(dir::default_root()?),
    };
    let env = Env::process(root, interactive);
    #[cfg(feature = "test-hooks")]
    if let Some(value) = std::env::var_os("COLOPHON_TEST_HOME_PORT") {
        let port = value
            .to_str()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| CliError::local("COLOPHON_TEST_HOME_PORT must be in 1..=65535"))?;
        return Ok(Env {
            transport: colophon_cli::transport::local_home("https://home.test", port),
            ..env
        });
    }
    Ok(env)
}

/// `approve` without `--dir`, run as the owner (no `--as`): the folder on this computer that
/// holds the key of the library the request names. One folder: use it and say so. Several:
/// refuse and list them, since picking one would be a guess. None: say so, with where it looked.
fn approve_root(a: &args::Args) -> Result<Option<std::path::PathBuf>, CliError> {
    let Command::Ext { name, rest } = &a.command else { return Ok(None) };
    if name != "approve" || a.member.is_some() {
        return Ok(None);
    }
    let Some(library) = colophon_cli::owner::approve_library(rest) else { return Ok(None) };
    let found = dir::roots_holding(&library);
    let short = &library[..library.len().min(12)];
    match found.as_slice() {
        [] => Err(CliError::local(format!(
            "no key of library {short}… is on this computer (looked in the default folder and ~/.config/colophon/projects). Run this on the computer that holds the library's key, or pass --dir with the folder that holds it."
        ))),
        [one] => {
            if dir::default_root().ok().as_ref() != Some(one) {
                eprintln!("colophon: using the key of library {short}… in {}", one.display());
            }
            Ok(Some(one.clone()))
        }
        many => {
            let list: Vec<String> = many.iter().map(|p| format!("  {}", p.display())).collect();
            Err(CliError::Usage(format!(
                "more than one folder on this computer holds a key of library {short}…:\n{}\nRun it again with --dir and the one to use.",
                list.join("\n")
            )))
        }
    }
}

/// `colophon mcp`: standard output carries only protocol messages, so a failure is said on
/// standard error alone. The member's lock is released when `serve` returns, before the exit.
fn serve_mcp(a: &args::Args) -> ! {
    let wanted = commands::wanted_member(a);
    let outcome = process_env(a, false).and_then(|mut env| {
        mcp::serve(
            &mut env,
            wanted.as_deref(),
            std::io::stdin().lock(),
            std::io::stdout().lock(),
        )
    });
    match outcome {
        Ok(()) => std::process::exit(0),
        Err(e) => {
            eprintln!("colophon: {}", colophon_cli::words::plain(e.detail()));
            std::process::exit(e.exit_code())
        }
    }
}

/// Let Ctrl-C and a service manager's stop end `follow` through its own way out, which empties what `now` reads. Asked
/// a second time, it ends at once.
#[allow(unsafe_code)]
fn stop_on_signals() {
    extern "C" fn stop(_: libc::c_int) {
        if colophon_cli::stop_following() {
            // SAFETY: `_exit` may be called in a signal handler.
            unsafe { libc::_exit(130) }
        }
    }
    let stop = stop as extern "C" fn(libc::c_int) as libc::sighandler_t;
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: the handler only swaps an atomic or calls `_exit`. A signal the program was started to ignore
        // (`nohup`, a shell's `&`) stays ignored.
        unsafe {
            if libc::signal(signal, stop) == libc::SIG_IGN {
                libc::signal(signal, libc::SIG_IGN);
            }
        }
    }
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let parsed = args::parse(&argv);
    if let Ok(a) = &parsed {
        if a.command == Command::Mcp {
            serve_mcp(a);
        }
        if matches!(&a.command, Command::Ext { name, .. } if name == "follow") {
            stop_on_signals();
        }
    }
    // `request` prints its one line even into a pipe, so `line=$(colophon request …)` works,
    // and `now --context` prints its text into an agent's prompt.
    let plain = parsed.as_ref().is_ok_and(|a| {
        matches!(&a.command, Command::Ext { name, rest }
            if name == "request" || name == "now" && rest.iter().any(|r| r == "--context"))
    });
    let json =
        parsed.as_ref().is_ok_and(|a| a.json) || (!std::io::stdout().is_terminal() && !plain);
    let outcome = parsed.and_then(|a| {
        let mut env = process_env(&a, true)?;
        commands::run(&mut env, &a)
    });
    let mut out = std::io::stdout().lock();
    let code = match outcome {
        Ok(reply) => {
            let _ = match (&reply.text, json) {
                (Some(t), false) if t.is_empty() => Ok(()),
                (Some(t), false) => writeln!(out, "{}", colophon_cli::words::plain(t)),
                _ => writeln!(out, "{}", colophon_cli::words::json(&reply.value)),
            };
            reply.exit
        }
        Err(e) => {
            if json {
                let _ = writeln!(out, "{}", colophon_cli::words::json(&e.to_json()));
            }
            eprintln!("colophon: {}", colophon_cli::words::plain(e.detail()));
            if matches!(e, CliError::Usage(_)) {
                eprintln!("(colophon help lists the commands)");
            }
            e.exit_code()
        }
    };
    let _ = out.flush();
    std::process::exit(code);
}
