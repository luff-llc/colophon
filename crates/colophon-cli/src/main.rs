//! The `colophon` program.
use colophon_cli::args::{self, Command};
use colophon_cli::{commands, dir, error::CliError, host::Env, mcp, transport::HttpTransport};
use std::io::{IsTerminal, Write};

/// The process's environment: the members' root, the network, the clock, standard error.
/// `interactive` gives it a terminal to confirm on, when there is one.
fn process_env(interactive: bool) -> Result<Env, CliError> {
    let root = dir::default_root()?;
    let loopback = std::env::var("COLOPHON_ALLOW_LOOPBACK_HTTP").is_ok_and(|v| v == "1");
    Ok(Env {
        root,
        transport: Box::new(HttpTransport::new(loopback)),
        clock: Box::new(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as i64)
        }),
        sleep: Box::new(|ms| std::thread::sleep(std::time::Duration::from_millis(ms))),
        diag: Box::new(|line| eprintln!("{line}")),
        confirm: (interactive && std::io::stdin().is_terminal() && std::io::stderr().is_terminal())
            .then(|| -> colophon_cli::host::Confirm {
                Box::new(|question| {
                    eprint!("{question}");
                    let mut line = String::new();
                    std::io::stdin().read_line(&mut line).is_ok()
                        && matches!(line.trim(), "y" | "Y" | "yes" | "Yes")
                })
            }),
    })
}

/// `colophon mcp`: standard output carries only protocol messages, so a failure is said on
/// standard error alone. The member's lock is released when `serve` returns, before the exit.
fn serve_mcp(a: &args::Args) -> ! {
    let wanted = commands::wanted_member(a);
    let outcome = process_env(false).and_then(|mut env| {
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
            eprintln!("colophon: {}", e.detail());
            std::process::exit(e.exit_code())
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
    }
    let json = !std::io::stdout().is_terminal() || parsed.as_ref().is_ok_and(|a| a.json);
    let outcome = parsed.and_then(|a| {
        let mut env = process_env(true)?;
        commands::run(&mut env, &a)
    });
    let mut out = std::io::stdout().lock();
    let code = match outcome {
        Ok(reply) => {
            let _ = match (&reply.text, json) {
                (Some(t), false) => writeln!(out, "{t}"),
                _ => writeln!(out, "{}", reply.value),
            };
            reply.exit
        }
        Err(e) => {
            if json {
                let _ = writeln!(out, "{}", e.to_json());
            }
            eprintln!("colophon: {}", e.detail());
            if matches!(e, CliError::Usage(_)) {
                eprintln!("(colophon help lists the commands)");
            }
            e.exit_code()
        }
    };
    let _ = out.flush();
    std::process::exit(code);
}
