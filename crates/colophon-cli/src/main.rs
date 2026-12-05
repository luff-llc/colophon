//! The `colophon` program.
use colophon_cli::args::{self, Command};
use colophon_cli::{commands, dir, error::CliError, host::Env, mcp};
use std::io::{IsTerminal, Write};

/// The process's environment, with members kept in the default root.
fn process_env(interactive: bool) -> Result<Env, CliError> {
    Ok(Env::process(dir::default_root()?, interactive))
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
