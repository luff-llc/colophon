//! The `colophon` program.
use colophon_cli::{args, commands, dir, error::CliError, host::Env, transport::HttpTransport};
use std::io::{IsTerminal, Write};

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let parsed = args::parse(&argv);
    let json = !std::io::stdout().is_terminal() || parsed.as_ref().is_ok_and(|a| a.json);
    let outcome = parsed.and_then(|a| {
        let root = dir::default_root()?;
        let loopback = std::env::var("COLOPHON_ALLOW_LOOPBACK_HTTP").is_ok_and(|v| v == "1");
        let mut env = Env {
            root,
            transport: Box::new(HttpTransport::new(loopback)),
            clock: Box::new(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_millis() as i64)
            }),
            sleep: Box::new(|ms| std::thread::sleep(std::time::Duration::from_millis(ms))),
            diag: Box::new(|line| eprintln!("{line}")),
            confirm: (std::io::stdin().is_terminal() && std::io::stderr().is_terminal()).then(
                || -> Box<dyn FnMut(&str) -> bool> {
                    Box::new(|question| {
                        eprint!("{question}");
                        let mut line = String::new();
                        std::io::stdin().read_line(&mut line).is_ok()
                            && matches!(line.trim(), "y" | "Y" | "yes" | "Yes")
                    })
                },
            ),
        };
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
