#![forbid(unsafe_code)]

//! sigmaos-firejail — sandbox commands via firejail-style profiles.

use sigmaos_firejail_lib::plan::{plan_json, plan_text};
use sigmaos_firejail_lib::profile::ProfileDb;
use sigmaos_firejail_lib::{build_plan, Firejail};
use std::path::PathBuf;
use std::process::ExitCode;

const PROG: &str = "sigmaos-firejail";
const VERSION: &str = env!("CARGO_PKG_VERSION");

struct Cli {
    profile: Option<String>,
    profile_dirs: Vec<PathBuf>,
    bwrap_bin: String,
    json: bool,
    dry_run: bool,
    command: Vec<String>,
}

fn usage() -> &'static str {
    "Usage:\n  sigmaos-firejail [options] <command> [args...]   sandbox a command\n  sigmaos-firejail list                                list profiles\n  sigmaos-firejail check <name|file.profile>           validate + show plan\n  sigmaos-firejail explain <name|file.profile>         print effective policy\n\nOptions:\n  -p, --profile <name>   profile name or .profile file path\n  --profile-dir <dir>    extra profile search dir (repeatable)\n  --bwrap-bin <path>     backend binary (default: sigmaos-bwrap)\n  --dry-run              print backend argv, do not exec\n  --json                 machine-readable plan output\n  -h, --help             this help\n  -V, --version          version\n"
}

fn parse_cli(args: &[String]) -> Result<Cli, String> {
    let mut cli = Cli {
        profile: None,
        profile_dirs: Vec::new(),
        bwrap_bin: std::env::var("SIGMAOS_BWRAP_BIN")
            .unwrap_or_else(|_| "sigmaos-bwrap".to_string()),
        json: false,
        dry_run: false,
        command: Vec::new(),
    };
    let mut i = 0;
    let mut seen_dd = false;
    while i < args.len() {
        let a = &args[i];
        if seen_dd {
            cli.command.push(a.clone());
            i += 1;
            continue;
        }
        match a.as_str() {
            "--" => {
                seen_dd = true;
                i += 1;
            }
            "-h" | "--help" => return Err("__help".to_string()),
            "-V" | "--version" => return Err("__version".to_string()),
            "-p" | "--profile" => {
                i += 1;
                cli.profile = Some(args.get(i).ok_or("--profile needs a value")?.clone());
            }
            "--profile-dir" => {
                i += 1;
                cli.profile_dirs.push(PathBuf::from(
                    args.get(i).ok_or("--profile-dir needs a value")?,
                ));
            }
            "--bwrap-bin" => {
                i += 1;
                cli.bwrap_bin = args.get(i).ok_or("--bwrap-bin needs a value")?.clone();
            }
            "--json" => cli.json = true,
            "--dry-run" => cli.dry_run = true,
            s if s.starts_with('-') && cli.command.is_empty() => {
                // Options may appear before the command; after the first
                // bare word everything is the command.
                return Err(format!("unknown option: {s}"));
            }
            _ => {
                cli.command.extend_from_slice(&args[i..]);
                break;
            }
        }
        i += 1;
    }
    Ok(cli)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("{}", usage());
        return ExitCode::from(2);
    }
    // Subcommands that do not sandbox a command.
    match args[0].as_str() {
        "list" => {
            let db = ProfileDb::new(&[]);
            for n in db.list() {
                println!("{n}");
            }
            return ExitCode::SUCCESS;
        }
        "check" | "explain" => {
            let target = args.get(1).cloned().unwrap_or_default();
            if target.is_empty() {
                eprintln!("{}: '{:?}' needs a profile name or file", PROG, args[0]);
                return ExitCode::from(2);
            }
            let db = ProfileDb::new(&[]);
            match db.load(&target) {
                Ok(prof) => {
                    let home = std::env::var("HOME").unwrap_or_default();
                    let plan = build_plan(&prof, &[], &home);
                    let cmd = vec![format!("<{}>", prof.name)];
                    if args[0] == "check" {
                        if !prof.warnings.is_empty() {
                            for w in &prof.warnings {
                                eprintln!("warning: {w}");
                            }
                        }
                        println!(
                            "{}: profile '{}' OK ({} mount rules, {} warnings)",
                            PROG,
                            prof.name,
                            prof.mounts.len(),
                            prof.warnings.len()
                        );
                    } else if plan_json_requested(&args) {
                        print!("{}", plan_json(&plan, &cmd, "n/a"));
                    } else {
                        print!("{}", plan_text(&plan, &cmd));
                    }
                    return ExitCode::SUCCESS;
                }
                Err(e) => {
                    eprintln!("{PROG}: {e}");
                    return ExitCode::from(1);
                }
            }
        }
        _ => {}
    }

    let cli = match parse_cli(&args) {
        Ok(c) => c,
        Err(e) if e == "__help" => {
            print!("{PROG} v{VERSION}\n{}", usage());
            return ExitCode::SUCCESS;
        }
        Err(e) if e == "__version" => {
            println!("{PROG} {VERSION}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("{PROG}: {e}\n{}", usage());
            return ExitCode::from(2);
        }
    };

    if cli.command.is_empty() {
        eprintln!("{PROG}: no command given\n{}", usage());
        return ExitCode::from(2);
    }

    let fj = Firejail::new(cli.bwrap_bin.clone(), &cli.profile_dirs);
    match fj.resolve(cli.profile.as_deref(), &cli.command) {
        Ok((prof, plan)) => {
            if cli.dry_run {
                let argv = fj.backend_argv(&plan, &cli.command);
                if cli.json {
                    let plan_json_str = plan_json(&plan, &cli.command, &fj.bwrap_bin);
                    // plan_json is a complete object; wrap it with the argv.
                    let inner = plan_json_str.trim_end_matches("}\n").trim_end_matches('}');
                    let argv_json = argv
                        .iter()
                        .map(|a| format!("\"{}\"", a.replace('\\', "\\\\").replace('"', "\\\"")))
                        .collect::<Vec<_>>()
                        .join(", ");
                    println!("{{\"plan\": {{{inner}}}, \"argv\": [{argv_json}]}}");
                } else {
                    println!("{}", argv.join(" "));
                    if !prof.quiet {
                        eprint!("{}", plan_text(&plan, &cli.command));
                    }
                }
                return ExitCode::SUCCESS;
            }
            if !prof.quiet && !cli.json {
                eprint!("{}", plan_text(&plan, &cli.command));
            }
            match fj.run(cli.profile.as_deref(), &cli.command, false) {
                Ok(out) => match out.code {
                    Some(0) => ExitCode::SUCCESS,
                    Some(c) => ExitCode::from(c.clamp(0, 255) as u8),
                    None => ExitCode::from(1),
                },
                Err(e) => {
                    eprintln!("{PROG}: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Err(e) => {
            eprintln!("{PROG}: {e}");
            ExitCode::from(1)
        }
    }
}

fn plan_json_requested(args: &[String]) -> bool {
    args.iter().any(|a| a == "--json")
}
