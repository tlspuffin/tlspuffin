use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;
use std::{env, fs};

use clap::parser::ValuesRef;
use clap::{arg, crate_authors, crate_name, value_parser, Command};
use libafl::inputs::Input;
use log::LevelFilter;
use puffin_build::puffin;

use crate::agent::AgentName;
use crate::algebra::TermType;
use crate::execution::{DifferentialRunner, ForkedRunner, Runner, TraceRunner};
use crate::experiment::{format_title, write_experiment_markdown};
use crate::fuzzer::config::{FuzzerConfig, FuzzingTarget};
use crate::fuzzer::sanitizer::asan::{asan_abort_on_error_problem, asan_info};
use crate::fuzzer::start;
use crate::graphviz::write_graphviz;
use crate::log::config_default;
use crate::protocol::{build_corpus, ProtocolBehavior, ProtocolTypes, ALL_CORPORA};
use crate::put::{PutDescriptor, PutOptions};
use crate::put_registry::{PutRegistry, TCP_PUT};
use crate::trace::{Action, ConfigTrace, ExecutionResult, Source, Spawner, Trace, TraceContext};

fn create_app<S>(title: S) -> Command
where
    S: AsRef<str>,
{
    Command::new(crate_name!())
        .version(puffin::version())
        .author(crate_authors!())
        .about(title.as_ref().to_owned())
        .arg(arg!(-T --put <T> "The PUT to use").global(true))
        .arg(arg!(-c --cores [spec] "Sets the cores to use during fuzzing"))
        .arg(arg!(-s --seed [n] "(experimental) provide a seed for all clients")
            .value_parser(value_parser!(u64)))
        .arg(arg!(-p --port [n] "Port of the broker")
            .value_parser(value_parser!(u16).range(1..)))
        .arg(arg!(-i --"max-iters" [i] "Maximum iterations to do")
            .value_parser(value_parser!(u64).range(0..)))
        .arg(arg!(--minimizer "Use a minimizer"))
        .arg(arg!(--tui "Display fuzzing logs using the interactive terminal UI"))
        .arg(arg!(--"put-use-clear" "Use clearing functionality instead of recreating puts"))
        .arg(arg!(--"no-launcher" "Do not use the convenient launcher"))
        .arg(arg!(--"with-bit" "Enable bit-level mutations"))
        .arg(arg!(--greedy "Fuzzing: every violation is an objective, minor ones (conformance) included. By default only security violations are, and the protocol's policy logs the minor ones, so the trace runs on and may enter the corpus"))
        .arg(arg!(--"with-trunc" "Enables failed trace steps truncation"))
        .arg(arg!(--"step-lock" "Enable step-locked mutation stacking (disabled by default)"))
        .arg(arg!(--"wo-dy" "Disable DY mutations"))
        .arg(arg!(--"wo-config" "Disable the mutations of the agent configurations"))
        .arg(arg!(--"wo-focus" "Disables focus bit-level mutational stage"))
        .arg(arg!(-v --verbosity [l] "Verbosity level for (quick) experiments")
            .value_parser(value_parser!(LevelFilter)))
        .arg(arg!(--"stats-interval" [n] "Minimum milliseconds between writes per client (core) for stats.json and broker logs [default: 250]")
            .value_parser(value_parser!(u64).range(1..=3_600_000)))
        .subcommands(vec![
            Command::new("quick-experiment").about("Starts a new experiment and writes the results out")
                .arg(arg!(-c --corpus [c] "Corpus list used to build the initial seed corpus (comma separated). If not provided, uses the ./seed corpus. If neither then uses 'default'").value_delimiter(','))
            ,
            Command::new("mapper")
                .about("Debugging information about the mapper")
                .arg(arg!(--path "Show the full Rust path of each symbol instead of just its name"))
                .subcommands(vec![
                    Command::new("symbols")
                        .about("Show all function symbols of ProtocolTypes signatures (sorted alphabetically)"),
                    Command::new("signature")
                        .about("Show all function symbols with their type signatures (parameter types and output type)"),
                    Command::new("buildable")
                        .about("Show, per function symbol, the cost of the cheapest closed term the term zoo can build rooted at it. None exists for `[no_mutate]` symbols and symbols with an unbuildable argument type"),
                ]),
            Command::new("experiment").about("Starts a new experiment and writes the results out")
                .arg(arg!(-t --title <t> "Title of the experiment"))
                .arg(arg!(-d --description [d] "Description of the experiment"))
                .arg(arg!(-c --corpus [c] "Corpus list used to build the initial seed corpus (comma separated). If not provided, uses the ./seed corpus. If neither then uses 'default'").value_delimiter(','))
            ,
            Command::new("seed").about("Generates seeds to ./seeds")
                .arg(arg!(-D --differential "Generates seeds with restricted PUT descriptor parameters for differential fuzzing"))
                .arg(arg!(-c --corpus [c] "Corpus list used to generate the seed (comma separated names, or `all`)").value_delimiter(','))
                .arg(arg!(--puts [p] "PUTs to generate for (comma separated names); emits the intersection of supported seeds").value_delimiter(','))
            ,
            Command::new("plot")
                .about("Plots a trace stored in a file")
                .arg(arg!(<input> "The file which stores a trace"))
                .arg(arg!(<format> "The format of the plot, can be svg or pdf"))
                .arg(arg!(<output_prefix> "The file to which the trace should be written"))
                .arg(arg!(--multiple "Whether we want to output multiple views, additionally to the combined view"))
                .arg(arg!(--tree "Whether want to use tree mode in the combined view")),
            Command::new("execute")
                .about("Executes a trace stored in a file. The exit code describes if more files are available for execution.")
                .arg(arg!(<inputs> "The file which stores a trace").num_args(1..))
                .arg(arg!(-n --number <n> "Amount of files to execute starting at index.").value_parser(value_parser!(usize)))
                .arg(arg!(-i --index <i> "Index of file to execute.").value_parser(value_parser!(usize)))
                .arg(arg!(--"wo-bit" "Do not evaluate the payloads of bit-level mutations (evaluated by default)"))
                .arg(arg!(-s --sort "Sort files in ascending order by the creation date before executing"))
                .arg(arg!(-u --uniformise "Apply the differential PUT-config uniformisation to each trace first, as differential-execute does (use when batch-triaging differential objectives on one PUT)"))
                .arg(arg!(--outcome <file> "Write the outcome of each execution (JSON: objective kind, signal, ASan report, claim violation) to <file>"))
                .arg(arg!(--timeout <seconds> "With --outcome: the time an execution may take before it is a timeout (default 30, 0: none)").value_parser(value_parser!(u64)))
                .arg(arg!(--time "Print, per trace, the time spent in the PUTs and in the whole execution: vendor=<x>ms total=<y>ms <file>. Vendor time is the PUT calls (spawn, deliver, progress, read), harness C glue included; term evaluation is not (not with --outcome)")),
            Command::new("witness")
                .about("Runs the witness traces of a vulnerability catalogue entry on the PUT and reports their outcomes")
                .arg(arg!(<id> "Id of the catalogue entry (e.g. CVE-2022-39173)"))
                .arg(arg!(--runs <n> "Executions of each witness").value_parser(value_parser!(usize)))
                .arg(arg!(--outcome <file> "Write the outcomes (JSON) to <file>"))
                .arg(arg!(--timeout <seconds> "The time an execution may take before it is a timeout (default 30, 0: none)").value_parser(value_parser!(u64))),
            Command::new("catalogue")
                .about("The vulnerability catalogue in this binary: the state of every known vulnerability in each PUT, and the witnesses")
                .arg(arg!(--json "Output JSON"))
                .subcommand(
                    Command::new("check")
                        .about("Runs every witness on every PUT and checks the outcomes against the catalogue (the catalogue test)")
                        .arg(arg!(--report <file> "Write the report (JSON) to <file>")),
                ),
            Command::new("display-execute")
                .about("Executes a trace stored in a file and display information")
                .arg(arg!(<input> "The file which stores a trace"))
                .arg(arg!(-s --max_step <n> "The step at which to stop").value_parser(value_parser!(usize)))
                .arg(arg!(-t --show_terms "Show the term of each input step, as the trace stores it (before the protocol's preprocessing)").value_parser(value_parser!(bool)))
                .arg(arg!(-c --show_claims "Show the claims emitted at each input step").value_parser(value_parser!(bool)))
                .arg(arg!(-k --show_knowledges "Show the knowledges gathered at each output step").value_parser(value_parser!(bool)))
                .arg(arg!(-r --show_raw "Show the bytes each input step sent to the PUT, after the protocol's preprocessing, as raw hex (eg. for use with netcat)").value_parser(value_parser!(bool)))
                .arg(arg!(-p --differential_post_computations "Evaluate the post execution terms used in differential fuzzing").value_parser(value_parser!(bool)))
                .arg(arg!(-j --json "Export trace execution as JSON").value_parser(value_parser!(bool)))
                .arg(arg!(-C --disable_security_oracle "Disable the protocol security oracle").value_parser(value_parser!(bool)))
                .arg(arg!(-u --uniformise "Apply the differential PUT-config uniformisation first, as differential-execute does (use when re-executing a differential objective on one PUT)").value_parser(value_parser!(bool)))
                .arg(arg!(--"wo-bit" "Do not evaluate the payloads of bit-level mutations (evaluated by default)")),
            Command::new("binary-attack")
                .about("Serializes a trace as much as possible and output its")
                .arg(arg!(<input> "The file which stores a trace"))
                .arg(arg!(<output> "The file to write serialized data to")),
            Command::new("tcp")
                .about("Executes a trace against a TCP client/server")
                .arg(arg!(<input> "The file which stores a trace"))
                .arg(arg!(-c --cwd [p] "The current working directory for the binary"))
                .arg(arg!(-b --binary [p] "The program to start"))
                .arg(arg!(-a --args [a] "The args of the program"))
                .arg(arg!(-t --host [h] "The host to connect to, or the server host"))
                .arg(arg!(-p --port [n] "The client port to connect to, or the server port")
                    .value_parser(value_parser!(u16).range(1..))),
            Command::new("differential-execute")
                .about("Execute a trace on multiple targets, returning the differences between the executions")
                .arg(arg!(<first_target> "First PUT"))
                .arg(arg!(<second_target> "Second PUT"))
                .arg(arg!(<input> "Input trace"))
                .arg(arg!(-S --"enable-security-oracle" "Enable the protocol security oracle").value_parser(value_parser!(bool)))
                .arg(arg!(-j --json "Export differences as JSON").value_parser(value_parser!(bool))),
            Command::new("differential")
                .about("Start a differential fuzzing campaign")
                .arg(arg!(<first_target> "The first target to fuzz"))
                .arg(arg!(<second_target> "The second target to fuzz"))
                .arg(arg!(-c --corpus [c] "Corpus list used to build the initial seed corpus (comma separated). If not provided, uses the ./seed corpus. If neither then uses 'default'").value_delimiter(',')),
            Command::new("differential-experiment").about("Starts a new differential fuzzing experiment and writes the results out")
                .arg(arg!(<first_target> "The first target to fuzz"))
                .arg(arg!(<second_target> "The second target to fuzz"))
                .arg(arg!(-t --title <t> "Title of the experiment"))
                .arg(arg!(-d --description [d] "Description of the experiment"))
                .arg(arg!(-c --corpus [c] "Corpus list used to build the initial seed corpus (comma separated). If not provided, uses the ./seed corpus. If neither then uses 'default'").value_delimiter(','))
            ,
        ])
}

/// The subcommands on which `-T` has no effect: they take their PUTs as arguments, or run none of
/// the registry's.
const IGNORE_THE_PUT: [&str; 6] = [
    "plot",
    "mapper",
    "tcp",
    "differential-execute",
    "differential",
    "differential-experiment",
];

/// Why `-T` cannot be given here, if it would be ignored: on a subcommand that takes its PUTs as
/// arguments or runs none of the registry's, and with `seed --puts`, which names the PUTs itself.
fn put_flag_problem(matches: &clap::ArgMatches) -> Option<String> {
    matches.get_one::<String>("put")?;
    match matches.subcommand() {
        Some((name, _)) if IGNORE_THE_PUT.contains(&name) => Some(format!(
            "-T/--put has no effect on `{name}`{}",
            if name.starts_with("differential") {
                ", which takes its PUTs as arguments"
            } else {
                ""
            }
        )),
        Some(("seed", seed))
            if seed.contains_id("puts") && seed.get_many::<String>("puts").is_some() =>
        {
            Some("give either -T/--put or `seed --puts`, not both".to_string())
        }
        _ => None,
    }
}

pub fn main<S, PB>(title: S, put_registry: PutRegistry<PB>) -> ExitCode
where
    S: AsRef<str>,
    PB: ProtocolBehavior + Clone,
{
    // The leak oracle is armed first, while the process has a single thread: the threads started
    // later (the TUI's, a watchdog's) have their memory ignored, which forked children (a fuzzer's
    // clients, `execute`) need. Its state is logged with ASan's, below.
    let leak_oracle = crate::fuzzer::sanitizer::lsan::arm::<PB>();

    // Parsing CLI arguments
    let matches = create_app(title).get_matches();

    let first_core = "0".to_string();
    let core_definition = matches.get_one("cores").unwrap_or(&first_core);
    let port: u16 = *matches.get_one::<u16>("port").unwrap_or(&1337u16);
    let static_seed: Option<u64> = matches.get_one("seed").copied();
    let max_iters: Option<u64> = matches.get_one("max-iters").copied();
    let minimizer = matches.get_flag("minimizer");
    let tui = matches.get_flag("tui");
    let no_launcher = matches.get_flag("no-launcher");
    let put_use_clear = matches.get_flag("put-use-clear");
    let with_bit_level = matches.get_flag("with-bit");
    let without_dy_mutations = matches.get_flag("wo-dy");
    let without_config_mutations = matches.get_flag("wo-config");
    let with_truncation = matches.get_flag("with-trunc");
    let step_lock = matches.get_flag("step-lock");
    let without_focus = matches.get_flag("wo-focus");
    let target_put: Option<&String> = matches.get_one("put");
    let verbosity: LevelFilter = *matches
        .get_one::<LevelFilter>("verbosity")
        .unwrap_or(&LevelFilter::Info);
    let stats_interval =
        Duration::from_millis(*matches.get_one::<u64>("stats-interval").unwrap_or(&250));

    let mut put_registry = put_registry.clone();

    if let Some(problem) = put_flag_problem(&matches) {
        eprintln!("error: {problem}");
        return ExitCode::FAILURE;
    }

    if let Some(name) = target_put {
        if let Err((available_puts, non_available_puts)) =
            check_if_puts_exist(&put_registry, &[name])
        {
            println!("Available PUTs: {}", available_puts.join(","));
            println!("Error: PUT not found: {}", non_available_puts.join(","));
            return ExitCode::FAILURE;
        };
        put_registry
            .set_default_factory(name)
            .expect("PUT should exist after validation");
    };

    log::info!("Version: {}", puffin::full_version());
    log::info!("Put Versions:");
    for (id, put) in put_registry.puts() {
        log::info!("{}:", id);
        for (component, version) in put.versions().into_iter() {
            log::info!("    {}: {}", component, version);
        }
    }
    log::info!("Default PUT: {}", put_registry.default_put_name());

    // Do not fuzz if ASan's reports would end a client with exit(): the fuzzer would miss them.
    let fuzzes = matches!(
        matches.subcommand_name(),
        None | Some("experiment" | "quick-experiment" | "differential" | "differential-experiment")
    );
    if fuzzes {
        if let Some(problem) = asan_abort_on_error_problem() {
            eprintln!("error: {problem}");
            return ExitCode::FAILURE;
        }
    }

    asan_info();

    // Set up config
    let mut config = FuzzerConfig {
        static_seed,
        max_iters,
        core_definition: core_definition.to_string(),
        broker_port: port,
        minimizer,
        tui,
        no_launcher,
        verbosity,
        stats_interval,
        ..Default::default()
    };

    if !with_bit_level && without_dy_mutations {
        log::error!("Both bit-level and DY mutations are disabled. This is not supported.");
        return ExitCode::FAILURE;
    }
    if put_use_clear {
        config
            .put_options
            .add_option("use_clear", put_use_clear.to_string().as_str());
    }
    if with_bit_level {
        config.mutation_config.with_bit_level = true;
    }
    if without_dy_mutations {
        config.mutation_config.with_dy = false;
        config.mutation_config.term_constraints.must_be_root = true;
    }
    if without_config_mutations {
        config.mutation_config.with_config = false;
    }
    if without_focus {
        config.mutation_config.with_focus = false;
    }
    if with_truncation {
        config.mutation_stage_config.with_truncation = true;
    }
    if step_lock {
        config.mutation_stage_config.step_locked_stacking = true;
    }

    // Set put_options as default for every PutDescriptor created by the put_registry
    put_registry.set_default_options(config.put_options.clone());

    // Setup Logging
    // We need to create the log directory before initializing the logger
    let base_directory: PathBuf =
        if let Some(_matches) = matches.subcommand_matches("quick-experiment") {
            let experiments_root = PathBuf::from("experiments");
            let title = format_title(None, None, &put_registry, &config);
            let mut experiment_path = experiments_root.join(&title);

            let mut i = 1;
            while experiment_path.as_path().exists() {
                let title = format_title(None, Some(i), &put_registry, &config);
                experiment_path = experiments_root.join(title);
                i += 1;
            }
            experiments_root.join(&title)
        } else if let Some(matches) = matches
            .subcommand_matches("experiment")
            .or(matches.subcommand_matches("differential-experiment"))
        {
            log::info!("Running in experiment mode");
            config.is_experiment = true;
            let git_ref = "_".to_string();
            let title: &str = matches.get_one::<String>("title").unwrap_or(&git_ref);
            let experiments_root = PathBuf::new().join("experiments");
            let title = format_title(Some(title), None, &put_registry, &config);
            let experiment_path = experiments_root.join(title);
            assert!(
                !experiment_path.as_path().exists(),
                "Experiment already exists. Consider creating a new experiment."
            );
            experiment_path
        } else {
            // Case of non-experiment: plain fuzzing, trace executions, etc.
            env::current_dir().unwrap()
        };

    config.corpus_dir = base_directory.join("corpus");
    config.objective_dir = base_directory.join("objective");
    config.stats_file = base_directory.join("log/stats.json");
    config.log_folder = base_directory.join("log/");

    let handle = match log4rs::init_config(config_default(&base_directory.join("./log"))) {
        Ok(handle) => handle,
        Err(err) => {
            eprintln!("error: failed to initialize logging: {err:?}");
            return ExitCode::FAILURE;
        }
    };

    // after the logger is set up (the lines logged before it, ASan's included, are lost)
    if let Some(state) = leak_oracle {
        log::info!("Leak oracle: {state}");
        if !matches!(
            state,
            crate::fuzzer::sanitizer::lsan::OracleState::Unavailable(_)
        ) && crate::fuzzer::sanitizer::asan::leak_check_at_exit() != Some(false)
        {
            log::warn!(
                "LeakSanitizer checks the whole process again when it exits (leak_check_at_exit \
                 is not 0): set leak_check_at_exit=0 in ASAN_OPTIONS, the leak oracle checks after \
                 each trace"
            );
        }
    }

    if let Some(matches) = matches.subcommand_matches("seed") {
        let default_puts = put_registry.default_put_name().to_string();

        let is_differential = matches.get_flag("differential");
        let corpus: Vec<&str> = matches
            .get_many::<String>("corpus")
            .map(|vals| vals.map(String::as_str).collect())
            .unwrap_or_else(|| vec!["default"]);
        let puts: Vec<&str> = matches
            .get_many::<String>("puts")
            .map(|vals| vals.map(String::as_str).collect())
            .unwrap_or_else(|| vec![default_puts.as_str()]);

        if let Err((available_puts, non_available_puts)) =
            check_if_puts_exist(&put_registry, puts.as_slice())
        {
            log::error!("PUT not found : {}", non_available_puts.join(","));
            log::error!("Available PUTs: {}", available_puts.join(","));
            return ExitCode::FAILURE;
        }

        if let Err((available_corpora, unknown_corpora)) =
            check_if_corpora_exist::<PB>(corpus.as_slice())
        {
            log::error!("Corpus not found : {}", unknown_corpora.join(","));
            log::error!("Available corpuses: {}", available_corpora.join(","));
            return ExitCode::FAILURE;
        }

        let puts: Vec<PutDescriptor> = puts
            .into_iter()
            .map(|name| PutDescriptor::new(name, PutOptions::default()))
            .collect();
        let corpus: Vec<String> = corpus.into_iter().map(String::from).collect();

        if let Err(err) = seed(&put_registry, is_differential, corpus, puts) {
            log::error!("Failed to create seeds on disk: {:?}", err);
            return ExitCode::FAILURE;
        }
    } else if let Some(matches) = matches.subcommand_matches("plot") {
        // Parse arguments
        let output_prefix: &String = matches.get_one("output_prefix").unwrap();
        let input: &String = matches.get_one("input").unwrap();
        let format: &String = matches.get_one("format").unwrap();
        let is_multiple = matches.get_flag("multiple");
        let is_tree = matches.get_flag("tree");

        if let Err(err) = plot::<PB>(input, format, output_prefix, is_multiple, is_tree) {
            log::error!("Failed to plot trace: {:?}", err);
            return ExitCode::FAILURE;
        }
    } else if let Some(matches) = matches.subcommand_matches("execute") {
        let inputs: ValuesRef<String> = matches.get_many("inputs").unwrap();
        let index: usize = *matches.get_one("index").unwrap_or(&0);

        let mut paths = inputs
            .flat_map(|input| {
                let input = PathBuf::from(input);

                if input.is_dir() {
                    fs::read_dir(input)
                        .expect("failed to read directory")
                        .map(|entry| entry.expect("failed to read path in directory").path())
                        .filter(|path| {
                            !path.file_name().unwrap().to_str().unwrap().starts_with('.')
                        })
                        .collect()
                } else {
                    vec![input]
                }
            })
            .collect::<Vec<_>>();

        paths.sort_by_key(|path| {
            fs::metadata(path)
                .unwrap_or_else(|_| panic!("missing trace file {}", path.display()))
                .modified()
                .unwrap()
        });

        let n: usize = *matches.get_one("number").unwrap_or(&paths.len());

        let mut end_reached = false;

        let lookup_paths = if index < paths.len() {
            if index + n < paths.len() {
                &paths[index..index + n]
            } else {
                end_reached = true;
                &paths[index..]
            }
        } else {
            end_reached = true;
            // empty
            &paths[0..0]
        };

        log::info!("execute: found {} inputs", paths.len());
        log::info!(
            "execute: running on subset [{}..{}] ({} inputs)",
            index,
            index + n,
            lookup_paths.len()
        );

        let runner = Runner::new(put_registry.clone(), Spawner::new(put_registry));

        // a trace carries the payloads of its bit-level mutations: evaluate them unless --wo-bit,
        // or an objective of a bit-level campaign would replay as another trace
        let with_bit_level = with_bit_level || !matches.get_flag("wo-bit");
        let config_trace = ConfigTrace {
            with_bit_level,
            ..Default::default()
        };
        if !with_bit_level {
            log::info!("Execution without payload evaluations...");
        }
        let outcome_file: Option<&String> = matches.get_one("outcome");
        let timeout = timeout_of(matches);
        // A differential objective was produced under the uniformised config (pinned
        // algorithms etc.), so re-executing it on one PUT without that pinning can take a
        // different path; batch triage of differential objectives should pass --uniformise,
        // exactly as display-execute's -u / differential-execute do.
        let uniformise = matches.get_flag("uniformise");
        let time = matches.get_flag("time");
        if time && outcome_file.is_some() {
            log::warn!("--time is ignored with --outcome");
        }
        let mut outcomes = vec![];
        for path in lookup_paths {
            log::info!("Executing: {}", path.display());
            if outcome_file.is_some() {
                outcomes.push(execute_outcome(
                    &runner,
                    path,
                    config_trace,
                    timeout,
                    uniformise,
                ));
            } else {
                execute(&runner, path, config_trace, uniformise, time);
            }
        }
        if let Some(file) = outcome_file {
            if let Err(e) = fs::write(file, serde_json::to_string_pretty(&outcomes).unwrap()) {
                log::error!("cannot write the outcomes to {file}: {e}");
                return ExitCode::FAILURE;
            }
        }

        if !lookup_paths.is_empty() {
            println!(
                "{}",
                fs::metadata(&lookup_paths[0])
                    .unwrap_or_else(|_| panic!("missing trace file {}", lookup_paths[0].display()))
                    .modified()
                    .unwrap()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis()
            );
        }

        if end_reached {
            return ExitCode::SUCCESS;
        } else {
            return ExitCode::FAILURE;
        }
    } else if let Some(matches) = matches.subcommand_matches("witness") {
        let id: &String = matches.get_one("id").unwrap();
        let runs: usize = *matches.get_one("runs").unwrap_or(&1);
        return witness_cmd(
            &put_registry,
            id,
            runs,
            matches.get_one::<String>("outcome"),
            timeout_of(matches),
        );
    } else if let Some(matches) = matches.subcommand_matches("catalogue") {
        // with -T, the catalogue of that PUT only
        if let Some(name) = target_put {
            put_registry
                .retain_only(name)
                .expect("PUT should exist after validation");
        }
        if let Some(check) = matches.subcommand_matches("check") {
            return catalogue_check_cmd(&put_registry, check.get_one::<String>("report"));
        }
        return catalogue_cmd(&put_registry, matches.get_flag("json"));
    } else if let Some(matches) = matches.subcommand_matches("display-execute") {
        let input: &String = matches.get_one("input").unwrap();
        let max_step: Option<&usize> = matches.get_one("max_step");
        let show_terms: &bool = matches.get_one("show_terms").unwrap();
        let show_knowledges: &bool = matches.get_one("show_knowledges").unwrap();
        let show_claims: &bool = matches.get_one("show_claims").unwrap();
        let export_json: &bool = matches.get_one("json").unwrap();
        let differential_post_computations: &bool =
            matches.get_one("differential_post_computations").unwrap();
        let show_raw: &bool = matches.get_one("show_raw").unwrap();
        let disable_security_oracle: &bool = matches.get_one("disable_security_oracle").unwrap();
        let uniformise: &bool = matches.get_one("uniformise").unwrap();

        let with_bit_level = with_bit_level || !matches.get_flag("wo-bit");
        let config_trace = ConfigTrace {
            with_bit_level,
            ..Default::default()
        };
        if !with_bit_level {
            log::info!("Execution without payload evaluations...");
        }

        let trace = if let Ok(t) = Trace::<PB::ProtocolTypes>::from_file(input) {
            t
        } else {
            log::error!("Invalid trace file {}", input);

            return ExitCode::FAILURE;
        };

        // A differential objective was produced under the uniformised config (pinned
        // algorithms etc.); re-executing it on one PUT without the same step can take
        // a different path (e.g. a different negotiated suite), so offline triage of
        // differential objectives should pass --uniformise.
        let trace = if *uniformise {
            <PB::ProtocolTypes as ProtocolTypes>::differential_fuzzing_uniformise_put_config(trace)
        } else {
            trace
        };

        log::info!("Agents: {:?}", &trace.descriptors);

        let put_name = put_registry.default_put_name().into();
        let mut ctx = TraceContext::new_config(Spawner::new(put_registry), config_trace);
        let (res, err) = match trace.execute_until_step(
            &mut ctx,
            *max_step.unwrap_or(&trace.steps.len()),
            &mut 0,
            !*disable_security_oracle,
        ) {
            Ok(_) => (ExitCode::SUCCESS, None),
            Err(e) => (ExitCode::FAILURE, Some(e.to_string())),
        };

        if *differential_post_computations {
            for t in PB::ProtocolTypes::differential_fuzzing_terms_to_eval(&trace.descriptors) {
                log::info!("Trying decryption with : {}", t);
                let k = t.evaluate_dy(&ctx);
                match k {
                    Ok(decrypted) => ctx.knowledge_store.add_raw_boxed_knowledge(
                        decrypted,
                        None,
                        Source::Label(Some("Decryption".into())),
                        None,
                    ),
                    Err(err) => log::info!("failed decryption : {}", err),
                }
            }
        }

        let exec = ExecutionResult::from(
            put_name,
            err,
            &trace,
            ctx,
            *show_terms,
            *show_knowledges,
            *show_claims,
            *show_raw,
        );

        if *export_json {
            println!(
                "{}",
                serde_json::to_string_pretty(&exec).unwrap_or("".into())
            );
        } else {
            println!("{}", exec);
        }
        return res;
    } else if let Some(matches) = matches.subcommand_matches("binary-attack") {
        let input: &String = matches.get_one("input").unwrap();
        let output: &String = matches.get_one("output").unwrap();

        if let Err(err) = binary_attack(input, output, &put_registry) {
            log::error!("Failed to create trace output: {:?}", err);
            return ExitCode::FAILURE;
        }
    } else if let Some(matches) = matches.subcommand_matches("tcp") {
        let input: &String = matches.get_one("input").unwrap();
        let prog: Option<&String> = matches.get_one("binary");
        let args: Option<&String> = matches.get_one("args");
        let cwd: Option<&String> = matches.get_one("cwd");
        let default_host = "127.0.0.1".to_string();
        let host: &String = matches.get_one("host").unwrap_or(&default_host);
        let port = matches
            .get_one::<u16>("port")
            .unwrap_or(&44338u16)
            .to_string();

        let trace = Trace::<PB::ProtocolTypes>::from_file(input).unwrap();

        let mut options = vec![("port", port.as_str()), ("host", host)];

        if let Some(prog) = prog {
            options.push(("prog", prog));
        }

        if let Some(args) = args {
            options.push(("args", args));
        }

        if let Some(cwd) = cwd {
            options.push(("cwd", cwd));
        }

        let server = trace.descriptors[0].name;
        let put = PutDescriptor::new(TCP_PUT, options);
        let runner = Runner::new(
            put_registry.clone(),
            Spawner::new(put_registry).with_mapping(&[(server, put)]),
        );
        let mut context = runner.execute(trace, &mut 0).unwrap();

        let server = AgentName::first();
        let shutdown = context.find_agent_mut(server).unwrap().shutdown();
        log::info!("{}", shutdown);

        return ExitCode::SUCCESS;
    } else if let Some(sub_matches) = matches.subcommand_matches("mapper") {
        return mapper_cmd::<PB::ProtocolTypes>(sub_matches);
    } else if let Some(matches) = matches.subcommand_matches("differential-execute") {
        // differential fuzzing here
        let first_put: &String = matches.get_one("first_target").unwrap();
        let second_put: &String = matches.get_one("second_target").unwrap();
        let input: &String = matches.get_one("input").unwrap();
        let export_json: &bool = matches.get_one("json").unwrap();
        let enable_security_oracle: &bool = matches.get_one("enable-security-oracle").unwrap();

        let path = PathBuf::from(input);
        let trace = match Trace::<PB::ProtocolTypes>::from_file(&path) {
            Ok(t) => t,
            Err(_) => {
                log::error!("Invalid trace file {}", path.display());
                return ExitCode::FAILURE;
            }
        };

        if let Err((available_puts, non_available_puts)) =
            check_if_puts_exist(&put_registry, &[first_put, second_put])
        {
            log::error!("PUT not found : {}", non_available_puts.join(","));
            log::error!("Available PUTs: {}", available_puts.join(","));
            return ExitCode::FAILURE;
        }

        // Uniformise PUT configuration (ciphers, sigalgs, groups) so both PUTs
        // use a comparable config — same as the test helper does.
        let trace =
            <PB::ProtocolTypes as ProtocolTypes>::differential_fuzzing_uniformise_put_config(trace);

        // Map ALL agents in the trace (including prior traces) to the specified PUT.
        // Without this, agents in prior traces silently fall back to the default PUT.
        let first_mappings: Vec<_> = trace
            .all_descriptors()
            .iter()
            .map(|d| {
                (
                    d.name,
                    PutDescriptor::new(first_put, put_registry.default_put_options().clone()),
                )
            })
            .collect();
        let second_mappings: Vec<_> = trace
            .all_descriptors()
            .iter()
            .map(|d| {
                (
                    d.name,
                    PutDescriptor::new(second_put, put_registry.default_put_options().clone()),
                )
            })
            .collect();

        let runner = DifferentialRunner::new(
            put_registry.clone(),
            Spawner::new(put_registry.clone()).with_mapping(&first_mappings),
            Spawner::new(put_registry.clone()).with_mapping(&second_mappings),
        );

        return match runner.execute_config(
            trace,
            ConfigTrace {
                check_security_violation: *enable_security_oracle,
                ..Default::default()
            },
            &mut 0,
        ) {
            Ok(_) => {
                if *export_json {
                    println!("[]");
                } else {
                    println!("No differences")
                }

                ExitCode::SUCCESS
            }
            Err(e) => {
                if let crate::error::Error::Difference {
                    differences: trace_differences,
                    put1_status: _,
                    put2_status: _,
                } = e
                {
                    if *export_json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&trace_differences).unwrap()
                        );
                    } else {
                        println!("Differences between the PUTs:\n");
                        for diff in trace_differences {
                            println!("{}\n", diff);
                        }
                    }
                }
                ExitCode::FAILURE
            }
        };
    } else {
        //  Command is "experiment", "quick-experiment", "differential" or "differential-experiment"
        let experiment_path = if let Some(matches) = matches
            .subcommand_matches("experiment")
            .or(matches.subcommand_matches("differential-experiment"))
        {
            let git_ref = "_".to_string();
            let title: &str = matches.get_one::<String>("title").unwrap_or(&git_ref);
            let format_t = format_title(Some(title), None, &put_registry, &config);
            let experiment_path = base_directory;

            let base_dec = format_t;
            let description: &String = matches.get_one("description").unwrap_or(&base_dec);
            if let Err(err) = write_experiment_markdown(
                &experiment_path,
                title,
                description,
                &put_registry,
                matches,
                port,
            ) {
                log::error!("Failed to write readme: {:?}", err);
                return ExitCode::FAILURE;
            }

            experiment_path
        } else if let Some(_matches) = matches.subcommand_matches("quick-experiment") {
            let description = "No Description, because this is a quick experiment.";
            let experiment_path = base_directory;

            let title = format_title(None, None, &put_registry, &config);

            if let Err(err) = write_experiment_markdown(
                &experiment_path,
                title,
                description,
                &put_registry,
                &matches,
                port,
            ) {
                log::error!("Failed to write readme: {:?}", err);
                return ExitCode::FAILURE;
            }
            experiment_path
        } else {
            PathBuf::from(".")
        };

        if let Err(err) = fs::create_dir_all(&experiment_path) {
            log::error!("Failed to create directories: {:?}", err);
            return ExitCode::FAILURE;
        }

        // which violations are objectives: security ones only, unless --greedy
        let objectives = if matches.get_flag("greedy") {
            crate::claims::Objectives::Every
        } else {
            crate::claims::Objectives::SecurityOnly
        };
        crate::claims::set_objectives(objectives);
        log::info!("Objectives: {objectives:?} (--greedy: every violation)");

        // Differential fuzzing
        let target = if let Some(submatches) = matches
            .subcommand_matches("differential")
            .or(matches.subcommand_matches("differential-experiment"))
        {
            let first_put: &String = submatches.get_one("first_target").unwrap();
            let second_put: &String = submatches.get_one("second_target").unwrap();

            if let Err((available_puts, non_available_puts)) =
                check_if_puts_exist(&put_registry, &[first_put, second_put])
            {
                log::error!("PUT not found : {}", non_available_puts.join(","));
                log::error!("Available PUTs: {}", available_puts.join(","));
                return ExitCode::FAILURE;
            }

            FuzzingTarget::Differential(
                PutDescriptor::new(first_put, put_registry.default_put_options().clone()),
                PutDescriptor::new(second_put, put_registry.default_put_options().clone()),
            )
        } else {
            FuzzingTarget::Single(None)
        };

        // `None` means the flag was not passed: the fuzzer should fall back to
        // `./seeds` if it exists, or the `"default"` corpus otherwise. `Some(_)` means
        // `--corpus` was given explicitly.
        let requested_corpora: Option<Vec<String>> = matches
            .subcommand_matches("experiment")
            .or(matches.subcommand_matches("quick-experiment"))
            .or(matches.subcommand_matches("differential"))
            .or(matches.subcommand_matches("differential-experiment"))
            .and_then(|submatches| submatches.get_many::<String>("corpus"))
            .map(|values| values.cloned().collect());

        if let Some(corpora) = &requested_corpora {
            if let Err((available_corpora, unknown_corpora)) = check_if_corpora_exist::<PB>(
                &corpora.iter().map(String::as_str).collect::<Vec<_>>(),
            ) {
                log::error!("Corpus not found : {}", unknown_corpora.join(","));
                log::error!("Available corpuses: {}", available_corpora.join(","));
                return ExitCode::FAILURE;
            }
        }

        config.target = target;
        config.initial_corpus = requested_corpora;

        if let Err(err) = start::<PB>(&put_registry, config, handle) {
            match err {
                libafl::Error::ShuttingDown => {
                    log::info!("\nFuzzing stopped by user. Good Bye.");
                }
                _ => {
                    panic!("Fuzzing failed {err:?}")
                }
            }
        }
    }

    ExitCode::SUCCESS
}

fn plot<PB: ProtocolBehavior>(
    input: &str,
    format: &str,
    output_prefix: &str,
    is_multiple: bool,
    is_tree: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut input_file = File::open(input)?;

    // Read trace file
    let mut buffer = Vec::new();
    input_file.read_to_end(&mut buffer)?;
    let trace = postcard::from_bytes::<Trace<PB::ProtocolTypes>>(&buffer)?;

    // All-in-one tree
    write_graphviz(
        format!("{}_{}.{}", output_prefix, "all", format).as_str(),
        format,
        trace.dot_graph(is_tree).as_str(),
    )
    .expect("Failed to generate graph.");

    if is_multiple {
        for (i, subgraph) in trace.dot_subgraphs(true).iter().enumerate() {
            let wrapped_subgraph = format!("strict digraph \"\" {{ splines=true; {subgraph} }}");
            write_graphviz(
                format!("{output_prefix}_{i}.{format}").as_str(),
                format,
                wrapped_subgraph.as_str(),
            )
            .expect("Failed to generate graph.");
        }
    }

    log::info!("Created plots");
    Ok(())
}

fn seed<PB: ProtocolBehavior>(
    put_registry: &PutRegistry<PB>,
    differential_fuzzing: bool,
    corpus: Vec<String>,
    puts: Vec<PutDescriptor>,
) -> Result<(), Box<dyn std::error::Error>> {
    // Wipe previously generated seeds so the directory reflects exactly the
    // requested corpuses/PUTs. Ignore the error when it does not exist yet.
    match fs::remove_dir_all("./seeds") {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    fs::create_dir_all("./seeds")?;

    for (mut trace, name) in build_corpus(put_registry, &puts, &corpus) {
        if differential_fuzzing {
            trace =
                <PB::ProtocolTypes as ProtocolTypes>::differential_fuzzing_uniformise_put_config(
                    trace,
                );
        }

        trace.to_file(format!("./seeds/{name}.trace"))?;
    }

    log::info!("Generated seed traces into the directory ./seeds");
    Ok(())
}

/// Validate the requested corpus names against the protocol's registered
/// corpuses. [`ALL_CORPORA`] is always accepted, since it is expanded to the
/// full registry by [`build_corpus`]. On failure returns `(available,
/// unknown)` for error reporting, mirroring [`check_if_puts_exist`].
fn check_if_corpora_exist<'a, PB: ProtocolBehavior>(
    corpus_list: &[&'a str],
) -> Result<(), (Vec<&'static str>, Vec<&'a str>)> {
    let available: Vec<&'static str> = PB::corpus_registry()
        .into_iter()
        .map(|(name, _)| name)
        .collect();

    let unknown: Vec<&str> = corpus_list
        .iter()
        .filter(|name| **name != ALL_CORPORA && !available.iter().any(|a| a == *name))
        .copied()
        .collect();

    if unknown.is_empty() {
        Ok(())
    } else {
        Err((available, unknown))
    }
}

fn execute<PB: ProtocolBehavior, P: AsRef<Path>>(
    runner: &Runner<PB>,
    input: P,
    config_trace: ConfigTrace,
    uniformise: bool,
    time: bool,
) {
    let trace = if let Ok(t) = Trace::<PB::ProtocolTypes>::from_file(input.as_ref()) {
        t
    } else {
        log::error!("Invalid trace file {}", input.as_ref().display());
        return;
    };
    let trace = if uniformise {
        <PB::ProtocolTypes as ProtocolTypes>::differential_fuzzing_uniformise_put_config(trace)
    } else {
        trace
    };

    log::debug!("Agents: {:?}", &trace.descriptors);

    // When generating coverage a crash means that no coverage is stored
    // By executing in a fork, even when that process crashes, the other executed code will still
    // yield coverage
    let status = if time {
        let timed =
            crate::execution::TimedRunner::new(runner, input.as_ref().display().to_string());
        ForkedRunner::new(timed).execute_config(trace, config_trace, &mut 0)
    } else {
        ForkedRunner::new(crate::execution::ReportingRunner::new(runner)).execute_config(
            trace,
            config_trace,
            &mut 0,
        )
    };

    match status {
        Ok(s) => {
            log::info!("execution finished with status {s:?}");
            // the child reports how far the trace ran and the agents' states when the trace ends;
            // killed before (a crash, a timeout), it reported nothing
            if matches!(
                s,
                crate::execution::ExecutionStatus::Crashed
                    | crate::execution::ExecutionStatus::Timeout
                    | crate::execution::ExecutionStatus::Interrupted
            ) {
                log::info!(
                    "no final state: the execution ended ({s:?}) before reporting how far the \
                     trace ran; see the crash report above"
                );
            }
        }
        Err(reason) => panic!("failed to execute trace: {reason}"),
    }
}

/// The outcome of one trace file (`execute --outcome`).
#[derive(serde::Serialize)]
struct TraceOutcome {
    trace: String,
    outcome: crate::outcome::Outcome,
}

/// The timeout of `--timeout <seconds>`: the catalogue test's by default, none for 0.
fn timeout_of(matches: &clap::ArgMatches) -> Option<std::time::Duration> {
    match matches.get_one::<u64>("timeout") {
        Some(0) => None,
        Some(seconds) => Some(std::time::Duration::from_secs(*seconds)),
        None => Some(crate::catalogue::TIMEOUT),
    }
}

fn execute_outcome<PB: ProtocolBehavior, P: AsRef<Path>>(
    runner: &Runner<PB>,
    input: P,
    config_trace: ConfigTrace,
    timeout: Option<std::time::Duration>,
    uniformise: bool,
) -> TraceOutcome {
    use crate::outcome::Outcome;

    let trace_name = input.as_ref().display().to_string();
    let Ok(trace) = Trace::<PB::ProtocolTypes>::from_file(input.as_ref()) else {
        log::error!("Invalid trace file {}", input.as_ref().display());
        return TraceOutcome {
            trace: trace_name,
            outcome: Outcome::setup_error("invalid trace file"),
        };
    };
    let trace = if uniformise {
        <PB::ProtocolTypes as ProtocolTypes>::differential_fuzzing_uniformise_put_config(trace)
    } else {
        trace
    };

    let outcome = match runner.execute_outcome(trace, config_trace, timeout) {
        Ok(report) => {
            // the child's stderr (ASan report, panic) where it always went
            eprint!("{}", report.stderr);
            report.outcome
        }
        Err(e) => Outcome::setup_error(e.to_string()),
    };
    log::info!("execution finished with outcome: {outcome}");
    TraceOutcome {
        trace: trace_name,
        outcome,
    }
}

/// The outcome of one witness (`witness`).
#[derive(serde::Serialize)]
struct WitnessOutcome {
    entry: String,
    witness: String,
    put: String,
    outcomes: Vec<crate::outcome::Outcome>,
    /// whether an outcome matches the entry's oracle
    matches_oracle: bool,
}

fn witness_cmd<PB: ProtocolBehavior>(
    put_registry: &PutRegistry<PB>,
    id: &str,
    runs: usize,
    outcome_file: Option<&String>,
    timeout: Option<std::time::Duration>,
) -> ExitCode
where
    PB::ProtocolTypes: 'static,
{
    use crate::catalogue::{witnesses, Catalogue};
    use crate::outcome::{execute_outcome, matches};

    let witnesses: Vec<_> = witnesses::<PB::ProtocolTypes>()
        .into_iter()
        .filter(|w| w.entry == id)
        .collect();
    if witnesses.is_empty() {
        log::error!("no witness of '{id}' in this binary");
        return ExitCode::FAILURE;
    }

    let put = put_registry.default_put_name().to_string();
    let put_catalogue = put_registry.default().catalogue();
    let vendor = put_catalogue
        .as_ref()
        .and_then(|c| c.state.as_ref().ok())
        .map(|s| s.vendor.clone());
    let entry = vendor
        .as_deref()
        .and_then(|v| Catalogue::load(v).ok())
        .and_then(|c| c.entry(id).cloned());
    let Some(entry) = entry else {
        log::error!(
            "'{id}' is not an entry of the catalogue of PUT {put}{}",
            vendor.map(|v| format!(" ({v})")).unwrap_or_default()
        );
        return ExitCode::FAILURE;
    };
    let asan = put_catalogue
        .as_ref()
        .is_some_and(super::catalogue::PutCatalogue::has_asan);

    let mut registry = put_registry.clone();
    let mut options = registry.default_put_options().clone();
    for (key, value) in &entry.put_options {
        if options.get_option(key).is_none() {
            options.add_option(key, value);
        }
    }
    registry.set_default_options(options);
    let runner = Runner::new(registry.clone(), Spawner::new(registry));

    let mut results = vec![];
    for witness in &witnesses {
        let executions = witness.run().executions();
        let outcomes: Vec<_> = (0..runs)
            .map(|_| match execute_outcome(&runner, &executions, timeout) {
                Ok(report) => {
                    eprint!("{}", report.stderr);
                    report.outcome
                }
                Err(e) => crate::outcome::Outcome::setup_error(e.to_string()),
            })
            .collect();
        let matches_oracle = outcomes.iter().any(|o| {
            o.signature().is_some_and(|s| {
                entry
                    .oracle
                    .as_ref()
                    .is_some_and(|oracle| matches(oracle, &s, asan))
            })
        });
        for outcome in &outcomes {
            println!("{id} {} on {put}: {outcome}", witness.name);
        }
        results.push(WitnessOutcome {
            entry: id.into(),
            witness: witness.name.into(),
            put: put.clone(),
            outcomes,
            matches_oracle,
        });
    }

    if let Some(file) = outcome_file {
        if let Err(e) = fs::write(file, serde_json::to_string_pretty(&results).unwrap()) {
            log::error!("cannot write the outcomes to {file}: {e}");
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

fn catalogue_cmd<PB: ProtocolBehavior>(put_registry: &PutRegistry<PB>, json: bool) -> ExitCode
where
    PB::ProtocolTypes: 'static,
{
    let (puts, witnesses) = crate::catalogue::listing(put_registry);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(
                &serde_json::json!({ "puts": puts, "witnesses": witnesses })
            )
            .unwrap()
        );
        return ExitCode::SUCCESS;
    }
    for put in &puts {
        match &put.state {
            Some(state) => {
                println!(
                    "{} ({} {}, {})",
                    put.put,
                    state.vendor,
                    state.version,
                    put.instrumentation.join(", ")
                );
                for (id, entry) in &state.entries {
                    println!("  {id:<16} {}", entry.state);
                }
            }
            None => println!(
                "{}: {}",
                put.put,
                put.error.as_deref().unwrap_or("no catalogue state")
            ),
        }
    }
    println!("witnesses:");
    for w in &witnesses {
        println!("  {:<16} {}::{}", w.entry, w.module, w.name);
    }
    ExitCode::SUCCESS
}

fn catalogue_check_cmd<PB: ProtocolBehavior>(
    put_registry: &PutRegistry<PB>,
    report_file: Option<&String>,
) -> ExitCode
where
    PB::ProtocolTypes: 'static,
{
    let vendors = crate::catalogue::bundled_vendors(put_registry);
    let vendors: Vec<&str> = vendors.iter().map(String::as_str).collect();
    let report = match crate::catalogue::check(put_registry, &vendors) {
        Ok(report) => report,
        Err(e) => {
            log::error!("{e}");
            return ExitCode::FAILURE;
        }
    };

    for problem in &report.problems {
        println!("problem: {problem}");
    }
    for result in &report.results {
        println!("{}: {result}", result.verdict);
    }
    for (case, reason) in &report.skipped {
        println!(
            "skipped: {} {} on {}: {reason}",
            case.entry, case.witness, case.put
        );
    }
    println!("\n{}", report.matrix());

    if let Some(file) = report_file {
        let written = serde_json::to_string_pretty(&report)
            .map_err(|e| e.to_string())
            .and_then(|json| fs::write(file, json).map_err(|e| e.to_string()));
        if let Err(e) = written {
            log::error!("cannot write the report to {file}: {e}");
            return ExitCode::FAILURE;
        }
    }
    if report.problems.is_empty() && report.failures().next().is_none() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn binary_attack<PB: ProtocolBehavior>(
    input: &str,
    output: &str,
    put_registry: &PutRegistry<PB>,
) -> Result<(), Box<dyn std::error::Error>> {
    let spawner = Spawner::new(put_registry.clone());
    let ctx = TraceContext::new(spawner);
    let trace = Trace::<PB::ProtocolTypes>::from_file(input)?;

    log::debug!("Agents: {:?}", &trace.descriptors);

    let mut f = File::create(output).expect("Unable to create file");

    // the steps of the prior traces first, in the order they execute
    for (_, step) in trace.numbered_steps() {
        match &step.action {
            Action::Input(input) => {
                if let Ok(evaluated) = input.recipe.evaluate(&ctx) {
                    f.write_all(&evaluated).expect("Unable to write data");
                } else {
                    log::error!("Recipe is not a `ProtocolMessage` or `OpaqueProtocolMessage`!");
                }
            }
            Action::Output(_) => {}
        }
    }
    Ok(())
}

fn check_if_puts_exist<'a, 'b, PB: ProtocolBehavior>(
    put_registry: &'b PutRegistry<PB>,
    put_list: &[&'a str],
) -> Result<(), (Vec<&'b str>, Vec<&'a str>)> {
    let available_puts: Vec<&str> = put_registry.puts().map(|(name, _)| name).collect();

    let non_available_puts: Vec<&str> = put_list
        .iter()
        .filter_map(|name| {
            if available_puts.iter().any(|x| x == name) {
                None
            } else {
                Some(*name)
            }
        })
        .collect();

    if non_available_puts.is_empty() {
        Ok(())
    } else {
        Err((available_puts, non_available_puts))
    }
}

fn mapper_cmd<PT: ProtocolTypes>(sub_matches: &clap::ArgMatches) -> ExitCode {
    let show_path = sub_matches.get_flag("path");
    // Shorten a (possibly generic) type name by stripping module paths from
    // every path segment while preserving the surrounding structure, e.g.
    // `alloc::vec::Vec<alloc::vec::Vec<u8>>` -> `Vec<Vec<u8>>`.
    let display = |full: &'static str| -> String {
        if show_path {
            return full.to_string();
        }
        let mut out = String::with_capacity(full.len());
        // Accumulate maximal runs of identifier/path chars, then keep only the
        // segment after the last `::`. Keep delimiters (`<`, `>`, `,`, `&`,
        // whitespace, `(`, `)`, ...).
        let mut segment = String::new();
        let flush = |segment: &mut String, out: &mut String| {
            if !segment.is_empty() {
                out.push_str(segment.rsplit("::").next().unwrap_or(segment));
                segment.clear();
            }
        };
        for c in full.chars() {
            if c.is_alphanumeric() || c == '_' || c == ':' {
                segment.push(c);
            } else {
                flush(&mut segment, &mut out);
                out.push(c);
            }
        }
        flush(&mut segment, &mut out);
        out
    };

    let sig = PT::signature();
    let mut functions: Vec<_> = sig.functions.iter().collect();
    // Always sort by short name for readability
    functions.sort_by(|(a, _), (b, _)| {
        display(a.name)
            .cmp(&display(b.name))
            .then_with(|| a.name.cmp(b.name))
    });

    if sub_matches.subcommand_matches("symbols").is_some() {
        for (shape, _) in &functions {
            println!("{}", display(shape.name));
        }
    } else if sub_matches.subcommand_matches("signature").is_some() {
        for (shape, _) in &functions {
            let args = shape
                .argument_types
                .iter()
                .map(|t| display(t.name))
                .collect::<Vec<_>>()
                .join(", ");
            println!(
                "{}({}) -> {}",
                display(shape.name),
                args,
                display(shape.return_type.name)
            );
        }
    } else if sub_matches.subcommand_matches("buildable").is_some() {
        // `min_gen_depth` and `min_gen_size` are `None` for exactly the symbols the term zoo can
        // build no closed term for, at any budget (see
        // [`crate::algebra::signature::Signature::min_gen_depth`]): `[no_mutate]` symbols, and
        // symbols with an argument type the zoo cannot build. The zoo never generates them.
        let rows: Vec<_> = functions
            .iter()
            .map(|(shape, _)| {
                (
                    display(shape.name),
                    shape.argument_types.len(),
                    sig.min_gen_depth(shape.name),
                    sig.min_gen_size(shape.name),
                )
            })
            .collect();

        let name_width = rows
            .iter()
            .map(|(name, ..)| name.len())
            .chain(std::iter::once("SYMBOL".len()))
            .max()
            .unwrap_or_default();
        // Missing costs print as `-` rather than as a number, so a column stays scannable.
        let cell = |value: Option<String>| value.unwrap_or_else(|| "-".to_string());

        println!(
            "{:<name_width$}  {:>4}  {:>9}  {:>8}  BUILDABLE",
            "SYMBOL", "ARGS", "MIN DEPTH", "MIN SIZE"
        );
        for (name, args, depth, size) in &rows {
            println!(
                "{:<name_width$}  {:>4}  {:>9}  {:>8}  {}",
                name,
                args,
                cell(depth.map(|depth| depth.to_string())),
                cell(size.map(|size| size.to_string())),
                if depth.is_some() { "yes" } else { "no" }
            );
        }

        // On stderr, so that stdout stays a pipeable table.
        let unbuildable = rows
            .iter()
            .filter(|(_, _, depth, _)| depth.is_none())
            .count();
        eprintln!("\n{unbuildable} of {} symbols unbuildable", rows.len());
    } else {
        eprintln!(
            "mapper: expected a subcommand. Use 'mapper symbols', 'mapper signature' or 'mapper \
             buildable'"
        );
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_put_may_follow_the_subcommand() {
        super::create_app("puffin").debug_assert();
        for args in [
            ["puffin", "witness", "CVE-X", "--put", "p"],
            ["puffin", "--put", "p", "witness", "CVE-X"],
        ] {
            let matches = super::create_app("puffin").get_matches_from(args);
            assert_eq!(
                matches.get_one::<String>("put").map(String::as_str),
                Some("p")
            );
        }
    }

    /// `-T` is refused where it would be ignored (audit F-12).
    #[test]
    fn the_put_is_refused_where_it_would_be_ignored() {
        let problem = |args: &[&str]| {
            super::put_flag_problem(&super::create_app("puffin").get_matches_from(args)).is_some()
        };
        assert!(problem(&["puffin", "-T", "a", "seed", "--puts", "b"]));
        assert!(problem(&["puffin", "seed", "--puts", "b", "-T", "a"]));
        assert!(problem(&[
            "puffin",
            "-T",
            "a",
            "differential-execute",
            "b",
            "c",
            "t"
        ]));
        assert!(problem(&["puffin", "-T", "a", "plot", "t", "svg", "out"]));
        assert!(!problem(&["puffin", "-T", "a", "seed"]));
        assert!(!problem(&["puffin", "seed", "--puts", "a,b"]));
        assert!(!problem(&["puffin", "-T", "a", "execute", "t"]));
        assert!(!problem(&["puffin", "-T", "a", "catalogue"]));
        assert!(!problem(&["puffin", "differential-execute", "b", "c", "t"]));
    }

    /// Every subcommand -T is refused on exists (audit F-12).
    #[test]
    fn the_subcommands_that_ignore_the_put_exist() {
        let app = super::create_app("puffin");
        for name in super::IGNORE_THE_PUT {
            assert!(app.find_subcommand(name).is_some(), "{name}");
        }
    }
}
