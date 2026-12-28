mod core;
mod icon_art;
mod single_instance;
mod ui;

fn main() {
    // Hidden privileged helper for one-shot service/system operations. It must
    // run before single-instance/GUI initialization and receives its request
    // as JSON on stdin.
    if std::env::args()
        .skip(1)
        .any(|arg| arg == core::privileged::SERVICE_OP_ARG)
    {
        let exit_code = match core::privileged::run_helper() {
            Ok(()) => 0,
            Err(err) => {
                eprintln!("zapret2-gui --service-op: {err:#}");
                1
            }
        };
        std::process::exit(exit_code);
    }

    // Hidden privileged helper for the strategy auto-tester. It must run
    // before single-instance/GUI initialization because it has no desktop
    // session and communicates through stdin/stdout.
    if std::env::args()
        .skip(1)
        .any(|arg| arg == core::service::TESTER_WORKER_ARG)
    {
        let exit_code = match core::service::run_tester_worker() {
            Ok(()) => 0,
            Err(err) => {
                eprintln!("zapret2-gui --tester-worker: {err:#}");
                1
            }
        };
        std::process::exit(exit_code);
    }

    // Must be the first thing the process does: a second copy activates the
    // running instance and exits before touching settings or nfqws2.
    let single_instance = single_instance::SingleInstance::acquire();
    ui::launch(single_instance);
}
