use benchcheck_core::MachineInfo;
use std::env;
use sysinfo::System;

pub fn collect_machine_info() -> MachineInfo {
    let mut system = System::new();

    system.refresh_memory();

    let hostname = env::var("COMPUTERNAME")
        .or_else(|_| env::var("HOSTNAME"))
        .unwrap_or_else(|_| "unknown".to_string());

    let logical_cpu_count = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1);

    let operating_system = env::consts::OS.to_string();
    let architecture = env::consts::ARCH.to_string();

    let total_memory_bytes = system.total_memory();
    let available_memory_bytes = system.available_memory();

    MachineInfo {
        hostname,
        operating_system,
        architecture,
        logical_cpu_count,
        total_memory_bytes,
        available_memory_bytes,
    }
}
