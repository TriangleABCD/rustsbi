// SPDX-License-Identifier: MulanPSL-2.0 OR MIT

use runtime::memory::{PhysAddr, PhysAddrRange};

// Must match AT-Field linker.ld `_conf_start` / `_conf_end` (-m 8G high 4 GiB).
const ATFIELD_ENTRY: usize = 0x1_8000_0000;
const ATFIELD_CONFIDENTIAL_SIZE: usize = 0x1_0000_0000;

const ROLE_PRIMARY: usize = 0;
const ROLE_SECONDARY: usize = 1;

static NEXT_STAGE_FDT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static PRIMARY_DONE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
// Serializes secondary init + return log to avoid inter-component 16550 UART THR races.
static SECONDARY_SERIAL: spin::Mutex<()> = spin::Mutex::new(());

pub(crate) fn confidential_reservation() -> Option<PhysAddrRange> {
    PhysAddrRange::from_start_len(PhysAddr::new(ATFIELD_ENTRY), ATFIELD_CONFIDENTIAL_SIZE).ok()
}

pub(crate) fn set_next_stage_fdt(address: usize) {
    NEXT_STAGE_FDT.store(address, core::sync::atomic::Ordering::Release);
}

pub(crate) fn hart_init(is_boot_hart: bool) {
    if !is_boot_hart {
        while !PRIMARY_DONE.load(core::sync::atomic::Ordering::Acquire) {
            core::hint::spin_loop();
        }
    }

    let _serial = if is_boot_hart {
        None
    } else {
        Some(SECONDARY_SERIAL.lock())
    };

    let hart_id = riscv::register::mhartid::read();
    // SAFETY: AT-Field image is preloaded at `ATFIELD_ENTRY` and follows the C ABI.
    let entry: extern "C" fn(usize, usize, usize, usize) =
        unsafe { core::mem::transmute(ATFIELD_ENTRY) };
    let role = if is_boot_hart {
        ROLE_PRIMARY
    } else {
        ROLE_SECONDARY
    };
    let fdt = NEXT_STAGE_FDT.load(core::sync::atomic::Ordering::Acquire);
    let foreign_trap = runtime::trap::rustsbi_foreign_trap as *const () as usize;
    entry(hart_id, role, fdt, foreign_trap);

    log::info!("AT Field returned control to the firmware");

    if is_boot_hart {
        PRIMARY_DONE.store(true, core::sync::atomic::Ordering::Release);
    }
}
