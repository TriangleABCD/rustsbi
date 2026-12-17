// SPDX-License-Identifier: MulanPSL-2.0 OR MIT

use super::dispatch::trap_dispatch;
use super::frame::{GeneralRegs, SavedTrap, TrapFrame, TrapInfo};
use csr::{Read, Write, machine};

/// Call-in trap forwarding entry invoked by the external TSM (AT Field).
///
/// # Safety
///
/// Must be called in M-mode (`MIE = 0`) with `regs` pointing to 32 exclusive `usize` slots
/// and `out_epc`/`out_mstatus` non-null writable pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rustsbi_foreign_trap(
    cause: usize,
    epc: usize,
    tval: usize,
    mstatus: usize,
    regs: *mut usize,
    out_epc: *mut usize,
    out_mstatus: *mut usize,
) {
    // Runtime `trap_dispatch` expects `mscratch == 0`; preserve TSM's TrapFrame pointer across call.
    let saved_scratch: usize;
    // SAFETY: `mscratch` is writable in M-mode and restored before returning.
    unsafe {
        core::arch::asm!("csrrw {}, mscratch, zero", out(reg) saved_scratch, options(nostack));
    }

    let mut general = GeneralRegs::default();
    for id in 1..32u8 {
        // SAFETY: Caller guarantees `regs` points to 32 valid `usize` entries.
        general.write(id, unsafe { *regs.add(id as usize) });
    }

    let status_high = mstatus >> 32;
    let has_hypervisor = machine::Isa::read().has_extension('H');
    let mut saved = SavedTrap {
        frame: TrapFrame {
            general,
            epc,
            status: machine::Status::<Write>::from_bits(mstatus),
            status_high,
        },
        info: TrapInfo {
            epc,
            status: <machine::Status<Read>>::from_bits(mstatus),
            status_high,
            has_hypervisor,
            cause,
            tval,
            tval2: 0,
            instruction: 0,
        },
        runtime_stack: 0,
    };

    // SAFETY: `saved` satisfies `trap_dispatch` invariants (M-mode, MIE=0, mscratch=0).
    unsafe { trap_dispatch(&mut saved) };

    for id in 1..32u8 {
        // SAFETY: Caller guarantees `regs` points to 32 writable `usize` entries.
        unsafe { *regs.add(id as usize) = saved.frame.general.read(id) };
    }
    // SAFETY: Caller guarantees `out_epc`/`out_mstatus` are writable; restore `mscratch`.
    unsafe {
        *out_epc = saved.frame.epc;
        // On RV64 `saved.frame.status` already holds the full 64-bit mstatus (including MPV/GVA).
        *out_mstatus = usize::from(saved.frame.status);
        core::arch::asm!("csrw mscratch, {}", in(reg) saved_scratch, options(nostack));
    }
}
