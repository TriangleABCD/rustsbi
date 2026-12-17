//! AT Field（TSM）把 trap 交回来的入口。
//!
//! TSM 持有 `mtvec`，凡是"不归它处理"的 trap 都由这里处理。**调用式转发**：
//! 不跳回固件自己的 trap entry（那套 entry 需要 `mscratch`/栈协议，已被 TSM 占用），
//! 而是由 TSM 显式传参 + 传一份寄存器数组，这里构造出同样形状的 `SavedTrap`，
//! 走同一条 `dispatch::trap_dispatch`。
//!
//! 跨镜像只共享一个布局约定：`regs` 指向 32 个 `usize`，**下标 = 寄存器号**
//! （`x0` 槽保留不用）。`cause`/`epc`/`tval`/`mstatus` 显式传参，这样两边的
//! `struct` 不需要互相对拷。
//!
//! 返回时把 `epc` 与 `mstatus` 写回 out 参数：固件可能改过它们（例如把 trap
//! 注入回 S、或为 HSM start 换掉返回上下文），TSM 必须按改后的值 `mret`。

use super::dispatch::trap_dispatch;
use super::frame::{GeneralRegs, SavedTrap, TrapFrame, TrapInfo};
use csr::{Read, Write, machine};

/// 由 TSM 的 trap 分派调用。**不返回任何值**，结果通过 out 参数给出。
///
/// # Safety
///
/// - 在 M 模式、`MIE=0`、当前 hart 上调用（TSM 的 trap 上下文满足）；
/// - `regs` 指向调用方独占的 32 个字；
/// - `cause`/`epc`/`tval`/`mstatus` 必须是这次 trap 的原始事实；
/// - `out_epc`/`out_mstatus` 非空且可写。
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
    // 契约：进入 dispatch 时 `mscratch` 为零。TSM 的值先收好，出来原样还回去。
    let saved_scratch: usize;
    // SAFETY: `mscratch` 是 M 模式可读写 CSR；这里只是借它一下。
    unsafe {
        core::arch::asm!("csrrw {}, mscratch, zero", out(reg) saved_scratch, options(nostack));
    }

    let mut general = GeneralRegs::default();
    for id in 1..32u8 {
        // SAFETY: 调用方保证 `regs` 指向 32 个可读的字；`id` 在 1..32 内。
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
            // 非虚拟化的 trap 用不到这两个字段；真要做 VS 转发时再读 mtval2/mtinst。
            tval2: 0,
            instruction: 0,
        },
        // 0 = 不是嵌套的 Runtime trap（TSM 调用我们时不在 Runtime 上下文里）。
        runtime_stack: 0,
    };

    // SAFETY: 上面构造的现场与 `trap_dispatch` 的契约一致（M 模式、MIE=0、
    // mscratch=0、现场完整）。
    unsafe { trap_dispatch(&mut saved) };

    for id in 1..32u8 {
        // SAFETY: 同上的数组。
        unsafe { *regs.add(id as usize) = saved.frame.general.read(id) };
    }
    // SAFETY: 调用方保证两个 out 指针可写。
    unsafe {
        *out_epc = saved.frame.epc;
        // RV64 下 `saved.frame.status` 已是完整的 64 位 `mstatus`（含 MPV/GVA 等高 32 位）；
        // 不能再把旧的 `status_high << 32` 按位 OR 回去，否则会撤销 `leave_virtualization()`
        // 等对高 32 位清零的修改。
        *out_mstatus = usize::from(saved.frame.status);
        core::arch::asm!("csrw mscratch, {}", in(reg) saved_scratch, options(nostack));
    }
}
