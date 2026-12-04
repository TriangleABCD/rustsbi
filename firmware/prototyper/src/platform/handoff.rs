//! Policy for the platform description passed to the next stage.
//!
//! Discovery records selected resources; this module decides which memory and
//! nodes must be hidden after firmware has selected and bound its devices.

use runtime::{
    PlatformDescription, Result,
    memory::{MemoryRegistry, PhysAddr},
};

/// Prepares the next-stage FDT from the bound platform policy.
pub(super) fn prepare_device_tree(
    memory: &MemoryRegistry,
    hidden_node_paths: &[&str],
    device_tree: PlatformDescription,
) -> Result<PhysAddr> {
    let firmware_reservation =
        (!memory.firmware_is_reserved()).then(|| memory.firmware_image_range());
    // TSM 的机密区也必须从宿主的视角里被标走：那 4 GiB 在 /memory 里，但宿主不能用。
    let confidential = crate::atfield::confidential_reservation();
    match (firmware_reservation, confidential) {
        (Some(firmware), Some(confidential)) => {
            device_tree.prepare_next_stage(&[firmware, confidential], hidden_node_paths)
        }
        (Some(firmware), None) => device_tree.prepare_next_stage(&[firmware], hidden_node_paths),
        (None, Some(confidential)) => {
            device_tree.prepare_next_stage(&[confidential], hidden_node_paths)
        }
        (None, None) => device_tree.prepare_next_stage(&[], hidden_node_paths),
    }
}
