//! Checked binary-FDT rewriting for the next-stage platform description.
//!
//! Header, token, and string-table manipulation is private to Runtime. The
//! module uses only safe Rust and rejects malformed input. The binary layout
//! follows Devicetree Specification v0.4, section 5.2:
//! <https://github.com/devicetree-org/devicetree-specification/releases/tag/v0.4>.

#![forbid(unsafe_code)]

use alloc::{format, string::String, vec::Vec};
use core::mem::size_of;

use crate::{Error, Result};

/// A static physical-memory reservation to expose to the next stage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Reservation {
    address: u64,
    size: u64,
}

impl Reservation {
    /// Creates a non-empty reservation.
    pub(super) const fn new(address: u64, size: u64) -> Option<Self> {
        if size == 0 {
            None
        } else {
            Some(Self { address, size })
        }
    }

    /// Returns the reservation start address.
    const fn address(self) -> u64 {
        self.address
    }

    /// Returns the reservation size in bytes.
    const fn size(self) -> u64 {
        self.size
    }
}

mod format;
mod plan;
mod writer;

use format::Layout;
use plan::EditPlan;

/// Validates the complete DTB before Runtime retains its address.
pub(super) fn validate(source: &[u8]) -> Result<()> {
    let layout = Layout::parse(source)?;
    plan::validate_structure(layout.structure, layout.strings)
}

/// Records the destination capacity in a prepared DTB without resizing it.
///
/// The caller must copy the prepared bytes and initialize the remaining
/// destination storage before exposing the DTB with its enlarged `totalsize`.
pub(super) fn set_total_size(output: &mut [u8], capacity: usize) -> Result<()> {
    if output.len() < format::HEADER_SIZE {
        return Err(Error::InvalidArgs);
    }
    if output.len() > capacity {
        return Err(Error::NotEnoughResources);
    }
    writer::write_header_field(output, format::TOTAL_SIZE_OFFSET, capacity)
}

/// Returns a validated DTB with the requested next-stage edits.
/** `/chosen` 下的属性名：告诉下一阶段机密区的边界（便于证明与诊断）。 */
const CHOSEN_REGION: &str = "atfield,confidential-region";

pub(super) fn prepare_next_stage(
    source: &[u8],
    reservations: &[Reservation],
    hidden_node_paths: &[&str],
    chosen_region: Option<Reservation>,
) -> Result<Vec<u8>> {
    if hidden_node_paths
        .iter()
        .any(|path| !path.starts_with('/') || *path == "/" || path.as_bytes().contains(&0))
    {
        return Err(Error::InvalidArgs);
    }

    let layout = Layout::parse(source)?;
    // 多个保留区按出现顺序编号：`mmode_resv1@<addr>`、`mmode_resv2@<addr>`……
    let names: Vec<String> = reservations
        .iter()
        .enumerate()
        .map(|(index, reservation)| format!("mmode_resv{}@{:x}", index + 1, reservation.address()))
        .collect();
    let name_refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let edits = plan::plan_edits(
        layout.structure,
        layout.strings,
        hidden_node_paths,
        &name_refs,
    )?;
    let mut structure = layout.structure.to_vec();
    nop_nodes(&mut structure, &edits.hidden_nodes)?;

    if reservations.is_empty() && chosen_region.is_none() {
        let mut output = source[..layout.total_size].to_vec();
        let end = layout
            .structure_offset
            .checked_add(structure.len())
            .ok_or(Error::Overflow)?;
        output
            .get_mut(layout.structure_offset..end)
            .ok_or(Error::InvalidArgs)?
            .copy_from_slice(&structure);
        Ok(output)
    } else {
        apply_edits(&layout, &edits, &structure, reservations, &names, chosen_region)
    }
}

fn apply_edits(
    layout: &Layout<'_>,
    edits: &EditPlan,
    structure: &[u8],
    reservations: &[Reservation],
    names: &[String],
    chosen_region: Option<Reservation>,
) -> Result<Vec<u8>> {
    let mut strings = layout.strings.to_vec();
    let mut inserts: Vec<(usize, Vec<u8>)> = Vec::new();
    if !reservations.is_empty() {
        build_reservation_insert(edits, reservations, names, &mut strings, &mut inserts)?;
    }
    if let Some(region) = chosen_region {
        build_chosen_insert(edits, region, &mut strings, &mut inserts)?;
    }
    // 从后往前插，前面的偏移才不会被已经插入的字节推走。
    inserts.sort_by_key(|(offset, _)| core::cmp::Reverse(*offset));
    let mut rewritten = structure.to_vec();
    for (offset, bytes) in inserts {
        if offset > rewritten.len() {
            return Err(Error::InvalidArgs);
        }
        rewritten.splice(offset..offset, bytes);
    }
    writer::rebuild(layout, &rewritten, &strings)
}

/// 把保留区节点组装成一次插入（父节点不存在时连父节点一起造）。
fn build_reservation_insert(
    edits: &EditPlan,
    reservations: &[Reservation],
    names: &[String],
    strings: &mut Vec<u8>,
    inserts: &mut Vec<(usize, Vec<u8>)>,
) -> Result<()> {
    if let Some(reserved) = edits.reserved_memory.as_ref()
        && (!reserved.accepts_firmware_child
            || reserved.cells != edits.root_cells
            || edits.reservation_exists)
    {
        return Err(Error::InvalidArgs);
    }
    let cells = edits
        .reserved_memory
        .as_ref()
        .map(|node| node.cells)
        .unwrap_or(edits.root_cells);
    plan::validate_cell_widths(cells)?;

    let address_cells_name = writer::append_string(strings, "#address-cells")?;
    let size_cells_name = writer::append_string(strings, "#size-cells")?;
    let ranges_name = writer::append_string(strings, "ranges")?;
    let reg_name = writer::append_string(strings, "reg")?;
    let no_map_name = writer::append_string(strings, "no-map")?;

    let mut children = Vec::new();
    for (reservation, name) in reservations.iter().zip(names) {
        writer::push_begin_node(&mut children, name)?;
        let mut encoded_range = Vec::new();
        writer::push_cells(&mut encoded_range, reservation.address(), cells.address_cells)?;
        writer::push_cells(&mut encoded_range, reservation.size(), cells.size_cells)?;
        writer::push_property(&mut children, reg_name, &encoded_range)?;
        writer::push_property(&mut children, no_map_name, &[])?;
        writer::push_u32(&mut children, format::END_NODE);
    }

    let (insertion_offset, insertion) = if let Some(reserved) = edits.reserved_memory.as_ref() {
        (reserved.end, children)
    } else {
        let mut parent = Vec::new();
        writer::push_begin_node(&mut parent, "reserved-memory")?;
        writer::push_property(
            &mut parent,
            address_cells_name,
            &cells.address_cells.to_be_bytes(),
        )?;
        writer::push_property(
            &mut parent,
            size_cells_name,
            &cells.size_cells.to_be_bytes(),
        )?;
        writer::push_property(&mut parent, ranges_name, &[])?;
        parent.extend_from_slice(&children);
        writer::push_u32(&mut parent, format::END_NODE);
        (edits.root_end, parent)
    };

    inserts.push((insertion_offset, insertion));
    Ok(())
}

/// 把 `atfield,confidential-region = <addr, size>` 插进 `/chosen`。
///
/// 只在 `/chosen` 已存在时插入（QEMU virt 一定有；没有就报错，而不是悄悄造节点）。
fn build_chosen_insert(
    edits: &EditPlan,
    region: Reservation,
    strings: &mut Vec<u8>,
    inserts: &mut Vec<(usize, Vec<u8>)>,
) -> Result<()> {
    // 属性必须排在子节点之前：有子节点就插在第一个子节点前面。
    let end = edits
        .chosen_first_child
        .or(edits.chosen_end)
        .ok_or(Error::InvalidArgs)?;
    if edits
        .chosen_properties
        .iter()
        .any(|name| name == CHOSEN_REGION)
    {
        return Err(Error::InvalidArgs);
    }
    let name = writer::append_string(strings, CHOSEN_REGION)?;
    let cells = edits.root_cells;
    plan::validate_cell_widths(cells)?;
    let mut value = Vec::new();
    writer::push_cells(&mut value, region.address(), cells.address_cells)?;
    writer::push_cells(&mut value, region.size(), cells.size_cells)?;
    let mut property = Vec::new();
    writer::push_property(&mut property, name, &value)?;
    inserts.push((end, property));
    Ok(())
}

fn nop_nodes(structure: &mut [u8], spans: &[core::ops::Range<usize>]) -> Result<()> {
    for span in spans {
        for word in structure
            .get_mut(span.clone())
            .ok_or(Error::InvalidArgs)?
            .chunks_exact_mut(size_of::<u32>())
        {
            word.copy_from_slice(&format::NOP.to_be_bytes());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
