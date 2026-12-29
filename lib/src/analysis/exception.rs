use std::backtrace::Backtrace;

use bytemuck::{Pod, Zeroable};
use ds_rom::rom::{Arm9, Arm9Error, Autoload};
use snafu::Snafu;

use crate::{
    config::{module::FIND_EXCEPTION_TABLE_SYMBOL_NAME, section::SectionCodeError},
    util::bytes::FromSlice,
};

pub struct ExceptionData<'a> {
    pub exception_start: Option<u32>,
    pub find_exception_table_fn: &'static FindExceptionTableFn,
    pub find_exception_table_fn_addr: u32,
    pub exceptix_start: u32,
    pub exceptix_end: u32,
    pub exception_table: &'a [ExceptionTableEntry],
}

pub struct FindExceptionTableFn {
    pub code: &'static [u8],
    // Offset of pool constants to the start and end of .exceptix
    pub exceptix_start_offset: u32,
    pub exceptix_end_offset: u32,
}

const FIND_EXCEPTION_TABLE_FUNCTIONS: &[FindExceptionTableFn] = &[
    FindExceptionTableFn {
        code: &[
            0x10, 0x20, 0x9f, 0xe5, // ldr r2, [pc, #0x10]
            0x10, 0x10, 0x9f, 0xe5, // ldr r1, [pc, #0x10]
            0x0c, 0x20, 0x80, 0xe5, // str r2, [r0, #0xc]
            0x10, 0x10, 0x80, 0xe5, // str r1, [r0, #0x10]
            0x01, 0x00, 0xa0, 0xe3, // mov r0, #1
            0x1e, 0xff, 0x2f, 0xe1, // bx lr
        ],
        exceptix_start_offset: 0x18,
        exceptix_end_offset: 0x1c,
    },
    FindExceptionTableFn {
        code: &[
            0x02, 0x49, // ldr r1, [pc, #0x8]
            0xc1, 0x60, // str r1, [r0, #0xc]
            0x02, 0x49, // ldr r1, [pc, #0x8]
            0x01, 0x61, // str r1, [r0, #0x10]
            0x01, 0x20, // movs r0, #1
            0x70, 0x47, // bx lr
        ],
        exceptix_start_offset: 0xc,
        exceptix_end_offset: 0x10,
    },
];

#[repr(C)]
#[derive(Zeroable, Pod, Clone, Copy)]
pub struct ExceptionTableEntry {
    pub function_address: u32,
    pub function_length: u32,
    /// This is a pointer if `(function_length & 1) == 0`, otherwise it's the whole exception record.
    pub exception_record: u32,
}

impl ExceptionTableEntry {
    pub fn has_long_exception_record(&self) -> bool {
        self.function_length & 1 == 0
    }

    pub fn exception_record_pointer(&self) -> Option<u32> {
        self.has_long_exception_record().then_some(self.exception_record)
    }
}

#[derive(Debug, Snafu)]
pub enum ExceptionDataError {
    #[snafu(display("Failed to cast data to exception table entry: {}\n{}", error, backtrace))]
    PodCastError { error: bytemuck::PodCastError, backtrace: Backtrace },
    #[snafu(transparent)]
    SectionCode { source: SectionCodeError },
    #[snafu(transparent)]
    Arm9 { source: Arm9Error },
}

impl<'a> ExceptionData<'a> {
    pub fn analyze(
        arm9: &'a Arm9,
        unknown_autoloads: &[&Autoload],
    ) -> Result<Option<Self>, ExceptionDataError> {
        let arm9_code = arm9.code()?;

        let mut exceptix_result =
            Self::find_exception_table_function(arm9_code, arm9.base_address())?;
        if exceptix_result.is_none() {
            for autoload in unknown_autoloads {
                exceptix_result =
                    Self::find_exception_table_function(autoload.code(), autoload.base_address())?;
                if exceptix_result.is_some() {
                    break;
                }
            }
        }

        let Some((
            find_exception_table_fn,
            find_exception_table_fn_addr,
            exceptix_start,
            exceptix_end,
        )) = exceptix_result
        else {
            return Ok(None);
        };

        let base_address = arm9.base_address();
        let start = (exceptix_start - base_address) as usize;
        let end = (exceptix_end - base_address) as usize;
        let exception_table: &[ExceptionTableEntry] =
            bytemuck::try_cast_slice(&arm9_code[start..end])
                .map_err(|error| PodCastSnafu { error }.build())?;

        let exception_start =
            exception_table.iter().filter_map(|entry| entry.exception_record_pointer()).min();

        Ok(Some(ExceptionData {
            exception_start,
            find_exception_table_fn,
            find_exception_table_fn_addr,
            exceptix_start,
            exceptix_end,
            exception_table,
        }))
    }

    pub fn find_exception_table_function(
        module_code: &[u8],
        base_address: u32,
    ) -> Result<Option<(&'static FindExceptionTableFn, u32, u32, u32)>, ExceptionDataError> {
        let end_address = base_address + module_code.len() as u32;
        log::debug!(
            "Searching for exception table in {:#010x}..{:#010x}",
            base_address,
            end_address
        );

        for address in (base_address..end_address).step_by(4) {
            let code = &module_code[(address - base_address) as usize..];
            let Some(find_exception_table_fn) = FIND_EXCEPTION_TABLE_FUNCTIONS
                .iter()
                .find(|get_exceptix| code.starts_with(get_exceptix.code))
            else {
                continue;
            };

            let exceptix_start = u32::from_le_slice(
                &code[find_exception_table_fn.exceptix_start_offset as usize
                    ..find_exception_table_fn.exceptix_start_offset as usize + 4],
            );
            let exceptix_end = u32::from_le_slice(
                &code[find_exception_table_fn.exceptix_end_offset as usize
                    ..find_exception_table_fn.exceptix_end_offset as usize + 4],
            );

            log::debug!(
                "Found {} function at {:#010x} with .exceptix start {:#010x} and end {:#010x}",
                FIND_EXCEPTION_TABLE_SYMBOL_NAME,
                address,
                exceptix_start,
                exceptix_end
            );

            return Ok(Some((find_exception_table_fn, address, exceptix_start, exceptix_end)));
        }
        Ok(None)
    }
}
