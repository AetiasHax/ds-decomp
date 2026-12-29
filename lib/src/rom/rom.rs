use std::borrow::Cow;

use ds_rom::rom::{Arm9AutoloadError, Arm9Error, DsiProgramAutoloadError, OverlayError, Rom};
use snafu::Snafu;

use crate::config::module::ModuleKind;

#[derive(Debug, Snafu)]
pub enum RomGetCodeError {
    #[snafu(display("Module {} not found", module_kind))]
    ModuleNotFound { module_kind: ModuleKind },
    #[snafu(transparent)]
    Arm9 { source: Arm9Error },
    #[snafu(transparent)]
    Overlay { source: OverlayError },
    #[snafu(transparent)]
    Arm9Autoload { source: Arm9AutoloadError },
    #[snafu(transparent)]
    DsiProgramAutoload { source: DsiProgramAutoloadError },
}

pub trait RomExt {
    /// Returns the full binary code of the given module.
    ///
    /// # Errors
    ///
    /// This function will return an error if the given module does not exist in the ROM or if
    /// [`ds_rom::rom::Arm9::code`] or [`ds_rom::rom::Arm9::autoloads`] fail.
    fn get_code(&self, kind: ModuleKind) -> Result<Cow<'_, [u8]>, RomGetCodeError>;
}

impl RomExt for Rom<'_> {
    fn get_code(&self, kind: ModuleKind) -> Result<Cow<'_, [u8]>, RomGetCodeError> {
        match kind {
            ModuleKind::Arm9 => Ok(self.arm9().code()?.into()),
            ModuleKind::Overlay(id) => Ok(self
                .arm9_overlays()
                .get(id as usize)
                .ok_or_else(|| RomGetCodeError::ModuleNotFound { module_kind: kind })?
                .code()?
                .into()),
            ModuleKind::Autoload(autoload_kind) => {
                let autoloads = self.arm9().autoloads()?;
                let autoload = autoloads
                    .iter()
                    .find(|a| a.kind() == autoload_kind)
                    .ok_or_else(|| RomGetCodeError::ModuleNotFound { module_kind: kind })?;
                Ok(autoload.code().to_owned().into())
            }
            ModuleKind::Arm9iAutoload(autoload_kind) => {
                let arm9 = self.arm9();
                let autoloads = self
                    .arm9i()
                    .ok_or_else(|| RomGetCodeError::ModuleNotFound { module_kind: kind })?
                    .autoloads(arm9)?;
                let autoload = autoloads
                    .iter()
                    .find(|a| a.kind() == autoload_kind)
                    .ok_or_else(|| RomGetCodeError::ModuleNotFound { module_kind: kind })?;
                Ok(autoload.code().to_owned().into())
            }
        }
    }
}
