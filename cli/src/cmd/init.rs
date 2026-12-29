use std::{
    borrow::Cow,
    path::{Path, PathBuf},
};

use anyhow::{Result, bail};
use clap::Args;
use ds_decomp::config::{
    config::{Config, ConfigArm9iAutoload, ConfigAutoload, ConfigModule, ConfigOverlay},
    delinks::Delinks,
    module::{AnalysisOptions, Module, ModuleKind},
    symbol::SymbolMaps,
};
use ds_rom::rom::{
    Rom, RomConfig, RomLoadOptions,
    raw::{Arm9iAutoloadKind, AutoloadKind},
};
use path_slash::PathBufExt;
use pathdiff::diff_paths;

use crate::{
    config::program::Program,
    util::io::{create_dir_all, create_file, open_file},
};

/// Generates a config for the given extracted ROM.
#[derive(Args)]
pub struct Init {
    /// Path to config file in the extract directory.
    #[arg(long, short = 'r')]
    pub rom_config: PathBuf,

    /// Output path.
    #[arg(long, short = 'o')]
    pub output_path: PathBuf,

    /// Dry run, do not write files to output path.
    #[arg(long, short = 'd')]
    pub dry: bool,

    /// Path to build directory.
    #[arg(long, short = 'b')]
    pub build_path: PathBuf,

    /// Skips relocation analysis across modules. symbols.txt and relocs.txt will be incomplete.
    #[arg(long, hide = true)]
    pub skip_reloc_analysis: bool,

    /// Generates function symbols when a local function call doesn't lead to a known function. This can happen if the
    /// destination function is encrypted or otherwise wasn't found during function analysis.
    #[arg(long, hide = true)]
    pub allow_unknown_function_calls: bool,

    /// Adds a comment to every relocation in relocs.txt explaining where/why it was generated.
    #[arg(long, hide = true)]
    pub provide_reloc_source: bool,
}

impl Init {
    pub fn run(&self) -> Result<()> {
        let rom = Rom::load(&self.rom_config, RomLoadOptions {
            compress: false,
            encrypt: false,
            load_files: false,
            ..Default::default()
        })?;

        let arm9_output_path = self.output_path.join("arm9");
        let arm9_overlays_output_path = arm9_output_path.join("overlays");
        let arm9_config_path = arm9_output_path.join("config.yaml");

        let mut symbol_maps = SymbolMaps::new();

        let analysis_options = AnalysisOptions {
            allow_unknown_function_calls: self.allow_unknown_function_calls,
            provide_reloc_source: self.provide_reloc_source,
        };

        let autoloads = rom.arm9().autoloads()?;
        let unknown_autoloads = autoloads
            .iter()
            .filter(|autoload| matches!(autoload.kind(), AutoloadKind::Unknown(_)))
            .collect::<Vec<_>>();

        let main = Module::analyze_arm9(
            rom.arm9(),
            &unknown_autoloads,
            &mut symbol_maps,
            &analysis_options,
        )?;
        let overlays = rom
            .arm9_overlays()
            .iter()
            .map(|ov| Ok(Module::analyze_overlay(ov, &mut symbol_maps, &analysis_options)?))
            .collect::<Result<Vec<_>>>()?;
        let autoloads = autoloads
            .iter()
            .map(|autoload| match autoload.kind() {
                AutoloadKind::Main => {
                    todo!() // TODO: Analyze main autoload
                }
                AutoloadKind::Itcm => {
                    Ok(Module::analyze_itcm(autoload, &mut symbol_maps, &analysis_options)?)
                }
                AutoloadKind::Dtcm => {
                    Ok(Module::analyze_dtcm(autoload, &mut symbol_maps, &analysis_options)?)
                }
                AutoloadKind::Unknown(_) => Ok(Module::analyze_unknown_autoload(
                    autoload,
                    &mut symbol_maps,
                    &analysis_options,
                )?),
            })
            .collect::<Result<Vec<_>>>()?;
        let dsi_autoloads = if let Some(arm9i) = rom.arm9i() {
            arm9i
                .autoloads(rom.arm9())?
                .iter()
                .map(|autoload| {
                    match autoload.kind() {
                        Arm9iAutoloadKind::Main => {
                            todo!() // TODO: Analyze ARM9i
                        }
                    }
                })
                .collect::<Result<Vec<_>>>()?
        } else {
            Vec::new()
        };

        let mut program = Program::new(main, overlays, autoloads, dsi_autoloads, symbol_maps);
        if !self.skip_reloc_analysis {
            program.analyze_cross_references(&analysis_options)?;
        }

        // Generate configs
        let mut rom_config: RomConfig = serde_saphyr::from_reader(open_file(&self.rom_config)?)?;
        rom_config.arm9_bin = self.build_path.join("build/arm9.bin");
        if let Some(main_autoload_config) = &mut rom_config.main_autoload {
            main_autoload_config.bin = self.build_path.join("build/main_autoload.bin");
        }
        if let Some(itcm_config) = &mut rom_config.itcm {
            itcm_config.bin = self.build_path.join("build/itcm.bin");
        }
        if let Some(dtcm_config) = &mut rom_config.dtcm {
            dtcm_config.bin = self.build_path.join("build/dtcm.bin");
        }
        rom_config.unknown_autoloads.iter_mut().for_each(|autoload| {
            autoload.files.bin =
                self.build_path.join(format!("build/autoload_{}.bin", autoload.index));
        });
        rom_config.arm9_overlays = Some(self.build_path.join("build/arm9_overlays.yaml"));
        let rom_config = rom_config;

        let overlay_configs = self.overlay_configs(
            &arm9_output_path,
            &arm9_overlays_output_path,
            program.overlays(),
            "arm9",
            program.symbol_maps(),
        )?;
        let autoload_configs = self.autoload_configs(
            &arm9_output_path,
            &rom_config,
            program.autoloads(),
            program.symbol_maps(),
        )?;
        let main_module = self.arm9_config(
            &arm9_output_path,
            &rom_config,
            program.main(),
            program.symbol_maps(),
        )?;
        let arm9i_autoload_configs = self.arm9i_autoload_configs(
            &arm9_output_path,
            &rom_config,
            program.dsi_autoloads(),
            program.symbol_maps(),
        )?;

        let enable_dsprot = rom.arm9().dsprot_state().is_present()
            || rom.arm9_overlays().iter().any(|o| o.dsprot_state().is_present());

        let config = Config {
            rom_config: Self::make_path(&self.rom_config, &arm9_output_path)?,
            build_path: Self::make_path(&self.build_path, &arm9_output_path)?,
            delinks_path: Self::make_path(self.build_path.join("delinks"), &arm9_output_path)?,
            enable_dsprot,
            main_module,
            autoloads: autoload_configs,
            overlays: overlay_configs,
            arm9i_autoloads: arm9i_autoload_configs,
        };

        if !self.dry {
            create_dir_all(&arm9_output_path)?;
            serde_saphyr::to_io_writer(&mut create_file(arm9_config_path)?, &config)?;
        }

        Ok(())
    }

    fn make_path<P: AsRef<Path>, B: AsRef<Path>>(path: P, base: B) -> Result<PathBuf> {
        let path = path.as_ref();
        let base = base.as_ref();
        let Some(diff) = diff_paths(path, base) else {
            bail!(
                "Failed to calculate path difference between '{}' and '{}'",
                path.display(),
                base.display()
            );
        };
        Ok(PathBuf::from(<Cow<'_, str> as AsRef<str>>::as_ref(&diff.to_slash_lossy())))
    }

    fn arm9_config(
        &self,
        path: &Path,
        rom_config: &RomConfig,
        module: &Module,
        symbol_maps: &SymbolMaps,
    ) -> Result<ConfigModule> {
        let code_hash = fxhash::hash64(module.code());

        let delinks_path = path.join("delinks.txt");
        let symbols_path = path.join("symbols.txt");
        let relocations_path = path.join("relocs.txt");

        if !self.dry {
            let delinks = Delinks::new(module.sections().clone(), Vec::new(), module.kind());
            delinks.to_file(&delinks_path)?;
            symbol_maps.get(module.kind()).unwrap().to_file(&symbols_path)?;
            module.relocations().to_file(&relocations_path)?;
        }

        Ok(ConfigModule {
            name: "main".to_string(),
            object: Self::make_path(&rom_config.arm9_bin, path)?,
            hash: format!("{code_hash:016x}"),
            delinks: Self::make_path(delinks_path, path)?,
            symbols: Self::make_path(symbols_path, path)?,
            relocations: Self::make_path(relocations_path, path)?,
        })
    }

    fn autoload_configs(
        &self,
        path: &Path,
        rom_config: &RomConfig,
        modules: &[Module],
        symbol_maps: &SymbolMaps,
    ) -> Result<Vec<ConfigAutoload>> {
        let mut autoloads = vec![];
        for module in modules {
            let code_hash = fxhash::hash64(module.code());
            let ModuleKind::Autoload(kind) = module.kind() else {
                log::error!("Expected autoload module");
                bail!("Expected autoload module");
            };
            let (name, code_path) = match kind {
                AutoloadKind::Main => {
                    ("main_autoload".into(), &rom_config.main_autoload.as_ref().unwrap().bin)
                }
                AutoloadKind::Itcm => ("itcm".into(), &rom_config.itcm.as_ref().unwrap().bin),
                AutoloadKind::Dtcm => ("dtcm".into(), &rom_config.dtcm.as_ref().unwrap().bin),
                AutoloadKind::Unknown(index) => {
                    let Some(rom_autoload) =
                        rom_config.unknown_autoloads.iter().find(|a| a.index == index)
                    else {
                        log::error!("Unknown autoload index {index} not found in ROM config file");
                        bail!("Unknown autoload index {index} not found in ROM config file");
                    };
                    let name = format!("autoload_{index}");
                    (name, &rom_autoload.files.bin)
                }
            };

            let autoload_path = path.join(name);
            create_dir_all(&autoload_path)?;

            let delinks_path = autoload_path.join("delinks.txt");
            let symbols_path = autoload_path.join("symbols.txt");
            let relocs_path = autoload_path.join("relocs.txt");

            if !self.dry {
                let delinks = Delinks::new(module.sections().clone(), Vec::new(), module.kind());
                delinks.to_file(&delinks_path)?;
                symbol_maps.get(module.kind()).unwrap().to_file(&symbols_path)?;
                module.relocations().to_file(&relocs_path)?;
            }

            autoloads.push(ConfigAutoload {
                module: ConfigModule {
                    name: module.name().to_string(),
                    object: Self::make_path(code_path, path)?,
                    hash: format!("{code_hash:016x}"),
                    delinks: Self::make_path(delinks_path, path)?,
                    symbols: Self::make_path(symbols_path, path)?,
                    relocations: Self::make_path(relocs_path, path)?,
                },
                kind,
            });
        }

        Ok(autoloads)
    }

    fn overlay_configs(
        &self,
        root: &Path,
        path: &Path,
        modules: &[Module],
        processor: &str,
        symbol_maps: &SymbolMaps,
    ) -> Result<Vec<ConfigOverlay>> {
        let mut overlays = vec![];

        for module in modules {
            let ModuleKind::Overlay(id) = module.kind() else {
                log::error!("Expected overlay module");
                bail!("Expected overlay module")
            };

            let code_path =
                self.build_path.join(format!("build/{processor}_{}.bin", module.name()));
            let code_hash = fxhash::hash64(module.code());

            let overlay_config_path = path.join(module.name());
            create_dir_all(&overlay_config_path)?;

            let delinks_path = overlay_config_path.join("delinks.txt");
            let symbols_path = overlay_config_path.join("symbols.txt");
            let relocs_path = overlay_config_path.join("relocs.txt");

            if !self.dry {
                let delinks = Delinks::new(module.sections().clone(), Vec::new(), module.kind());
                delinks.to_file(&delinks_path)?;
                symbol_maps.get(module.kind()).unwrap().to_file(&symbols_path)?;
                module.relocations().to_file(&relocs_path)?;
            }

            overlays.push(ConfigOverlay {
                module: ConfigModule {
                    name: module.name().to_string(),
                    object: Self::make_path(code_path, root)?,
                    hash: format!("{code_hash:016x}"),
                    delinks: Self::make_path(delinks_path, root)?,
                    symbols: Self::make_path(symbols_path, root)?,
                    relocations: Self::make_path(relocs_path, root)?,
                },
                signed: module.signed(),
                id,
            });
        }

        Ok(overlays)
    }

    fn arm9i_autoload_configs(
        &self,
        path: &Path,
        rom_config: &RomConfig,
        modules: &[Module],
        symbol_maps: &SymbolMaps,
    ) -> Result<Vec<ConfigArm9iAutoload>> {
        let mut autoloads = vec![];
        for module in modules {
            let code_hash = fxhash::hash64(module.code());
            let ModuleKind::Arm9iAutoload(kind) = module.kind() else {
                log::error!("Expected ARM9i autoload module");
                bail!("Expected ARM9i autoload module");
            };
            let (name, code_path) = match kind {
                Arm9iAutoloadKind::Main => (
                    "arm9i".to_string(),
                    &rom_config.dsi.as_ref().unwrap().arm9i_main.as_ref().unwrap().bin,
                ),
            };

            let autoload_path = path.join(name);
            create_dir_all(&autoload_path)?;

            let delinks_path = autoload_path.join("delinks.txt");
            let symbols_path = autoload_path.join("symbols.txt");
            let relocs_path = autoload_path.join("relocs.txt");

            if !self.dry {
                let delinks = Delinks::new(module.sections().clone(), Vec::new(), module.kind());
                delinks.to_file(&delinks_path)?;
                symbol_maps.get(module.kind()).unwrap().to_file(&symbols_path)?;
                module.relocations().to_file(&relocs_path)?;
            }

            autoloads.push(ConfigArm9iAutoload {
                module: ConfigModule {
                    name: module.name().to_string(),
                    object: Self::make_path(code_path, path)?,
                    hash: format!("{code_hash:016x}"),
                    delinks: Self::make_path(delinks_path, path)?,
                    symbols: Self::make_path(symbols_path, path)?,
                    relocations: Self::make_path(relocs_path, path)?,
                },
                kind,
            });
        }

        Ok(autoloads)
    }
}
