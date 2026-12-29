use std::{
    collections::{HashMap, hash_map},
    fmt::Display,
    io::{BufWriter, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use clap::Args;
use ds_decomp::config::{
    config::Config, delinks::Delinks, link_time_const::LinkTimeConst, module::ModuleKind,
};
use ds_rom::rom::{
    Autoload, Rom,
    raw::{Arm9iAutoloadKind, AutoloadKind},
};
use serde::Serialize;
use strum::IntoEnumIterator as _;
use tinytemplate::TinyTemplate;

use crate::{
    analysis::overlay_groups::{OverlayGroupLocation, OverlayGroups},
    config::{
        delinks::{DelinksMap, DelinksMapOptions},
        section::SectionExt,
    },
    util::{
        io::{create_dir_all, create_file_and_dirs},
        path::PathExt,
    },
};

/// Generates linker scripts for all modules in a dsd config.
#[derive(Args)]
pub struct Lcf {
    /// Path to config.yaml.
    #[arg(long, short = 'c')]
    pub config_path: PathBuf,
}

static ARM9_LCF_TEMPLATE: &str = include_str!("../../../assets/arm9.lcf.template");

pub const ARM9_LCF_FILE_NAME: &str = "arm9.lcf";
pub const ARM9_OBJECTS_FILE_NAME: &str = "objects.txt";

pub const ARM9_MODULE_NAME: &str = "ARM9";
pub const MAIN_AUTOLOAD_MODULE_NAME: &str = "MAIN_AUTOLOAD";
pub const ITCM_MODULE_NAME: &str = "ITCM";
pub const DTCM_MODULE_NAME: &str = "DTCM";

pub fn unknown_autoload_module_name(index: u32) -> String {
    format!("AUTOLOAD_{index}")
}

pub fn overlay_module_name(id: u16) -> String {
    format!("OV{id:03}")
}

pub const ARM9I_MODULE_NAME: &str = "ARM9I";

#[derive(Serialize, Clone)]
struct LcfModule {
    name: String,
    origin: String,
    end_address: u32,
    output_file: String,
    link_section: String,
    object: String,
    sections: Vec<LcfSection>,
    in_tcm: bool,
}

#[derive(Serialize, Clone)]
struct LcfSection {
    name: String,
    alignment: u32,
    end_alignment: u32,
    start_symbol: String,
    end_symbol: String,
    append_zero: bool,
    exceptix: bool,
    files: Vec<LcfFile>,
}

#[derive(Serialize, Clone)]
struct LcfFile {
    name: String,
    /// May be the original section name or a different source name if migrated
    section_name: String,
}

#[derive(Serialize)]
struct Arm9LcfContext {
    modules: Vec<LcfModule>,
    overlays: Vec<Arm9LcfOverlay>,
    variables: Vec<LcfVariable>,
}

#[derive(Serialize)]
struct Arm9LcfOverlay {
    id_symbol: String,
    id: u16,
}

#[derive(Serialize)]
pub struct LcfVariable {
    symbol: String,
    value: String,
}

impl LcfVariable {
    fn new(symbol: impl Display, value: impl Display) -> Self {
        Self { symbol: symbol.to_string(), value: value.to_string() }
    }
}

impl Lcf {
    pub fn run(&self) -> Result<()> {
        let config = Config::from_file(&self.config_path)?;
        let config_dir = self.config_path.parent().unwrap();

        let delinks_map = DelinksMap::from_config(&config, config_dir, DelinksMapOptions {
            // We want migrated sections to be linked in the module it belongs to
            migrate_sections: true,
            generate_gap_files: true,
        })?;
        Self::validate_all_file_names(&delinks_map)?;

        let rom = config.load_rom(config_dir)?;

        let build_path = config_dir.join(&config.build_path).clean();

        let link_modules = LinkModules::new(&rom, &config, &delinks_map)?;

        let mut tt = TinyTemplate::new();
        tt.add_template("arm9", ARM9_LCF_TEMPLATE)?;

        let variables = Self::generate_lcf_variables(&config);
        let arm9_context = Arm9LcfContext {
            modules: link_modules.modules,
            overlays: config
                .overlays
                .iter()
                .map(|overlay| Arm9LcfOverlay {
                    id_symbol: Self::overlay_id_symbol_name(overlay.id),
                    id: overlay.id,
                })
                .collect(),
            variables,
        };
        Self::write_arm9_lcf(&arm9_context, &tt, &build_path)?;
        self.write_arm9_objects(&config, &build_path, &delinks_map)?;

        // mwldarm doesn't create the build directory for the modules
        create_dir_all(build_path.join("build"))?;

        Ok(())
    }

    fn generate_lcf_variables(config: &Config) -> Vec<LcfVariable> {
        let overlay_count = config.overlays.len();
        LinkTimeConst::iter()
            .filter_map(|var| {
                let value = match var {
                    LinkTimeConst::DtcmLo => "ADDR(DTCM)".to_string(),
                    LinkTimeConst::ItcmHi => "ADDR(ITCM) + SIZEOF(ITCM)".to_string(),
                    LinkTimeConst::CodeHi => "ADDR(SPACE)".to_string(),
                    LinkTimeConst::OverlayCount => overlay_count.to_string(),
                    LinkTimeConst::Arm9CtorStart => return None, // ARM9_CTOR_START already exists
                    LinkTimeConst::ExceptionTableStart => return None, // __exception_table_start__
                    LinkTimeConst::ExceptionTableEnd => return None, // __exception_table_end__
                };
                Some(LcfVariable::new(var.to_string(), value))
            })
            .collect()
    }

    fn write_arm9_lcf(context: &Arm9LcfContext, tt: &TinyTemplate, lcf_path: &Path) -> Result<()> {
        let lcf_file_path = lcf_path.join("arm9.lcf");
        let lcf_string = tt.render("arm9", &context)?;

        let file = create_file_and_dirs(lcf_file_path)?;
        let mut writer = BufWriter::new(file);
        writer.write_all(lcf_string.as_bytes())?;

        Ok(())
    }

    fn write_arm9_objects(
        &self,
        config: &Config,
        lcf_path: &Path,
        delinks_map: &DelinksMap,
    ) -> Result<()> {
        let config_dir = self.config_path.parent().unwrap();
        let objects_file_path = lcf_path.join(ARM9_OBJECTS_FILE_NAME);
        let mut writer = BufWriter::new(create_file_and_dirs(objects_file_path)?);
        for file in delinks_map.delink_files() {
            let (file_path, _) = file.split_file_ext();
            let base_path = if file.complete {
                &config_dir.join(&config.build_path)
            } else {
                &config_dir.join(&config.delinks_path)
            };
            let file = base_path.join(file_path).with_extension("o").clean();
            writeln!(writer, "\"{}\"", file.display())?;
        }
        Ok(())
    }

    pub fn overlay_id_symbol_name(id: u16) -> String {
        format!("OVERLAY_{id}_ID")
    }

    fn validate_all_file_names(delinks_map: &DelinksMap) -> Result<()> {
        let mut delink_files: HashMap<String, ModuleKind> = HashMap::new();
        let mut success = true;
        for delinks in delinks_map.iter() {
            success &= Self::validate_file_names(delinks, &mut delink_files);
        }
        if !success {
            bail!("Duplicate file names found, see logs above");
        }
        Ok(())
    }

    fn validate_file_names(
        delinks: &Delinks,
        delink_files: &mut HashMap<String, ModuleKind>,
    ) -> bool {
        let mut success = true;
        for file in &delinks.files {
            if file.migrated() {
                // Migrated files will have the same name as the original, that is intentional
                continue;
            }
            let filename = file.name.rsplit_once(['/', '\\']).unwrap_or(("", &file.name)).1;
            let filename = if let Some(gap_id) = file.gap_id() {
                format!("{filename}_{gap_id}")
            } else {
                filename.to_string()
            };
            match delink_files.entry(filename) {
                hash_map::Entry::Occupied(occupied_entry) => {
                    log::error!(
                        "Delink file name '{}' in {} already used in {}",
                        occupied_entry.key(),
                        delinks.module_kind(),
                        occupied_entry.get()
                    );
                    success = false;
                }
                hash_map::Entry::Vacant(vacant_entry) => {
                    vacant_entry.insert(delinks.module_kind());
                }
            }
        }
        success
    }
}

impl LcfModule {
    fn new(
        kind: ModuleKind,
        origin: String,
        config: &Config,
        delinks_map: &DelinksMap,
    ) -> Result<Self> {
        let module_config = match kind {
            ModuleKind::Arm9 => &config.main_module,
            ModuleKind::Autoload(autoload) => {
                &config.autoloads.iter().find(|a| a.kind == autoload).unwrap().module
            }
            ModuleKind::Overlay(overlay_id) => {
                &config.overlays.iter().find(|o| o.id == overlay_id).unwrap().module
            }
            ModuleKind::Arm9iAutoload(autoload) => {
                &config.arm9i_autoloads.iter().find(|a| a.kind == autoload).unwrap().module
            }
        };

        let output_file =
            format!("build/{}", module_config.object.file_name().unwrap().to_string_lossy());
        let module_name = match kind {
            ModuleKind::Arm9 => ARM9_MODULE_NAME.to_string(),
            ModuleKind::Autoload(autoload) => match autoload {
                AutoloadKind::Main => MAIN_AUTOLOAD_MODULE_NAME.to_string(),
                AutoloadKind::Itcm => ITCM_MODULE_NAME.to_string(),
                AutoloadKind::Dtcm => DTCM_MODULE_NAME.to_string(),
                AutoloadKind::Unknown(autoload_index) => {
                    unknown_autoload_module_name(autoload_index)
                }
            },
            ModuleKind::Overlay(overlay_id) => overlay_module_name(overlay_id),
            ModuleKind::Arm9iAutoload(autoload) => match autoload {
                Arm9iAutoloadKind::Main => ARM9I_MODULE_NAME.to_string(),
            },
        };
        let link_section = format!(".{}", module_name.to_lowercase());

        let object = format!("{}.o", module_config.name);

        let delinks = delinks_map.get(kind).context("Failed to find delinks")?;

        let sections = delinks
            .sections
            .sorted_by_address()
            .iter()
            .map(|section| {
                let name = section.name().to_string();
                let alignment = section.alignment();
                let append_zero = section.name() == ".ctor";
                let exceptix = section.name() == ".exceptix";
                let end_address = section.end_address() + if append_zero { 4 } else { 0 };
                let end_alignment = if end_address % 32 == 0 { 32 } else { 4 };
                let (start_symbol, end_symbol) = if exceptix {
                    ("__exception_table_start__".to_string(), "__exception_table_end__".to_string())
                } else {
                    let boundary_name = section.boundary_name();
                    (
                        format!("{module_name}_{boundary_name}_START"),
                        format!("{module_name}_{boundary_name}_END"),
                    )
                };
                let files = if exceptix {
                    Vec::new()
                } else {
                    delinks
                        .files
                        .iter()
                        .filter_map(|file| {
                            file.sections
                                .by_name(&name)
                                .map(|(_, section)| (file, section.source_name().to_string()))
                        })
                        .map(|(file, section_name)| {
                            let (file, _) = file.split_file_ext();
                            let name = file
                                .rsplit_once(['/', '\\'])
                                .map_or(file.as_str(), |(_, basefile)| basefile);
                            LcfFile { name: format!("{name}.o"), section_name }
                        })
                        .collect::<Vec<_>>()
                };
                LcfSection {
                    name,
                    alignment,
                    end_alignment,
                    start_symbol,
                    end_symbol,
                    append_zero,
                    exceptix,
                    files,
                }
            })
            .collect::<Vec<_>>();

        let end_address = delinks.sections.end_address().unwrap();

        let in_tcm = matches!(kind, ModuleKind::Autoload(AutoloadKind::Itcm | AutoloadKind::Dtcm));

        Ok(Self {
            name: module_name,
            origin,
            end_address,
            output_file,
            link_section,
            object,
            sections,
            in_tcm,
        })
    }
}

struct LinkModules {
    modules: Vec<LcfModule>,
    last_static_index: usize,
}

impl LinkModules {
    pub fn new(rom: &Rom<'_>, config: &Config, delinks_map: &DelinksMap) -> Result<Self> {
        let mut link_modules = Self::find_static(rom, config, delinks_map)?;
        let static_end_address = link_modules.last_static_module().end_address;
        log::debug!("Static end address: {static_end_address:#010x}");
        let overlay_groups = OverlayGroups::analyze(static_end_address, rom.arm9_overlays())?;
        for group in overlay_groups.iter() {
            let origin = match &group.location {
                OverlayGroupLocation::AfterStatic => {
                    let last_static_module = link_modules.last_static_module();
                    format!("AFTER({})", last_static_module.name)
                }
                OverlayGroupLocation::After(ids) => {
                    format!(
                        "AFTER({})",
                        ids.iter().map(|id| format!("OV{id:03}")).collect::<Vec<_>>().join(", ")
                    )
                }
                OverlayGroupLocation::Static => {
                    format!("{:#010x}", group.start_address)
                }
            };

            for &overlay_id in &group.overlays {
                let kind = ModuleKind::Overlay(overlay_id);
                link_modules.modules.push(LcfModule::new(
                    kind,
                    origin.clone(),
                    config,
                    delinks_map,
                )?);
            }
        }
        Ok(link_modules)
    }

    fn find_static(rom: &Rom<'_>, config: &Config, delinks_map: &DelinksMap) -> Result<Self> {
        let arm9 = rom.arm9();
        let mut modules = vec![];
        modules.push(LcfModule::new(
            ModuleKind::Arm9,
            format!("{:#010x}", arm9.base_address()),
            config,
            delinks_map,
        )?);
        let mut prev_static_index = 0;

        // Find contiguous autoloads after the main program
        let mut sorted_autoloads = rom.arm9().autoloads()?;
        sorted_autoloads.sort_unstable_by_key(Autoload::base_address);
        for autoload in sorted_autoloads {
            let prev_module = &modules[prev_static_index];
            let origin = if autoload.base_address() == prev_module.end_address {
                prev_static_index = modules.len();
                format!("AFTER({})", prev_module.name)
            } else {
                format!("{:#010x}", autoload.base_address())
            };
            modules.push(LcfModule::new(
                ModuleKind::Autoload(autoload.kind()),
                origin,
                config,
                delinks_map,
            )?);
        }
        Ok(Self { modules, last_static_index: prev_static_index })
    }

    fn last_static_module(&self) -> &LcfModule {
        &self.modules[self.last_static_index]
    }
}
