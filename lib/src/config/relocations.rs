use std::{
    backtrace::Backtrace,
    collections::{BTreeMap, btree_map},
    fmt::Display,
    io::{self, BufWriter, Write},
    iter,
    num::ParseIntError,
    ops::Range,
    path::Path,
};

use ds_rom::rom::raw::{Arm9iAutoloadKind, AutoloadKind};
use serde::{Deserialize, Serialize};
use snafu::Snafu;

use super::{
    ParseContext,
    module::{Module, ModuleKind},
    split_attributes,
};
use crate::{
    config::{
        CommentedLine, Comments, iter_words,
        link_time_const::{LinkTimeConst, LinkTimeConstParseError},
        symbol::{Symbol, SymbolMap},
    },
    util::{
        io::{FileError, create_file},
        parse::{parse_i64, parse_u16, parse_u32},
    },
};

pub struct Relocations {
    /// Maps from_address to [`Relocation`]
    relocations: BTreeMap<u32, Relocation>,
    /// Maps to_address to list of from_address
    relocations_by_to_address: BTreeMap<u32, Vec<u32>>,
}

#[derive(Debug, Snafu)]
pub enum RelocationsParseError {
    #[snafu(transparent)]
    File { source: FileError },
    #[snafu(transparent)]
    Io { source: io::Error },
    #[snafu(transparent)]
    RelocationParse { source: RelocationParseError },
    #[snafu(transparent)]
    Relocations { source: RelocationsError },
}

#[derive(Debug, Snafu)]
pub enum RelocationsWriteError {
    #[snafu(transparent)]
    File { source: FileError },
    #[snafu(transparent)]
    Io { source: io::Error },
}

#[derive(Debug, Snafu)]
pub enum RelocationsError {
    #[snafu(display(
        "Relocation from {from:#010x} to {curr_to:#010x} in {curr_module} collides with existing one to {prev_to:#010x} in {prev_module}:\n{backtrace}"
    ))]
    RelocationCollision {
        from: u32,
        curr_to: u32,
        curr_module: RelocationModule,
        prev_to: u32,
        prev_module: RelocationModule,
        backtrace: Backtrace,
    },
}

impl Relocations {
    pub fn new() -> Self {
        Self { relocations: BTreeMap::new(), relocations_by_to_address: BTreeMap::new() }
    }

    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self, RelocationsParseError> {
        let path = path.as_ref();
        let mut context = ParseContext { file_path: path.to_str().unwrap().to_string(), row: 0 };

        let lines = CommentedLine::read(path)?;
        let mut relocs = Self::new();
        for line in lines {
            let line = line?;
            context.row = line.row;

            let Some(relocation) = Relocation::parse(line, &context)? else {
                continue;
            };
            relocs.add(relocation)?;
        }

        Ok(relocs)
    }

    pub fn to_file<P: AsRef<Path>>(&self, path: P) -> Result<(), RelocationsWriteError> {
        let path = path.as_ref();

        let file = create_file(path)?;
        let mut writer = BufWriter::new(file);

        for relocation in self.relocations.values() {
            writeln!(writer, "{relocation}")?;
        }
        Ok(())
    }

    pub fn add(&mut self, relocation: Relocation) -> Result<&mut Relocation, RelocationsError> {
        let relocation = match self.relocations.entry(relocation.from) {
            btree_map::Entry::Vacant(entry) => entry.insert(relocation),
            btree_map::Entry::Occupied(entry) => {
                if entry.get() == &relocation {
                    log::warn!(
                        "Relocation from {:#010x} to {:#010x} in {} is identical to existing one",
                        relocation.from,
                        relocation.to,
                        relocation.module
                    );
                    entry.into_mut()
                } else {
                    let other = entry.get();
                    let error = RelocationCollisionSnafu {
                        from: relocation.from,
                        curr_to: relocation.to,
                        curr_module: relocation.module,
                        prev_to: other.to,
                        prev_module: other.module.clone(),
                    }
                    .build();
                    log::error!("{error}");
                    return Err(error);
                }
            }
        };

        self.relocations_by_to_address.entry(relocation.to).or_default().push(relocation.from);

        Ok(relocation)
    }

    pub fn add_call(
        &mut self,
        from: u32,
        to: u32,
        module: RelocationModule,
        from_thumb: bool,
        to_thumb: bool,
    ) -> Result<&mut Relocation, RelocationsError> {
        self.add(Relocation::new_call(from, to, module, from_thumb, to_thumb))
    }

    pub fn add_load(
        &mut self,
        from: u32,
        to: u32,
        addend: i64,
        module: RelocationModule,
    ) -> Result<&mut Relocation, RelocationsError> {
        self.add(Relocation::new_load(from, to, addend, module))
    }

    pub fn get(&self, from: u32) -> Option<&Relocation> {
        self.relocations.get(&from)
    }

    pub fn get_mut(&mut self, from: u32) -> Option<&mut Relocation> {
        self.relocations.get_mut(&from)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Relocation> {
        self.relocations.values()
    }

    pub fn iter_range(&self, range: Range<u32>) -> impl Iterator<Item = (&u32, &Relocation)> {
        self.relocations.range(range)
    }

    /// Returns a list of from-addresses for relocations that point to `to_address`
    pub fn get_by_to_address(&self, to_address: u32) -> &[u32] {
        self.relocations_by_to_address.get(&to_address).map(|v| v.as_slice()).unwrap_or(&[])
    }

    pub fn remove(&mut self, from: u32) -> Option<Relocation> {
        self.relocations.remove(&from)
    }
}

#[derive(PartialEq, Eq, Clone, Serialize)]
pub struct Relocation {
    from: u32,
    to: u32,
    addend: i64,
    kind: RelocationKind,
    module: RelocationModule,
    #[serde(skip, default)]
    pub comments: Comments,
}

pub struct RelocationOptions {
    pub from: u32,
    pub to: u32,
    pub addend: i64,
    pub kind: RelocationKind,
    pub module: RelocationModule,
    pub comments: Comments,
}

#[derive(Debug, Snafu)]
pub enum RelocationParseError {
    #[snafu(display(
        "{context}: failed to parse \"from\" address '{value}': {error}\n{backtrace}"
    ))]
    ParseFrom { context: ParseContext, value: String, error: ParseIntError, backtrace: Backtrace },
    #[snafu(display("{context}: failed to parse \"to\" address '{value}': {error}\n{backtrace}"))]
    ParseTo { context: ParseContext, value: String, error: ParseIntError, backtrace: Backtrace },
    #[snafu(display("{context}: failed to parse \"add\" addend '{value}': {error}\n{backtrace}"))]
    ParseAdd { context: ParseContext, value: String, error: ParseIntError, backtrace: Backtrace },
    #[snafu(transparent)]
    RelocationKindParse { source: RelocationKindParseError },
    #[snafu(transparent)]
    RelocationModuleParse { source: Box<RelocationModuleParseError> },
    #[snafu(display(
        "{context}: expected relocation attribute 'from', 'to', 'add', 'kind' or 'module' but got '{key}':\n{backtrace}"
    ))]
    UnknownAttribute { context: ParseContext, key: String, backtrace: Backtrace },
    #[snafu(display("{context}: missing '{attribute}' attribute"))]
    MissingAttribute { context: ParseContext, attribute: String, backtrace: Backtrace },
}

impl Relocation {
    pub fn new(options: RelocationOptions) -> Self {
        let RelocationOptions { from, to, addend, kind, module, comments } = options;
        Self { from, to, addend, kind, module, comments }
    }

    fn parse(
        line: CommentedLine,
        context: &ParseContext,
    ) -> Result<Option<Self>, RelocationParseError> {
        let words = iter_words(&line.text);

        let mut from = None;
        let mut to = None;
        let mut addend = 0;
        let mut kind = None;
        let mut module = None;
        for (key, value) in split_attributes(words, ':') {
            match key {
                "from" => {
                    from = Some(
                        parse_u32(value)
                            .map_err(|error| ParseFromSnafu { context, value, error }.build())?,
                    )
                }
                "to" => {
                    to = Some(
                        parse_u32(value)
                            .map_err(|error| ParseToSnafu { context, value, error }.build())?,
                    )
                }
                "add" => {
                    addend = parse_i64(value)
                        .map_err(|error| ParseAddSnafu { context, value, error }.build())?
                }
                "kind" => kind = Some(RelocationKind::parse(value, context)?),
                "module" => module = Some(RelocationModule::parse(value, context)?),
                _ => return UnknownAttributeSnafu { context, key }.fail(),
            }
        }

        let from =
            from.ok_or_else(|| MissingAttributeSnafu { context, attribute: "from" }.build())?;
        let kind =
            kind.ok_or_else(|| MissingAttributeSnafu { context, attribute: "kind" }.build())?;
        let to = match kind {
            // `to` is not used for link-time constants other than overlay ID
            RelocationKind::LinkTimeConst(_) => 0,
            _ => to.ok_or_else(|| MissingAttributeSnafu { context, attribute: "to" }.build())?,
        };
        let module = match kind {
            // `module` is not used for link-time constants
            RelocationKind::OverlayId | RelocationKind::LinkTimeConst(_) => RelocationModule::None,
            _ => module
                .ok_or_else(|| MissingAttributeSnafu { context, attribute: "module" }.build())?,
        };

        Ok(Some(Self { from, to, addend, kind, module, comments: line.comments }))
    }

    pub fn new_call(
        from: u32,
        to: u32,
        module: RelocationModule,
        from_thumb: bool,
        to_thumb: bool,
    ) -> Self {
        Self {
            from,
            to,
            addend: 0,
            kind: match (from_thumb, to_thumb) {
                (true, true) => RelocationKind::ThumbCall,
                (true, false) => RelocationKind::ThumbCallArm,
                (false, true) => RelocationKind::ArmCallThumb,
                (false, false) => RelocationKind::ArmCall,
            },
            module,
            comments: Comments::new(),
        }
    }

    pub fn new_branch(from: u32, to: u32, module: RelocationModule) -> Self {
        Self {
            from,
            to,
            addend: 0,
            kind: RelocationKind::ArmBranch,
            module,
            comments: Comments::new(),
        }
    }

    pub fn new_load(from: u32, to: u32, addend: i64, module: RelocationModule) -> Self {
        Self { from, to, addend, kind: RelocationKind::Load, module, comments: Comments::new() }
    }

    pub fn from_address(&self) -> u32 {
        self.from
    }

    pub fn to_address(&self) -> u32 {
        self.to
    }

    pub fn kind(&self) -> RelocationKind {
        self.kind
    }

    pub fn set_kind(&mut self, kind: RelocationKind) {
        self.kind = kind;
    }

    pub fn module(&self) -> &RelocationModule {
        &self.module
    }

    pub fn set_module(&mut self, module: RelocationModule) {
        self.module = module;
    }

    pub fn destination_module(&self) -> Option<ModuleKind> {
        match &self.module {
            RelocationModule::None => None,
            RelocationModule::Overlay { id } => Some(ModuleKind::Overlay(*id)),
            RelocationModule::Overlays { .. } => None,
            RelocationModule::Main => Some(ModuleKind::Arm9),
            RelocationModule::MainAutoload => Some(ModuleKind::Autoload(AutoloadKind::Main)),
            RelocationModule::Itcm => Some(ModuleKind::Autoload(AutoloadKind::Itcm)),
            RelocationModule::Dtcm => Some(ModuleKind::Autoload(AutoloadKind::Dtcm)),
            RelocationModule::Autoload { index } => {
                Some(ModuleKind::Autoload(AutoloadKind::Unknown(*index)))
            }
            RelocationModule::Arm9i => Some(ModuleKind::Arm9iAutoload(Arm9iAutoloadKind::Main)),
        }
    }

    pub fn addend(&self) -> i64 {
        self.addend + self.kind.addend()
    }

    pub fn addend_value(&self) -> i64 {
        self.addend
    }

    pub fn set_addend(&mut self, addend: i64) {
        self.addend = addend;
    }

    pub fn find_symbol_location<'a>(&self, symbol_map: &'a SymbolMap) -> Option<(&'a Symbol, u32)> {
        let symbol = symbol_map
            .first_symbol_before(self.from_address())
            .and_then(|symbols| (!symbols.is_empty()).then_some(symbols[0].1))?;
        let offset = self.from_address() - symbol.addr;

        Some((symbol, offset))
    }
}

impl Display for Relocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.comments.display_pre_comments())?;
        write!(f, "from:{:#010x} kind:{}", self.from, self.kind)?;

        match self.kind {
            RelocationKind::OverlayId => write!(f, " to:{}", self.to)?,
            RelocationKind::LinkTimeConst(_) => {}
            _ => write!(f, " to:{:#010x}", self.to)?,
        }

        if self.addend != 0 {
            write!(f, " add:{:#x}", self.addend)?;
        }

        match self.kind {
            RelocationKind::OverlayId | RelocationKind::LinkTimeConst(_) => {}
            _ => write!(f, " module:{}", self.module)?,
        }

        write!(f, "{}", self.comments.display_post_comment())?;
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelocationKind {
    ArmCall,
    ThumbCall,
    ArmCallThumb,
    ThumbCallArm,
    ArmBranch,
    Load,
    OverlayId,
    LinkTimeConst(LinkTimeConst),
}

#[derive(Debug, Snafu)]
pub enum RelocationKindParseError {
    #[snafu(display(
        "{context}: unknown relocation kind '{value}', must be one of:
        arm_call, thumb_call, arm_call_thumb, thumb_call_arm, arm_branch, load, link_time_const(...):
        {backtrace}"
    ))]
    UnknownKind { context: ParseContext, value: String, backtrace: Backtrace },
    #[snafu(transparent)]
    LinkTimeConstParse { source: LinkTimeConstParseError },
}

impl RelocationKind {
    fn parse(value: &str, context: &ParseContext) -> Result<Self, RelocationKindParseError> {
        match value {
            "arm_call" => Ok(Self::ArmCall),
            "thumb_call" => Ok(Self::ThumbCall),
            "arm_call_thumb" => Ok(Self::ArmCallThumb),
            "thumb_call_arm" => Ok(Self::ThumbCallArm),
            "arm_branch" => Ok(Self::ArmBranch),
            "load" => Ok(Self::Load),
            "overlay_id" => Ok(Self::OverlayId),
            value => {
                if let Some(link_time_const) = value.strip_prefix("link_time_const(")
                    && let Some(link_time_const) = link_time_const.strip_suffix(")")
                {
                    Ok(Self::LinkTimeConst(LinkTimeConst::parse(link_time_const, context)?))
                } else {
                    UnknownKindSnafu { context, value }.fail()
                }
            }
        }
    }

    pub fn addend(&self) -> i64 {
        match self {
            Self::ArmCall => -8,
            Self::ThumbCall => -4,
            Self::ArmCallThumb => -8,
            Self::ThumbCallArm => -4,
            Self::ArmBranch => -8,
            Self::Load => 0,
            Self::OverlayId => 0,
            Self::LinkTimeConst(_) => 0,
        }
    }
}

impl Display for RelocationKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ArmCall => write!(f, "arm_call"),
            Self::ThumbCall => write!(f, "thumb_call"),
            Self::ArmCallThumb => write!(f, "arm_call_thumb"),
            Self::ThumbCallArm => write!(f, "thumb_call_arm"),
            Self::ArmBranch => write!(f, "arm_branch"),
            Self::Load => write!(f, "load"),
            Self::OverlayId => write!(f, "overlay_id"),
            Self::LinkTimeConst(link_time_const) => write!(f, "link_time_const({link_time_const})"),
        }
    }
}

#[derive(PartialEq, Eq, Debug, Clone, Deserialize, Serialize)]
pub enum RelocationModule {
    None,
    Overlay { id: u16 },
    Overlays { ids: Vec<u16> },
    Main,
    MainAutoload,
    Itcm,
    Dtcm,
    Autoload { index: u32 },
    Arm9i,
}

#[derive(Debug, Snafu)]
pub enum RelocationFromModulesError {
    #[snafu(display("Relocations to {module_kind} should be unambiguous:\n{backtrace}"))]
    AmbiguousNonOverlayRelocation { module_kind: ModuleKind, backtrace: Backtrace },
}

#[derive(Debug, Snafu)]
pub enum RelocationModuleParseError {
    #[snafu(display(
        "{context}: relocations to '{module}' have no options, but got '({options})':\n{backtrace}"
    ))]
    UnexpectedOptions {
        context: ParseContext,
        module: String,
        options: String,
        backtrace: Backtrace,
    },
    #[snafu(display("{context}: failed to parse overlay ID '{value}': {error}\n{backtrace}"))]
    ParseOverlayId {
        context: ParseContext,
        value: String,
        error: ParseIntError,
        backtrace: Backtrace,
    },
    #[snafu(display(
        "{context}: relocation to 'overlays' must have two or more overlay IDs, but got {ids:?}:\n{backtrace}"
    ))]
    ExpectedMultipleOverlays { context: ParseContext, ids: Vec<u16>, backtrace: Backtrace },
    #[snafu(display("{context}: failed to parse autoload index '{value}': {error}\n{backtrace}"))]
    ParseAutoloadIndex {
        context: ParseContext,
        value: String,
        error: ParseIntError,
        backtrace: Backtrace,
    },
    #[snafu(display(
        "{context}: unknown relocation to '{module}', must be one of: overlays, overlay, main, itcm, dtcm, arm9i, main_autoload, none:\n{backtrace}"
    ))]
    UnknownModule { context: ParseContext, module: String, backtrace: Backtrace },
}

impl RelocationModule {
    pub fn from_modules<'a, I>(mut modules: I) -> Result<Self, RelocationFromModulesError>
    where
        I: Iterator<Item = &'a Module>,
    {
        let Some(first) = modules.next() else { return Ok(Self::None) };

        let module_kind = first.kind();
        match module_kind {
            ModuleKind::Arm9 => {
                if modules.next().is_some() {
                    return AmbiguousNonOverlayRelocationSnafu { module_kind }.fail();
                }
                Ok(Self::Main)
            }
            ModuleKind::Autoload(kind) => {
                if modules.next().is_some() {
                    return AmbiguousNonOverlayRelocationSnafu { module_kind }.fail();
                }
                match kind {
                    AutoloadKind::Main => Ok(Self::MainAutoload),
                    AutoloadKind::Itcm => Ok(Self::Itcm),
                    AutoloadKind::Dtcm => Ok(Self::Dtcm),
                    AutoloadKind::Unknown(index) => Ok(Self::Autoload { index }),
                }
            }
            ModuleKind::Overlay(id) => {
                let ids = iter::once(first)
                    .chain(modules)
                    .map(|module| {
                        if let ModuleKind::Overlay(id) = module.kind() {
                            Ok(id)
                        } else {
                            AmbiguousNonOverlayRelocationSnafu { module_kind: module.kind() }.fail()
                        }
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                if ids.len() > 1 {
                    Ok(Self::Overlays { ids })
                } else {
                    Ok(Self::Overlay { id })
                }
            }
            ModuleKind::Arm9iAutoload(kind) => {
                if modules.next().is_some() {
                    return AmbiguousNonOverlayRelocationSnafu { module_kind }.fail();
                }
                match kind {
                    Arm9iAutoloadKind::Main => Ok(Self::Arm9i),
                }
            }
        }
    }

    fn parse(text: &str, context: &ParseContext) -> Result<Self, Box<RelocationModuleParseError>> {
        let (value, options) = text.split_once('(').unwrap_or((text, ""));
        let options = options.strip_suffix(')').unwrap_or(options);

        match value {
            "none" => {
                if options.is_empty() {
                    Ok(Self::None)
                } else {
                    Err(Box::new(
                        UnexpectedOptionsSnafu { context, module: "none", options }.build(),
                    ))
                }
            }
            "overlay" => Ok(Self::Overlay {
                id: parse_u16(options).map_err(|error| {
                    ParseOverlayIdSnafu { context, value: options, error }.build()
                })?,
            }),
            "overlays" => {
                let ids = options
                    .split(',')
                    .map(|x| {
                        parse_u16(x).map_err(|error| {
                            Box::new(ParseOverlayIdSnafu { context, value: x, error }.build())
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                if ids.len() < 2 {
                    Err(Box::new(ExpectedMultipleOverlaysSnafu { context, ids }.build()))
                } else {
                    Ok(Self::Overlays { ids })
                }
            }
            "main" => {
                if options.is_empty() {
                    Ok(Self::Main)
                } else {
                    Err(Box::new(
                        UnexpectedOptionsSnafu { context, module: "main", options }.build(),
                    ))
                }
            }
            "main_autoload" => {
                if options.is_empty() {
                    Ok(Self::MainAutoload)
                } else {
                    Err(Box::new(
                        UnexpectedOptionsSnafu { context, module: "main_autoload", options }
                            .build(),
                    ))
                }
            }
            "itcm" => {
                if options.is_empty() {
                    Ok(Self::Itcm)
                } else {
                    Err(Box::new(
                        UnexpectedOptionsSnafu { context, module: "itcm", options }.build(),
                    ))
                }
            }
            "dtcm" => {
                if options.is_empty() {
                    Ok(Self::Dtcm)
                } else {
                    Err(Box::new(
                        UnexpectedOptionsSnafu { context, module: "dtcm", options }.build(),
                    ))
                }
            }
            "autoload" => Ok(Self::Autoload {
                index: parse_u32(options).map_err(|error| {
                    ParseAutoloadIndexSnafu { context, value: options, error }.build()
                })?,
            }),
            "arm9i" => {
                if options.is_empty() {
                    Ok(Self::Arm9i)
                } else {
                    Err(Box::new(
                        UnexpectedOptionsSnafu { context, module: "arm9i", options }.build(),
                    ))
                }
            }
            _ => Err(Box::new(UnknownModuleSnafu { context, module: value }.build())),
        }
    }

    pub fn contains(&self, module: ModuleKind) -> bool {
        match self {
            RelocationModule::None => false,
            RelocationModule::Overlay { id } => module == ModuleKind::Overlay(*id),
            RelocationModule::Overlays { ids } => {
                if let ModuleKind::Overlay(id) = module {
                    ids.contains(&id)
                } else {
                    false
                }
            }
            RelocationModule::Main => module == ModuleKind::Arm9,
            RelocationModule::MainAutoload => module == ModuleKind::Autoload(AutoloadKind::Main),
            RelocationModule::Itcm => module == ModuleKind::Autoload(AutoloadKind::Itcm),
            RelocationModule::Dtcm => module == ModuleKind::Autoload(AutoloadKind::Dtcm),
            RelocationModule::Autoload { index } => {
                module == ModuleKind::Autoload(AutoloadKind::Unknown(*index))
            }
            RelocationModule::Arm9i => module == ModuleKind::Arm9iAutoload(Arm9iAutoloadKind::Main),
        }
    }

    pub fn is_subset_of(&self, other: &RelocationModule) -> bool {
        match self {
            RelocationModule::Overlay { id } => match other {
                RelocationModule::Overlay { id: other_id } => id == other_id,
                RelocationModule::Overlays { ids } => ids.contains(id),
                _ => false,
            },
            RelocationModule::Overlays { ids } => match other {
                RelocationModule::Overlay { id } => ids.len() == 1 && ids[0] == *id,
                RelocationModule::Overlays { ids: other_ids } => {
                    ids.iter().all(|id| other_ids.contains(id))
                }
                _ => false,
            },
            _ => self == other,
        }
    }

    pub fn first(&self) -> Option<ModuleKind> {
        match self {
            RelocationModule::None => None,
            RelocationModule::Overlay { id } => Some(ModuleKind::Overlay(*id)),
            RelocationModule::Overlays { ids } => ids.first().map(|id| ModuleKind::Overlay(*id)),
            RelocationModule::Main => Some(ModuleKind::Arm9),
            RelocationModule::MainAutoload => Some(ModuleKind::Autoload(AutoloadKind::Main)),
            RelocationModule::Itcm => Some(ModuleKind::Autoload(AutoloadKind::Itcm)),
            RelocationModule::Dtcm => Some(ModuleKind::Autoload(AutoloadKind::Dtcm)),
            RelocationModule::Autoload { index } => {
                Some(ModuleKind::Autoload(AutoloadKind::Unknown(*index)))
            }
            RelocationModule::Arm9i => Some(ModuleKind::Arm9iAutoload(Arm9iAutoloadKind::Main)),
        }
    }
}

impl From<ModuleKind> for RelocationModule {
    fn from(value: ModuleKind) -> Self {
        match value {
            ModuleKind::Arm9 => Self::Main,
            ModuleKind::Overlay(id) => Self::Overlay { id },
            ModuleKind::Autoload(kind) => match kind {
                AutoloadKind::Main => Self::MainAutoload,
                AutoloadKind::Itcm => Self::Itcm,
                AutoloadKind::Dtcm => Self::Dtcm,
                AutoloadKind::Unknown(index) => Self::Autoload { index },
            },
            ModuleKind::Arm9iAutoload(kind) => match kind {
                Arm9iAutoloadKind::Main => Self::Arm9i,
            },
        }
    }
}

impl Display for RelocationModule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RelocationModule::None => write!(f, "none"),
            RelocationModule::Overlay { id } => write!(f, "overlay({id})"),
            RelocationModule::Overlays { ids } => {
                write!(f, "overlays({}", ids[0])?;
                for id in &ids[1..] {
                    write!(f, ",{id}")?;
                }
                write!(f, ")")?;
                Ok(())
            }
            RelocationModule::Main => write!(f, "main"),
            RelocationModule::MainAutoload => write!(f, "main_autoload"),
            RelocationModule::Itcm => write!(f, "itcm"),
            RelocationModule::Dtcm => write!(f, "dtcm"),
            RelocationModule::Autoload { index } => write!(f, "autoload({index})"),
            RelocationModule::Arm9i => write!(f, "arm9i"),
        }
    }
}
