//! Disassembly and graphs follow the byte order of the parsed binary.
#![cfg(all(feature = "disasm-capstone", feature = "elf"))]

use threatflux_binary_analysis::{
    AnalysisConfig, BinaryFile,
    disasm::{Disassembler, DisassemblyConfig, disassemble_binary},
    types::{Architecture, ControlFlow, Endianness, Instruction},
};

const TEXT_ADDRESS: u64 = 0x1000;
const CALLEE: u64 = 0x1010;
/// ELF header flag: big-endian data, little-endian instructions.
const EF_ARM_BE8: u32 = 0x0080_0000;

/// A function of four instructions that calls the one-instruction function after it.
struct Program {
    architecture: Architecture,
    machine: u16,
    words: [u32; 5],
    mnemonics: [&'static str; 5],
}

const MIPS: Program = Program {
    architecture: Architecture::Mips,
    machine: 8,
    words: [0x27bd_ffe0, 0x0c00_0404, 0, 0x03e0_0008, 0],
    mnemonics: ["addiu", "jal", "nop", "jr", "nop"],
};
const MIPS64: Program = Program {
    architecture: Architecture::Mips64,
    machine: 8,
    words: [0x67bd_fff0, 0x0c00_0404, 0, 0x03e0_0008, 0],
    mnemonics: ["daddiu", "jal", "nop", "jr", "nop"],
};
const PPC: Program = Program {
    architecture: Architecture::PowerPC,
    machine: 20,
    words: [
        0x9421_fff0,
        0x4800_000d,
        0x6000_0000,
        0x4e80_0020,
        0x4e80_0020,
    ],
    mnemonics: ["stwu", "bl", "nop", "blr", "blr"],
};
const PPC64: Program = Program {
    architecture: Architecture::PowerPC64,
    machine: 21,
    words: [
        0xf821_ffd1,
        0x4800_000d,
        0x6000_0000,
        0x4e80_0020,
        0x4e80_0020,
    ],
    mnemonics: ["stdu", "bl", "nop", "blr", "blr"],
};
const ARM: Program = Program {
    architecture: Architecture::Arm,
    machine: 40,
    words: [
        0xe3a0_0001,
        0xeb00_0001,
        0xe320_f000,
        0xe12f_ff1e,
        0xe12f_ff1e,
    ],
    mnemonics: ["mov", "bl", "nop", "bx", "bx"],
};
const ARM64: Program = Program {
    architecture: Architecture::Arm64,
    machine: 183,
    words: [
        0xd280_0020,
        0x9400_0003,
        0xd503_201f,
        0xd65f_03c0,
        0xd65f_03c0,
    ],
    mnemonics: ["mov", "bl", "nop", "ret", "ret"],
};

#[derive(Default)]
struct SectionHeader {
    name: u32,
    kind: u32,
    flags: u64,
    address: u64,
    offset: usize,
    size: usize,
    link: u32,
    info: u32,
    entry_size: u64,
}

impl SectionHeader {
    fn new(name: u32, kind: u32, offset: usize, size: usize) -> Self {
        Self {
            name,
            kind,
            offset,
            size,
            ..Self::default()
        }
    }
}

/// Append integers in one byte order.
struct Writer {
    bytes: Vec<u8>,
    big: bool,
    wide: bool,
}

impl Writer {
    fn u16(&mut self, value: u16) {
        self.bytes.extend(if self.big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        });
    }

    fn u32(&mut self, value: u32) {
        self.bytes.extend(if self.big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        });
    }

    /// A field as wide as the ELF class.
    fn word(&mut self, value: u64) {
        if !self.wide {
            self.u32(u32::try_from(value).unwrap());
        } else if self.big {
            self.bytes.extend(value.to_be_bytes());
        } else {
            self.bytes.extend(value.to_le_bytes());
        }
    }

    fn section(&mut self, section: &SectionHeader) {
        self.u32(section.name);
        self.u32(section.kind);
        self.word(section.flags);
        self.word(section.address);
        self.word(section.offset as u64);
        self.word(section.size as u64);
        self.u32(section.link);
        self.u32(section.info);
        self.word(4);
        self.word(section.entry_size);
    }

    fn symbol(&mut self, name: u32, address: u64, size: u64) {
        const GLOBAL_FUNCTION: u8 = 0x12;
        self.u32(name);
        if self.wide {
            self.bytes.extend([GLOBAL_FUNCTION, 0]);
            self.u16(1);
            self.word(address);
            self.word(size);
        } else {
            self.word(address);
            self.word(size);
            self.bytes.extend([GLOBAL_FUNCTION, 0]);
            self.u16(1);
        }
    }
}

fn encode(words: &[u32], order: Endianness) -> Vec<u8> {
    words
        .iter()
        .flat_map(|word| match order {
            Endianness::Big => word.to_be_bytes(),
            _ => word.to_le_bytes(),
        })
        .collect()
}

fn is_wide(program: &Program) -> bool {
    matches!(
        program.architecture,
        Architecture::Mips64 | Architecture::PowerPC64 | Architecture::Arm64
    )
}

/// Start an ELF file with its header, for five sections at `sections_at`.
fn elf_header(program: &Program, data: Endianness, flags: u32, sections_at: usize) -> Writer {
    let wide = is_wide(program);
    let big = data == Endianness::Big;
    let (header, section_header) = if wide { (64, 64) } else { (52, 40) };
    let mut out = Writer {
        bytes: b"\x7fELF".to_vec(),
        big,
        wide,
    };
    out.bytes.extend([1 + u8::from(wide), 1 + u8::from(big), 1]);
    out.bytes.resize(16, 0);
    out.u16(2); // ET_EXEC
    out.u16(program.machine);
    out.u32(1);
    out.word(TEXT_ADDRESS);
    out.word(0);
    out.word(sections_at as u64);
    out.u32(flags);
    for value in [header, 0, 0, section_header, 5, 4] {
        out.u16(value);
    }
    assert_eq!(out.bytes.len(), usize::from(header));
    out
}

/// Build an ELF executable whose data and instructions may differ in byte order.
fn elf(program: &Program, data: Endianness, instructions: Endianness, flags: u32) -> Vec<u8> {
    let (header, symbol) = if is_wide(program) { (64, 24) } else { (52, 16) };
    let text = encode(&program.words, instructions);
    let strings = b"\0main\0callee\0";
    let names = b"\0.text\0.symtab\0.strtab\0.shstrtab\0";

    let symbols_at = header + text.len();
    let strings_at = symbols_at + 3 * symbol;
    let names_at = strings_at + strings.len();
    let sections_at = names_at + names.len();

    let mut out = elf_header(program, data, flags, sections_at);
    out.bytes.extend(&text);
    out.bytes.extend(vec![0; symbol]);
    out.symbol(1, TEXT_ADDRESS, 16);
    out.symbol(6, CALLEE, 4);
    out.bytes.extend(strings);
    out.bytes.extend(names);
    assert_eq!(out.bytes.len(), sections_at);

    let symbols = SectionHeader {
        link: 3,
        info: 1,
        entry_size: symbol as u64,
        ..SectionHeader::new(7, 2, symbols_at, 3 * symbol)
    };
    let code = SectionHeader {
        flags: 6,
        address: TEXT_ADDRESS,
        ..SectionHeader::new(1, 1, header, text.len())
    };
    for section in [
        SectionHeader::new(0, 0, 0, 0),
        code,
        symbols,
        SectionHeader::new(15, 3, strings_at, strings.len()),
        SectionHeader::new(23, 3, names_at, names.len()),
    ] {
        out.section(&section);
    }
    out.bytes
}

fn assert_program(program: &Program, instructions: &[Instruction], context: &str) {
    let mnemonics: Vec<_> = instructions
        .iter()
        .map(|instruction| instruction.mnemonic.as_str())
        .collect();
    assert_eq!(mnemonics, program.mnemonics, "{context}");
    assert_eq!(instructions[1].flow, ControlFlow::Call(CALLEE), "{context}");
}

fn check_binary(program: &Program, data: Endianness, instructions: Endianness, flags: u32) {
    let context = format!("{} {data:?} data", program.architecture);
    let binary = BinaryFile::parse(&elf(program, data, instructions, flags)).unwrap();
    assert_eq!(binary.architecture(), program.architecture, "{context}");
    assert_eq!(binary.metadata().endian, data, "{context}");

    let all = disassemble_binary(&binary, &AnalysisConfig::default()).unwrap();
    assert_program(program, &all, &context);
    let section = Disassembler::new(program.architecture)
        .unwrap()
        .disassemble_section(&binary, ".text")
        .unwrap();
    assert_program(program, &section, &context);
    let code = encode(&program.words, instructions);
    for disassembler in [
        Disassembler::for_binary(&binary, DisassemblyConfig::default()).unwrap(),
        Disassembler::new(program.architecture)
            .unwrap()
            .with_endianness(instructions),
    ] {
        let raw = disassembler.disassemble(&code, TEXT_ADDRESS).unwrap();
        assert_program(program, &raw, &context);
    }

    #[cfg(feature = "control-flow")]
    {
        use threatflux_binary_analysis::analysis::{call_graph, control_flow};

        let graphs = control_flow::analyze_binary(&binary).unwrap();
        let main = graphs
            .iter()
            .find(|graph| graph.function.name == "main")
            .unwrap();
        let mnemonics: Vec<_> = main
            .basic_blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .map(|instruction| instruction.mnemonic.as_str())
            .collect();
        assert_eq!(mnemonics, program.mnemonics[..4], "{context}");

        let calls = call_graph::analyze_binary(&binary).unwrap();
        assert!(
            calls
                .edges
                .iter()
                .any(|edge| edge.caller == TEXT_ADDRESS && edge.callee == Some(CALLEE)),
            "{context}: {:?}",
            calls.edges
        );
    }
}

#[test]
fn mips_and_powerpc_follow_the_file_byte_order() {
    for program in [MIPS, MIPS64, PPC, PPC64] {
        for order in [Endianness::Little, Endianness::Big] {
            check_binary(&program, order, order, 0);
        }
    }
}

#[test]
fn arm_instructions_follow_the_be8_flag() {
    check_binary(&ARM, Endianness::Little, Endianness::Little, 0);
    check_binary(&ARM, Endianness::Big, Endianness::Big, 0);
    check_binary(&ARM, Endianness::Big, Endianness::Little, EF_ARM_BE8);
}

/// `EF_ARM_BE8` is a flag of 32-bit ARM headers. Other files can have the same bytes there.
#[test]
fn an_arm_hint_reads_the_be8_flag_only_from_arm_files() {
    let hint = AnalysisConfig {
        architecture_hint: Some(Architecture::Arm),
        ..AnalysisConfig::default()
    };
    // ARM code in files that say that they are for another machine
    let wide = Program {
        architecture: Architecture::Mips64,
        machine: MIPS64.machine,
        ..ARM
    };
    let narrow = Program {
        architecture: Architecture::Mips,
        machine: MIPS.machine,
        ..ARM
    };
    let mut large_offset = elf(&wide, Endianness::Big, Endianness::Big, 0);
    // The offset of the program headers in a 64-bit file, which has none
    large_offset[32..40].copy_from_slice(&u64::from(EF_ARM_BE8).to_be_bytes());
    let files = [
        ("64-bit file", large_offset),
        (
            "other machine",
            elf(&narrow, Endianness::Big, Endianness::Big, EF_ARM_BE8),
        ),
        (
            "ARM file",
            elf(&ARM, Endianness::Big, Endianness::Little, EF_ARM_BE8),
        ),
    ];
    for (context, file) in files {
        let binary = BinaryFile::parse(&file).unwrap();
        let instructions = disassemble_binary(&binary, &hint).unwrap();
        assert_program(&ARM, &instructions, context);
    }
}

#[test]
fn unspecified_byte_order_stays_little_endian() {
    for program in [MIPS, MIPS64, PPC, PPC64, ARM, ARM64] {
        let code = encode(&program.words, Endianness::Little);
        let raw = Disassembler::new(program.architecture)
            .unwrap()
            .disassemble(&code, TEXT_ADDRESS)
            .unwrap();
        assert_program(&program, &raw, "unspecified");
    }
}

#[test]
fn an_explicit_byte_order_wins_over_the_binary() {
    let file = elf(&PPC, Endianness::Little, Endianness::Big, 0);
    let instructions = Disassembler::new(PPC.architecture)
        .unwrap()
        .with_endianness(Endianness::Big)
        .disassemble_section(&BinaryFile::parse(&file).unwrap(), ".text")
        .unwrap();
    assert_program(&PPC, &instructions, "explicit");
}

#[test]
fn arm64_instructions_are_little_endian_in_every_file() {
    for data in [Endianness::Little, Endianness::Big] {
        check_binary(&ARM64, data, Endianness::Little, 0);
    }
}

#[test]
fn a_reused_disassembler_follows_each_binary() {
    let little = elf(&MIPS, Endianness::Little, Endianness::Little, 0);
    let big = elf(&MIPS, Endianness::Big, Endianness::Big, 0);
    let little = BinaryFile::parse(&little).unwrap();
    let big = BinaryFile::parse(&big).unwrap();
    let section = |disassembler: &Disassembler, binary: &BinaryFile| {
        disassembler.disassemble_section(binary, ".text").unwrap()
    };

    for (first, order) in [(&little, Endianness::Little), (&big, Endianness::Big)] {
        let disassembler = Disassembler::for_binary(first, DisassemblyConfig::default()).unwrap();
        for binary in [&little, &big, first] {
            let context = format!("built from {order:?}, reads {:?}", binary.metadata().endian);
            assert_program(&MIPS, &section(&disassembler, binary), &context);
        }
        // Raw bytes keep the order of the first binary
        let raw = disassembler.disassemble(&encode(&MIPS.words, order), TEXT_ADDRESS);
        assert_program(&MIPS, &raw.unwrap(), "raw bytes");

        // An explicit order wins, also over that of the first binary
        let explicit = disassembler.with_endianness(Endianness::Big);
        assert_program(&MIPS, &section(&explicit, &big), "explicit");
        assert_ne!(section(&explicit, &little)[0].mnemonic, MIPS.mnemonics[0]);

        // `Unknown` takes the explicit order back
        let reset = explicit.with_endianness(Endianness::Unknown);
        for binary in [&little, &big] {
            assert_program(&MIPS, &section(&reset, binary), "reset");
        }
    }
}
