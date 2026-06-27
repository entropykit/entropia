// SPDX-License-Identifier: Apache-2.0
//! COFF object-file parser.
//!
//! Read-only parsing of a `.obj` produced by `entc compile
//! --type=bof|coff` (or any standard COFF AMD64 object). Reads only
//! what the loader needs: file header, section headers, symbol
//! table, string table, relocations.
//!
//! Stays alloc-light - the input bytes stay live for the whole load,
//! so the parser hands out slices into them rather than copying.

// Microsoft COFF constants we care about, spelled out rather than
// pulled from windows-sys so the parser stays compatible with the
// emitter (`src/coff.rs` in the compiler crate uses the same values).

pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
pub const IMAGE_REL_AMD64_ADDR64:   u16 = 0x0001;
pub const IMAGE_REL_AMD64_REL32:    u16 = 0x0004;

pub struct ParsedCoff<'a> {
    pub bytes:      &'a [u8],
    pub n_sections: u16,
    pub symtab_off: usize,
    pub n_symbols:  u32,
    /// Cached string table starting at `symtab + 18 * n_symbols`.
    /// First 4 bytes are the size (including the 4-byte size field).
    pub strtab_off: usize,
}

impl<'a> ParsedCoff<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, String> {
        if bytes.len() < 20 {
            return Err("file too small to be a COFF object".into());
        }
        let machine = u16::from_le_bytes([bytes[0], bytes[1]]);
        if machine != IMAGE_FILE_MACHINE_AMD64 {
            return Err(format!(
                "expected AMD64 machine (0x{:04x}), got 0x{machine:04x}",
                IMAGE_FILE_MACHINE_AMD64
            ));
        }
        let n_sections = u16::from_le_bytes([bytes[2], bytes[3]]);
        let symtab_off = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
        let n_symbols  = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let strtab_off = symtab_off + 18 * n_symbols as usize;
        Ok(Self { bytes, n_sections, symtab_off, n_symbols, strtab_off })
    }

    pub fn section(&self, i: u16) -> SectionInfo<'a> {
        let base = 20 + 40 * i as usize;
        let raw_size  = u32::from_le_bytes(self.bytes[base+16..base+20].try_into().unwrap());
        let raw_off   = u32::from_le_bytes(self.bytes[base+20..base+24].try_into().unwrap());
        let reloc_off = u32::from_le_bytes(self.bytes[base+24..base+28].try_into().unwrap());
        let n_relocs  = u16::from_le_bytes(self.bytes[base+32..base+34].try_into().unwrap());
        let chars     = u32::from_le_bytes(self.bytes[base+36..base+40].try_into().unwrap());
        let name = {
            let raw = &self.bytes[base..base+8];
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            std::str::from_utf8(&raw[..end]).unwrap_or("?").to_string()
        };
        SectionInfo {
            name,
            raw_size,
            raw: if raw_off == 0 { &[] } else {
                &self.bytes[raw_off as usize .. raw_off as usize + raw_size as usize]
            },
            relocs: if reloc_off == 0 { &[] } else {
                &self.bytes[reloc_off as usize .. reloc_off as usize + 10 * n_relocs as usize]
            },
            characteristics: chars,
        }
    }

    pub fn symbol_name(&self, idx: u32) -> String {
        let base = self.symtab_off + 18 * idx as usize;
        let raw = &self.bytes[base..base+8];
        if raw[0] == 0 && raw[1] == 0 && raw[2] == 0 && raw[3] == 0 {
            let off = u32::from_le_bytes(raw[4..8].try_into().unwrap()) as usize;
            let start = self.strtab_off + off;
            let end = self.bytes[start..].iter().position(|&b| b == 0)
                .map(|n| start + n).unwrap_or(self.bytes.len());
            std::str::from_utf8(&self.bytes[start..end]).unwrap_or("?").to_string()
        } else {
            let end = raw.iter().position(|&b| b == 0).unwrap_or(8);
            std::str::from_utf8(&raw[..end]).unwrap_or("?").to_string()
        }
    }

    pub fn symbol_value(&self, idx: u32) -> u32 {
        let base = self.symtab_off + 18 * idx as usize;
        u32::from_le_bytes(self.bytes[base+8..base+12].try_into().unwrap())
    }

    /// 1-based section number, or 0 for undefined (external) symbols.
    /// Stored as a signed 16-bit in the COFF spec - `IMAGE_SYM_UNDEFINED = 0`,
    /// `IMAGE_SYM_ABSOLUTE = -1`, `IMAGE_SYM_DEBUG = -2`; we only care about
    /// the >= 1 cases plus 0.
    pub fn symbol_section(&self, idx: u32) -> i16 {
        let base = self.symtab_off + 18 * idx as usize;
        i16::from_le_bytes(self.bytes[base+12..base+14].try_into().unwrap())
    }
}

pub struct SectionInfo<'a> {
    pub name:            String,
    pub raw_size:        u32,
    pub raw:             &'a [u8],
    pub relocs:          &'a [u8],
    pub characteristics: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_text_object() {
        let bytes = minimal_coff(false);
        let parsed = ParsedCoff::parse(&bytes).unwrap();

        assert_eq!(parsed.n_sections, 1);
        assert_eq!(parsed.n_symbols, 1);

        let text = parsed.section(0);
        assert_eq!(text.name, ".text");
        assert_eq!(text.raw, &[0xC3]);
        assert!(text.relocs.is_empty());

        assert_eq!(parsed.symbol_name(0), "go");
        assert_eq!(parsed.symbol_value(0), 0);
        assert_eq!(parsed.symbol_section(0), 1);
    }

    #[test]
    fn parses_relocations_and_long_symbol_names() {
        let bytes = minimal_coff(true);
        let parsed = ParsedCoff::parse(&bytes).unwrap();

        let text = parsed.section(0);
        assert_eq!(text.relocs.len(), 10);
        assert_eq!(u32_at(text.relocs, 0), 1);
        assert_eq!(u32_at(text.relocs, 4), 0);
        assert_eq!(u16_at(text.relocs, 8), IMAGE_REL_AMD64_REL32);

        assert_eq!(parsed.symbol_name(0), "__imp_KERNEL32$VeryLongImportedFunction");
        assert_eq!(parsed.symbol_section(0), 0);
    }

    #[test]
    fn rejects_non_amd64_objects() {
        let mut bytes = minimal_coff(false);
        bytes[0..2].copy_from_slice(&0x014cu16.to_le_bytes());
        assert!(ParsedCoff::parse(&bytes).err().unwrap().contains("expected AMD64"));
    }

    fn minimal_coff(long_symbol_with_reloc: bool) -> Vec<u8> {
        let raw = if long_symbol_with_reloc {
            vec![0xE8, 0, 0, 0, 0]
        } else {
            vec![0xC3]
        };
        let raw_off = 20 + 40;
        let reloc_off = raw_off + raw.len();
        let n_relocs = if long_symbol_with_reloc { 1u16 } else { 0u16 };
        let symtab_off = reloc_off + (n_relocs as usize * 10);

        let mut out = Vec::new();
        out.extend_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(symtab_off as u32).to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());

        let mut name = [0u8; 8];
        name[..5].copy_from_slice(b".text");
        out.extend_from_slice(&name);
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        out.extend_from_slice(&(raw_off as u32).to_le_bytes());
        let reloc_ptr = if n_relocs == 0 { 0 } else { reloc_off as u32 };
        out.extend_from_slice(&reloc_ptr.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&n_relocs.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0x6050_0020u32.to_le_bytes());

        out.extend_from_slice(&raw);

        if long_symbol_with_reloc {
            out.extend_from_slice(&1u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&IMAGE_REL_AMD64_REL32.to_le_bytes());
        }

        let mut strtab = Vec::new();
        strtab.extend_from_slice(&4u32.to_le_bytes());
        if long_symbol_with_reloc {
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&4u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0i16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.push(2);
            out.push(0);

            strtab.extend_from_slice(b"__imp_KERNEL32$VeryLongImportedFunction");
            strtab.push(0);
            let len = strtab.len() as u32;
            strtab[0..4].copy_from_slice(&len.to_le_bytes());
        } else {
            let mut sym_name = [0u8; 8];
            sym_name[..2].copy_from_slice(b"go");
            out.extend_from_slice(&sym_name);
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&1i16.to_le_bytes());
            out.extend_from_slice(&0x20u16.to_le_bytes());
            out.push(2);
            out.push(0);
        }

        out.extend_from_slice(&strtab);
        out
    }

    fn u16_at(bytes: &[u8], off: usize) -> u16 {
        u16::from_le_bytes(bytes[off..off + 2].try_into().unwrap())
    }

    fn u32_at(bytes: &[u8], off: usize) -> u32 {
        u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap())
    }
}
