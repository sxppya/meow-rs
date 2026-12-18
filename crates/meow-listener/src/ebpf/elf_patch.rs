//! In-memory preparation of the vendored BPF objects before aya sees
//! them. Two rewrites, both length-preserving:
//!
//! 1. **Section names.** Upstream names cgroup program sections
//!    `cgroup/connect4_cookie` etc.; aya's section parser splits on `/`
//!    and expects the attach point as the second component
//!    (`cgroup/connect4/...`). The underscore after the attach point is
//!    overwritten with `/` in the section-name string table.
//! 2. **Map definitions.** The objects carry classic `maps`-section
//!    definitions with placeholder `max_entries = 1` and, for the shared
//!    object, placeholder types. aya has no map-spec override, so the
//!    `bpf_map_def` array (20 B per map: type, key_size, value_size,
//!    max_entries, map_flags) is patched in place, locating each entry
//!    through the symbol table (symbol name = map name, symbol value =
//!    offset into the `maps` section). This mirrors upstream's
//!    cilium/ebpf `mapSpecOverride` tables.

/// `enum bpf_map_type` values used by the spec tables.
pub(crate) mod map_type {
    pub(crate) const HASH: u32 = 1;
    pub(crate) const ARRAY: u32 = 2;
    pub(crate) const PERCPU_ARRAY: u32 = 6;
    pub(crate) const LRU_HASH: u32 = 9;
    pub(crate) const LPM_TRIE: u32 = 11;
    pub(crate) const RINGBUF: u32 = 27;
}

/// `BPF_F_NO_PREALLOC`.
pub(crate) const FLAG_NO_PREALLOC: u32 = 1;

/// Runtime map definition replacing the object's placeholder.
#[derive(Debug, Clone, Copy)]
pub(crate) struct MapSpec {
    pub name: &'static str,
    pub map_type: u32,
    pub max_entries: u32,
    pub flags: u32,
}

const fn spec(name: &'static str, map_type: u32, max_entries: u32, flags: u32) -> MapSpec {
    MapSpec {
        name,
        map_type,
        max_entries,
        flags,
    }
}

pub(crate) const fn hash(name: &'static str, max_entries: u32) -> MapSpec {
    spec(name, map_type::HASH, max_entries, FLAG_NO_PREALLOC)
}

pub(crate) const fn lru_hash(name: &'static str, max_entries: u32) -> MapSpec {
    // LRU maps are preallocated by definition; NO_PREALLOC is rejected.
    spec(name, map_type::LRU_HASH, max_entries, 0)
}

pub(crate) const fn lpm_trie(name: &'static str, max_entries: u32) -> MapSpec {
    spec(name, map_type::LPM_TRIE, max_entries, FLAG_NO_PREALLOC)
}

pub(crate) const fn array(name: &'static str, max_entries: u32) -> MapSpec {
    spec(name, map_type::ARRAY, max_entries, 0)
}

pub(crate) const fn percpu_array(name: &'static str, max_entries: u32) -> MapSpec {
    spec(name, map_type::PERCPU_ARRAY, max_entries, 0)
}

pub(crate) const fn ringbuf(name: &'static str, max_entries: u32) -> MapSpec {
    spec(name, map_type::RINGBUF, max_entries, 0)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn u16(self, bytes: &[u8]) -> u16 {
        let raw: [u8; 2] = bytes[..2].try_into().unwrap_or([0; 2]);
        match self {
            Endian::Little => u16::from_le_bytes(raw),
            Endian::Big => u16::from_be_bytes(raw),
        }
    }

    fn u32(self, bytes: &[u8]) -> u32 {
        let raw: [u8; 4] = bytes[..4].try_into().unwrap_or([0; 4]);
        match self {
            Endian::Little => u32::from_le_bytes(raw),
            Endian::Big => u32::from_be_bytes(raw),
        }
    }

    fn u64(self, bytes: &[u8]) -> u64 {
        let raw: [u8; 8] = bytes[..8].try_into().unwrap_or([0; 8]);
        match self {
            Endian::Little => u64::from_le_bytes(raw),
            Endian::Big => u64::from_be_bytes(raw),
        }
    }

    fn put_u32(self, bytes: &mut [u8], value: u32) {
        let raw = match self {
            Endian::Little => value.to_le_bytes(),
            Endian::Big => value.to_be_bytes(),
        };
        bytes[..4].copy_from_slice(&raw);
    }
}

struct Section {
    name: String,
    name_offset: usize, // file offset of the name in .shstrtab
    sh_type: u32,
    offset: usize,
    size: usize,
    link: u32,
    entsize: usize,
}

fn parse_sections(data: &[u8]) -> Result<(Endian, Vec<Section>), String> {
    // ELF64 header: ident[16], type, machine, version, entry, phoff,
    // shoff, flags, ehsize, phentsize, phnum, shentsize, shnum, shstrndx.
    if data.len() < 64 || &data[..4] != b"\x7fELF" {
        return Err("vendored BPF object is not an ELF file".into());
    }
    if data[4] != 2 {
        return Err("vendored BPF object is not ELF64".into());
    }
    let endian = match data[5] {
        1 => Endian::Little,
        2 => Endian::Big,
        other => {
            return Err(format!(
                "vendored BPF object has unknown ELF data encoding {other}"
            ))
        }
    };
    let shoff = endian.u64(&data[40..]) as usize;
    let shentsize = endian.u16(&data[58..]) as usize;
    let mut shnum = endian.u16(&data[60..]) as usize;
    let mut shstrndx = endian.u16(&data[62..]) as usize;
    if shoff == 0 || shentsize < 64 {
        return Err("vendored BPF object has no section headers".into());
    }
    let header = |index: usize| -> Result<&[u8], String> {
        let start = shoff
            .checked_add(
                index
                    .checked_mul(shentsize)
                    .ok_or("section offset overflow")?,
            )
            .ok_or("section offset overflow")?;
        data.get(start..start + 64)
            .ok_or_else(|| "vendored BPF object section header out of bounds".to_string())
    };
    if shnum == 0 {
        shnum = endian.u64(&header(0)?[32..]) as usize;
    }
    if shstrndx == 0xffff {
        shstrndx = endian.u32(&header(0)?[40..]) as usize;
    }
    if shnum == 0 || shstrndx >= shnum {
        return Err("vendored BPF object has no section name table".into());
    }
    let raw: Vec<(u32, u32, usize, usize, u32, usize)> = (0..shnum)
        .map(|index| {
            let h = header(index)?;
            Ok((
                endian.u32(&h[0..]),
                endian.u32(&h[4..]),
                endian.u64(&h[24..]) as usize,
                endian.u64(&h[32..]) as usize,
                endian.u32(&h[40..]),
                endian.u64(&h[56..]) as usize,
            ))
        })
        .collect::<Result<_, String>>()?;
    let (_, _, strtab_offset, strtab_size, _, _) = raw[shstrndx];
    let strtab = data
        .get(strtab_offset..strtab_offset + strtab_size)
        .ok_or("vendored BPF object .shstrtab out of bounds")?;
    let mut sections = Vec::with_capacity(shnum);
    for (name_at, sh_type, offset, size, link, entsize) in raw {
        let name_bytes = strtab
            .get(name_at as usize..)
            .ok_or("section name out of bounds")?;
        let end = name_bytes
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(name_bytes.len());
        sections.push(Section {
            name: String::from_utf8_lossy(&name_bytes[..end]).into_owned(),
            name_offset: strtab_offset + name_at as usize,
            sh_type,
            offset,
            size,
            link,
            entsize,
        });
    }
    Ok((endian, sections))
}

/// The attach-point component aya expects as `cgroup/<attach>/...`.
const CGROUP_ATTACH_POINTS: &[&str] = &[
    "connect4",
    "connect6",
    "sendmsg4",
    "sendmsg6",
    "recvmsg4",
    "recvmsg6",
    "sock_release",
];

/// Rewrite `cgroup/connect4_cookie` → `cgroup/connect4/cookie` (and
/// siblings) in place. Returns how many names changed.
fn rewrite_section_names(data: &mut [u8], sections: &[Section]) -> usize {
    let mut changed = 0;
    for section in sections {
        let Some(rest) = section.name.strip_prefix("cgroup/") else {
            continue;
        };
        // Longest attach-point prefix followed by '_'; sock_release
        // itself contains an underscore, so a naive first-'_' split
        // would miss it.
        let Some(underscore) = CGROUP_ATTACH_POINTS
            .iter()
            .filter(|point| {
                rest.len() > point.len()
                    && rest.starts_with(**point)
                    && rest.as_bytes()[point.len()] == b'_'
            })
            .map(|point| point.len())
            .max()
        else {
            continue;
        };
        let at = section.name_offset + "cgroup/".len() + underscore;
        if data.get(at) == Some(&b'_') {
            data[at] = b'/';
            changed += 1;
        }
    }
    changed
}

/// Patch every `maps`-section definition named in `specs`. Strict both
/// ways: a spec with no matching symbol, or a map symbol with no spec,
/// is an error (vendoring drift must fail loudly, not load a
/// placeholder map).
fn patch_maps(
    data: &mut [u8],
    endian: Endian,
    sections: &[Section],
    specs: &[MapSpec],
) -> Result<(), String> {
    let maps_index = sections
        .iter()
        .position(|s| s.name == "maps")
        .ok_or("vendored BPF object has no maps section")?;
    let maps = &sections[maps_index];
    // SHT_SYMTAB = 2; its sh_link is the string table section.
    let symtab = sections
        .iter()
        .find(|s| s.sh_type == 2)
        .ok_or("vendored BPF object has no symbol table")?;
    let strtab = sections
        .get(symtab.link as usize)
        .ok_or("symbol string table out of bounds")?;
    let strtab_bytes = data
        .get(strtab.offset..strtab.offset + strtab.size)
        .ok_or("symbol string table out of bounds")?
        .to_vec();
    let entsize = if symtab.entsize == 0 {
        24
    } else {
        symtab.entsize
    };
    if entsize < 24 {
        return Err("vendored BPF object symbol entries too small".into());
    }
    let mut patched: Vec<&str> = Vec::new();
    for index in 0..symtab.size / entsize {
        let at = symtab.offset + index * entsize;
        let Some(entry) = data.get(at..at + 24) else {
            return Err("symbol entry out of bounds".into());
        };
        let name_at = endian.u32(&entry[0..]) as usize;
        let shndx = endian.u16(&entry[6..]) as usize;
        let value = endian.u64(&entry[8..]) as usize;
        let size = endian.u64(&entry[16..]) as usize;
        if shndx != maps_index || size == 0 {
            continue;
        }
        let name_bytes = strtab_bytes
            .get(name_at..)
            .ok_or("symbol name out of bounds")?;
        let end = name_bytes
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(name_bytes.len());
        let name = String::from_utf8_lossy(&name_bytes[..end]).into_owned();
        let Some(spec) = specs.iter().find(|s| s.name == name) else {
            return Err(format!(
                "vendored BPF object map {name} has no runtime spec; \
                 the vendored object and the spec table disagree"
            ));
        };
        if size != 20 {
            return Err(format!(
                "vendored BPF object map {name} definition is {size} B, expected 20"
            ));
        }
        let def_at = maps
            .offset
            .checked_add(value)
            .filter(|at| at + 20 <= maps.offset + maps.size)
            .ok_or_else(|| format!("map {name} definition out of bounds"))?;
        // bpf_map_def: type, key_size, value_size, max_entries, map_flags.
        // Key/value sizes stay as compiled; type/capacity/flags are the
        // runtime override.
        endian.put_u32(&mut data[def_at..], spec.map_type);
        endian.put_u32(&mut data[def_at + 12..], spec.max_entries);
        endian.put_u32(&mut data[def_at + 16..], spec.flags);
        patched.push(spec.name);
    }
    for spec in specs {
        if !patched.contains(&spec.name) {
            return Err(format!(
                "runtime map spec {} not found in vendored BPF object",
                spec.name
            ));
        }
    }
    Ok(())
}

/// Prepare one vendored object for aya: section-name rewrite + map-spec
/// patching, on a fresh copy of the embedded bytes.
pub(crate) fn prepare_object(object: &[u8], specs: &[MapSpec]) -> Result<Vec<u8>, String> {
    let (endian, sections) = parse_sections(object)?;
    let mut data = object.to_vec();
    rewrite_section_names(&mut data, &sections);
    patch_maps(&mut data, endian, &sections, specs)?;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CGROUP_EL: &[u8] = include_bytes!("../../assets/ebpf/cgroup_bpfel.o");
    const CGROUP_EB: &[u8] = include_bytes!("../../assets/ebpf/cgroup_bpfeb.o");
    const SHARED_EL: &[u8] = include_bytes!("../../assets/ebpf/shared_network_bpfel.o");

    fn section_names(data: &[u8]) -> Vec<String> {
        let (_, sections) = parse_sections(data).unwrap();
        sections.into_iter().map(|s| s.name).collect()
    }

    #[test]
    fn section_names_rewritten_for_aya() {
        let (_, sections) = parse_sections(CGROUP_EL).unwrap();
        let mut data = CGROUP_EL.to_vec();
        let changed = rewrite_section_names(&mut data, &sections);
        // 15 program sections carry the underscore form; .shstrtab suffix
        // merging can share the patched byte between names, so the
        // distinct-byte count may be lower.
        assert!(changed >= 10, "changed {changed}");
        let names = section_names(&data);
        for expected in [
            "cgroup/connect4/cookie",
            "cgroup/connect4/cookie_tcp",
            "cgroup/connect4/cookie_udp",
            "cgroup/sendmsg4/cookie",
            "cgroup/connect6/cookie",
            "cgroup/connect6/mapped_cookie",
            "cgroup/connect6/mapped_cookie_tcp",
            "cgroup/sendmsg6/cookie",
            "cgroup/sendmsg6/mapped_cookie",
            "cgroup/recvmsg4",
            "cgroup/recvmsg6",
            "cgroup/recvmsg6/mapped",
            "cgroup/sock_release/cookie",
            "cgroup/sock_release/notify",
            "maps",
            "license",
        ] {
            assert!(
                names.iter().any(|n| n == expected),
                "missing {expected}: {names:?}"
            );
        }
        // No program section keeps the underscore form.
        assert!(
            !names.iter().any(|n| n.starts_with("cgroup/")
                && CGROUP_ATTACH_POINTS
                    .iter()
                    .any(|p| n == &format!("cgroup/{p}_cookie"))),
            "{names:?}"
        );
        // Length-preserving: only the underscore bytes differ.
        assert_eq!(data.len(), CGROUP_EL.len());
        let diffs = data.iter().zip(CGROUP_EL).filter(|(a, b)| a != b).count();
        assert_eq!(diffs, changed);
    }

    #[test]
    fn map_patch_applies_type_capacity_flags() {
        let specs = [
            lpm_trie("cgroup_local_force_ipv4", 4096),
            lpm_trie("cgroup_local_force_ipv6", 4096),
            array("cgroup_control", 1),
            lru_hash("cgroup_tcp_redirect", 32768),
            lru_hash("cgroup_udp_redirect", 32768),
            lru_hash("cgroup_udp_recovery_value", 8192),
            lru_hash("cgroup_udp_recovery", 8192),
            lru_hash("cgroup_udp_token_reverse", 32768),
            lru_hash("cgroup_udp_token", 32768),
            lru_hash("cgroup_udp_peer", 16384),
            lru_hash("cgroup_udp_flow", 16384),
            lru_hash("cgroup_socket_bypass", 32768),
            lpm_trie("cgroup_uid_policy", 16),
            hash("cgroup_bypass_port", 4096),
            lpm_trie("cgroup_bypass_ipv4", 65536),
            lpm_trie("cgroup_bypass_ipv6", 65536),
            hash("cgroup_host_ipv4", 4096),
            hash("cgroup_host_ipv6", 4096),
            percpu_array("cgroup_udp_release_stats", 1),
            ringbuf("cgroup_udp_release_events", 65536),
        ];
        for object in [CGROUP_EL, CGROUP_EB] {
            let prepared = prepare_object(object, &specs).unwrap();
            let (endian, sections) = parse_sections(&prepared).unwrap();
            let maps = sections.iter().find(|s| s.name == "maps").unwrap();
            // cgroup_control is at maps+0x28 in both vendored builds
            // (symbol order is identical); assert via the def fields
            // rather than trusting the offset blindly: scan all defs
            // for the ARRAY/72-byte-value one.
            let mut found_control = false;
            let mut found_tcp = false;
            for at in (maps.offset..maps.offset + maps.size).step_by(20) {
                let def = &prepared[at..at + 20];
                let (ty, ksz, vsz, max, flags) = (
                    endian.u32(&def[0..]),
                    endian.u32(&def[4..]),
                    endian.u32(&def[8..]),
                    endian.u32(&def[12..]),
                    endian.u32(&def[16..]),
                );
                if ty == map_type::ARRAY && vsz == 72 {
                    found_control = true;
                    assert_eq!((ksz, max), (4, 1));
                }
                if ty == map_type::LRU_HASH && ksz == 20 && vsz == 40 && max == 32768 {
                    found_tcp = true;
                    assert_eq!(flags, 0, "LRU must not carry NO_PREALLOC");
                }
                assert!(
                    max > 1 || ty == map_type::ARRAY || ty == map_type::PERCPU_ARRAY,
                    "placeholder capacity survived: type={ty} max={max}"
                );
            }
            assert!(found_control && found_tcp);
        }
    }

    #[test]
    fn map_patch_rejects_drift() {
        // Missing spec for an object map.
        let err = prepare_object(SHARED_EL, &[array("shared_control", 1)]).unwrap_err();
        assert!(err.contains("no runtime spec"), "{err}");
        // Spec for a map the object does not have.
        let err = prepare_object(
            CGROUP_EL,
            &[
                lpm_trie("cgroup_local_force_ipv4", 1),
                array("no_such_map", 1),
            ],
        )
        .unwrap_err();
        assert!(
            err.contains("no runtime spec") || err.contains("not found"),
            "{err}"
        );
        // Not an ELF at all.
        assert!(prepare_object(b"nope", &[]).is_err());
    }
}
