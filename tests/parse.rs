use crashlens::analysis::{Confidence, Culprit, Tier};
use crashlens::dump::{self, Arch, DumpKind};
use crashlens::fileinfo::DriverLocator;
use crashlens::record::{self, CrashRecord};
use crashlens::synth::{self, Synth, SynthDriver};
use std::path::Path;

fn rec(bytes: &[u8]) -> CrashRecord {
    let d = dump::parse(bytes, Path::new("test.dmp")).expect("parse");
    CrashRecord::build(d, &DriverLocator::new(None))
}

#[test]
fn parses_64bit_small_dump() {
    let set = synth::sample_set();
    let r = rec(&set[0].1);
    let d = &r.dump;
    assert!(d.is_64bit);
    assert_eq!(d.arch, Arch::X64);
    assert_eq!(d.kind, DumpKind::Small);
    assert_eq!(d.bugcheck_code, 0xD1);
    assert_eq!(d.params[3], 0xFFFFF800_24000000 + 0x1A2F4);
    assert_eq!(d.build, 22631);
    assert_eq!(d.drivers.len(), 9);
    assert_eq!(d.drivers[4].name, "nvlddmkm.sys");
    assert_eq!(d.drivers[4].timestamp, 0x65A1B2C3);
    assert_eq!(d.unloaded.len(), 1);
    assert_eq!(d.unloaded[0].name, "dump_storpor");
    assert!(d.unloaded[0].name_truncated);
    assert_eq!(d.stack_len, 9 * 8);
    assert_eq!(d.process_name.as_deref(), Some("System"));
    assert!(d.crash_time.is_some());
    assert_eq!(d.uptime_secs, Some(5 * 3600));
    assert!(d.warnings.is_empty(), "{:?}", d.warnings);
    let ctx = d.context.as_ref().unwrap();
    assert_eq!(ctx.ip, 0xFFFFF800_10000000 + 0x3F2A10);
}

#[test]
fn blames_wifi_driver_not_kernel() {
    let set = synth::sample_set();
    let r = rec(&set[0].1);
    let a = &r.analysis;
    match &a.culprit {
        Culprit::Driver(n) => assert_eq!(n, "Netwtw10.sys"),
        other => panic!("{other:?}"),
    }
    assert_eq!(a.confidence, Confidence::High);
    assert_eq!(a.suspects[0].tier, Tier::ThirdParty);
    assert_eq!(a.crash_address_text, "Netwtw10.sys+0x1A2F4");
    assert!(a.params[2].meaning.as_deref() == Some("read"));
    assert!(
        a.params[1]
            .meaning
            .as_deref()
            .unwrap()
            .contains("DISPATCH_LEVEL")
    );
}

#[test]
fn tdr_blames_gpu_driver() {
    let set = synth::sample_set();
    let r = rec(&set[3].1);
    assert_eq!(r.analysis.bugcheck_name, "VIDEO_TDR_FAILURE");
    assert_eq!(r.analysis.culprit_label, "nvlddmkm.sys");
    assert_eq!(r.dump.process_name.as_deref(), Some("dwm.exe"));
}

#[test]
fn whea_is_hardware() {
    let set = synth::sample_set();
    let r = rec(&set[4].1);
    assert!(matches!(r.analysis.culprit, Culprit::Hardware));
    assert_eq!(r.dump.process_name.as_deref(), Some("steam.exe"));
}

#[test]
fn kernel_only_is_low_confidence() {
    let nt = 0xFFFFF800_10000000u64;
    let s = Synth {
        is64: true,
        machine: 0x8664,
        build: 19045,
        code: 0x139,
        params: [3, 0, 0, 0],
        filetime: synth::filetime(1_700_000_000),
        drivers: synth::sample_drivers(),
        unloaded: vec![],
        stack: vec![nt + 0x10, nt + 0x20, nt + 0x30],
        stack_top: 0xFFFF_F80A_0000_0000,
        ip: nt + 0x10,
        process: None,
    };
    let r = rec(&s.build());
    assert_eq!(r.analysis.culprit_label, "ntoskrnl.exe");
    assert_eq!(r.analysis.confidence, Confidence::Low);
}

#[test]
fn unloaded_driver_is_found_for_0xce() {
    let nt = 0xFFFFF800_10000000u64;
    let s = Synth {
        is64: true,
        machine: 0x8664,
        build: 19045,
        code: 0xCE,
        params: [0xFFFFF800_30001000, 0, 0xFFFFF800_30001000, 0],
        filetime: synth::filetime(1_700_000_000),
        drivers: synth::sample_drivers(),
        unloaded: vec![("badfilter.sys", 0xFFFFF800_30000000, 0xFFFFF800_30020000)],
        stack: vec![nt + 0x10],
        stack_top: 0xFFFF_F80A_0000_0000,
        ip: nt + 0x10,
        process: None,
    };
    let r = rec(&s.build());
    assert!(
        r.analysis.culprit_label.starts_with("badfilter.sy"),
        "{}",
        r.analysis.culprit_label
    );
    assert!(r.analysis.suspects[0].unloaded);
}

#[test]
fn parses_32bit_small_dump() {
    let s = Synth {
        is64: false,
        machine: 0x14c,
        build: 7601,
        code: 0x7E,
        params: [0xC0000005, 0x8F00_1234, 0x9F00_0000, 0x9F00_0100],
        filetime: synth::filetime(1_400_000_000),
        drivers: vec![
            SynthDriver {
                name: "ntkrnlpa.exe",
                base: 0x8280_0000,
                size: 0x41_0000,
                timestamp: 1,
            },
            SynthDriver {
                name: "hal.dll",
                base: 0x8270_0000,
                size: 0x10_0000,
                timestamp: 2,
            },
            SynthDriver {
                name: "athrx.sys",
                base: 0x8F00_0000,
                size: 0x20_0000,
                timestamp: 3,
            },
        ],
        unloaded: vec![],
        stack: vec![0x8280_1000, 0x8F00_1234, 0x1234],
        stack_top: 0x9F00_0000,
        ip: 0x8F00_1234,
        process: None,
    };
    let r = rec(&s.build());
    assert!(!r.dump.is_64bit);
    assert_eq!(r.dump.arch, Arch::X86);
    assert_eq!(r.dump.drivers.len(), 3);
    assert_eq!(r.dump.drivers[2].name, "athrx.sys");
    assert_eq!(r.analysis.culprit_label, "athrx.sys");
    assert_eq!(
        r.analysis.params[0].meaning.as_deref(),
        Some("0xC0000005: Access violation (invalid memory access)")
    );
    assert_eq!(r.dump.hex(0x8F00_1234), "0x8F001234");
}

#[test]
fn rejects_non_dumps_cleanly() {
    assert!(dump::parse(b"MZ\x90\x00 not a dump at all", Path::new("x")).is_err());
    let e = dump::parse(b"MDMP\x93\xa7\x00\x00rest", Path::new("x")).unwrap_err();
    assert!(e.to_string().contains("application"));
    assert!(dump::parse(b"", Path::new("x")).is_err());
}

#[test]
fn truncated_file_does_not_panic() {
    let set = synth::sample_set();
    let full = &set[0].1;
    for cut in [
        8usize,
        100,
        0xF00,
        0x1FFF,
        0x2040,
        0x2100,
        0x3000,
        full.len() - 3,
    ] {
        let _ = dump::parse(&full[..cut.min(full.len())], Path::new("cut.dmp"));
    }
    // Random garbage after a valid signature.
    let mut junk = b"PAGEDU64".to_vec();
    junk.extend((0..20000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8));
    let d = dump::parse(&junk, Path::new("junk.dmp")).unwrap();
    let _ = CrashRecord::build(d, &DriverLocator::new(None));
}

#[test]
fn grouping_and_exports() {
    let recs: Vec<CrashRecord> = synth::sample_set().iter().map(|(_, b)| rec(b)).collect();
    let groups = record::group(&recs);
    assert_eq!(groups[0].count, 3);
    assert_eq!(groups[0].culprit, "Netwtw10.sys");
    let refs: Vec<&CrashRecord> = recs.iter().collect();
    let mut csv = Vec::new();
    crashlens::export::to_csv(&refs, &mut csv).unwrap();
    assert!(String::from_utf8(csv).unwrap().lines().count() == 6);
    let mut json = Vec::new();
    crashlens::export::to_json(&refs, &mut json).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&json).unwrap();
    assert_eq!(v["crashes"].as_array().unwrap().len(), 5);
    let mut html = Vec::new();
    crashlens::export::to_html(&refs, &mut html).unwrap();
    let h = String::from_utf8(html).unwrap();
    assert!(h.contains("VIDEO_TDR_FAILURE") && h.contains("Likely hardware"));
}

#[test]
fn load_reads_small_dump_and_header_of_big_dump() {
    let dir = std::env::temp_dir().join(format!("crashlens-test-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    let set = synth::sample_set();
    std::fs::write(dir.join("a.dmp"), &set[0].1).unwrap();
    // Fake "kernel dump": same header but dump type 2 and lots of trailing data.
    let mut big = set[1].1.clone();
    big[0xF98..0xF9C].copy_from_slice(&2u32.to_le_bytes());
    big.extend(std::iter::repeat_n(0u8, 3 * 1024 * 1024));
    std::fs::write(dir.join("sub").join("MEMORY.DMP"), &big).unwrap();
    std::fs::write(dir.join("notes.txt"), b"hi").unwrap();
    let paths = record::collect_paths(std::slice::from_ref(&dir));
    assert_eq!(paths.len(), 2);
    let loaded = record::load_all(&paths, &DriverLocator::new(None));
    assert!(loaded.errors.is_empty(), "{:?}", loaded.errors);
    let k = loaded
        .records
        .iter()
        .find(|r| r.dump.kind == DumpKind::Kernel)
        .unwrap();
    assert_eq!(k.dump.bugcheck_code, 0xD1);
    assert!(k.dump.file_size > 3 * 1024 * 1024);
    assert!(k.dump.drivers.is_empty());
    let s = loaded
        .records
        .iter()
        .find(|r| r.dump.kind == DumpKind::Small)
        .unwrap();
    assert_eq!(s.dump.drivers.len(), 9);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn fixes_match_the_crash() {
    use crashlens::fixes::{self, FixId, Launch};
    let recs: Vec<CrashRecord> = synth::sample_set().iter().map(|(_, b)| rec(b)).collect();
    // Wi-Fi driver crash: driver tools first (after the restore point).
    let f = fixes::suggest(&recs[0]);
    let ids: Vec<FixId> = f.iter().map(|x| x.id).collect();
    assert_eq!(ids[0], FixId::RestorePoint);
    assert_eq!(ids[1], FixId::FindDriverUpdate);
    assert!(ids.contains(&FixId::RepairSystemFiles));
    match f[1].launch(&recs[0], true).unwrap() {
        Launch::Url(u) => assert!(u.contains("Netwtw10.sys"), "{u}"),
        other => panic!("{other:?}"),
    }
    // Repair runs in one admin console, restore point first when asked.
    let repair = f.iter().find(|x| x.id == FixId::RepairSystemFiles).unwrap();
    match repair.launch(&recs[0], true).unwrap() {
        Launch::AdminConsole(c) => {
            assert!(c.find("Checkpoint-Computer").unwrap() < c.find("sfc /scannow").unwrap());
            assert!(c.contains("DISM /Online /Cleanup-Image /RestoreHealth"));
        }
        other => panic!("{other:?}"),
    }
    match repair.launch(&recs[0], false).unwrap() {
        Launch::AdminConsole(c) => assert!(!c.contains("Checkpoint-Computer")),
        other => panic!("{other:?}"),
    }
    // Hardware crash: memory test and Event Viewer, no driver search.
    let hw: Vec<FixId> = fixes::suggest(&recs[4]).iter().map(|x| x.id).collect();
    assert_eq!(hw[0], FixId::EventViewer);
    assert!(hw.contains(&FixId::MemoryTest));
    assert!(!hw.contains(&FixId::FindDriverUpdate));
}

#[test]
fn powershell_encoding_is_base64_utf16le() {
    // "a'b" in UTF-16LE is 61 00 27 00 62 00 -> base64 "YQAnAGIA"
    assert_eq!(crashlens::fixes::encode_powershell("a'b"), "YQAnAGIA");
    assert_eq!(crashlens::fixes::encode_powershell("ab"), "YQBiAA==");
}
