//! Builds small synthetic kernel dumps that follow the documented layout.
//! Used by the tests and to make sample files for trying the window out.
//! These are not real crashes.

pub struct SynthDriver {
    pub name: &'static str,
    pub base: u64,
    pub size: u32,
    pub timestamp: u32,
}

pub struct Synth {
    pub is64: bool,
    pub machine: u32,
    pub build: u32,
    pub code: u32,
    pub params: [u64; 4],
    pub filetime: u64,
    pub drivers: Vec<SynthDriver>,
    pub unloaded: Vec<(&'static str, u64, u64)>,
    pub stack: Vec<u64>,
    pub stack_top: u64,
    pub ip: u64,
    pub process: Option<&'static str>,
}

fn put32(b: &mut Vec<u8>, o: usize, v: u32) {
    if b.len() < o + 4 {
        b.resize(o + 4, 0);
    }
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut Vec<u8>, o: usize, v: u64) {
    if b.len() < o + 8 {
        b.resize(o + 8, 0);
    }
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}
fn put16(b: &mut Vec<u8>, o: usize, v: u16) {
    if b.len() < o + 2 {
        b.resize(o + 2, 0);
    }
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_bytes(b: &mut Vec<u8>, o: usize, v: &[u8]) {
    if b.len() < o + v.len() {
        b.resize(o + v.len(), 0);
    }
    b[o..o + v.len()].copy_from_slice(v);
}

/// FILETIME for a Unix timestamp.
pub fn filetime(unix: i64) -> u64 {
    ((unix + 11_644_473_600) as u64) * 10_000_000
}

impl Synth {
    pub fn build(&self) -> Vec<u8> {
        if self.is64 {
            self.build64()
        } else {
            self.build32()
        }
    }

    fn build64(&self) -> Vec<u8> {
        let mut b = vec![0u8; 0x2000];
        // Fill like Windows does: unused header bytes are "PAGE".
        for c in b.as_chunks_mut::<4>().0 {
            c.copy_from_slice(b"PAGE");
        }
        put_bytes(&mut b, 0, b"PAGEDU64");
        put32(&mut b, 0x08, 0xF);
        put32(&mut b, 0x0C, self.build);
        put32(&mut b, 0x30, self.machine);
        put32(&mut b, 0x34, 8);
        put32(&mut b, 0x38, self.code);
        put32(&mut b, 0x3C, 0);
        for (i, p) in self.params.iter().enumerate() {
            put64(&mut b, 0x40 + i * 8, *p);
        }
        // Clear the context and exception areas.
        put_bytes(&mut b, 0x348, &[0u8; 3000]);
        put_bytes(&mut b, 0xF00, &[0u8; 0x98]);
        put32(&mut b, 0xF98, 4); // small dump
        put64(&mut b, 0xFA8, self.filetime);
        put64(&mut b, 0x1030, 3_600 * 10_000_000 * 5); // 5 h uptime
        put32(&mut b, 0x1040, 1);

        let t = 0x2000usize;
        put_bytes(&mut b, t, &[0u8; 0x80]);
        // Layout after the triage header.
        let ctx = 0x2100usize;
        let exc = ctx + 0x500;
        let proc_off = exc + 0x100;
        let drv = proc_off + 0xC00;
        let drv_size = self.drivers.len() * 0x90;
        let pool = drv + drv_size;
        let mut pool_cur = pool;
        let mut name_offsets = Vec::new();
        for d in &self.drivers {
            name_offsets.push(pool_cur);
            let units: Vec<u16> = d.name.encode_utf16().collect();
            put32(&mut b, pool_cur, units.len() as u32);
            for (k, u) in units.iter().enumerate() {
                put16(&mut b, pool_cur + 4 + k * 2, *u);
            }
            pool_cur += 4 + (units.len() + 1) * 2;
            pool_cur = (pool_cur + 7) & !7;
        }
        let unl = pool_cur;
        let unl_size = 8 + self.unloaded.len() * 56;
        let stack_off = (unl + unl_size + 15) & !15;
        let stack_size = self.stack.len() * 8;
        let valid = stack_off + stack_size;

        put32(&mut b, t, 1);
        put32(&mut b, t + 0x04, (valid + 4) as u32);
        put32(&mut b, t + 0x08, valid as u32);
        put32(&mut b, t + 0x0C, ctx as u32);
        put32(&mut b, t + 0x10, exc as u32);
        put32(
            &mut b,
            t + 0x18,
            if self.unloaded.is_empty() {
                0
            } else {
                unl as u32
            },
        );
        put32(
            &mut b,
            t + 0x20,
            if self.process.is_some() {
                proc_off as u32
            } else {
                0
            },
        );
        put32(&mut b, t + 0x28, stack_off as u32);
        put32(&mut b, t + 0x2C, stack_size as u32);
        put32(&mut b, t + 0x30, drv as u32);
        put32(&mut b, t + 0x34, self.drivers.len() as u32);
        put32(&mut b, t + 0x38, pool as u32);
        put32(&mut b, t + 0x3C, (pool_cur - pool) as u32);
        put32(&mut b, t + 0x44, 0x41);
        put64(&mut b, t + 0x48, self.stack_top);

        // CONTEXT (x64)
        put_bytes(&mut b, ctx, &[0u8; 0x4D0]);
        put64(&mut b, ctx + 0xF8, self.ip);
        put64(&mut b, ctx + 0x98, self.stack_top);
        put64(&mut b, ctx + 0xA0, self.stack_top + 0x80);
        put_bytes(&mut b, exc, &[0u8; 0x98]);

        if let Some(p) = self.process {
            put_bytes(&mut b, proc_off, &[0u8; 0xC00]);
            let off = if self.build >= 26100 { 0x338 } else { 0x5A8 };
            put_bytes(&mut b, proc_off + off, p.as_bytes());
        }

        for (i, d) in self.drivers.iter().enumerate() {
            let o = drv + i * 0x90;
            put32(&mut b, o, name_offsets[i] as u32);
            let e = o + 8;
            put64(&mut b, e + 0x30, d.base);
            put64(&mut b, e + 0x38, d.base + 0x1000);
            put32(&mut b, e + 0x40, d.size);
            put32(&mut b, e + 0x78, 0x1234);
            put32(&mut b, e + 0x80, d.timestamp);
        }

        if !self.unloaded.is_empty() {
            put32(&mut b, unl, self.unloaded.len() as u32);
            for (i, (name, s, e)) in self.unloaded.iter().enumerate() {
                let r = unl + 8 + i * 56;
                let units: Vec<u16> = name.encode_utf16().collect();
                put16(&mut b, r, (units.len() * 2) as u16);
                put16(&mut b, r + 2, (units.len() * 2) as u16);
                for (k, u) in units.iter().take(12).enumerate() {
                    put16(&mut b, r + 16 + k * 2, *u);
                }
                put64(&mut b, r + 16 + 24, *s);
                put64(&mut b, r + 16 + 32, *e);
            }
        }

        for (i, v) in self.stack.iter().enumerate() {
            put64(&mut b, stack_off + i * 8, *v);
        }
        put_bytes(&mut b, valid, b"TRGD");
        b
    }

    fn build32(&self) -> Vec<u8> {
        let mut b = vec![0u8; 0x1000];
        put_bytes(&mut b, 0, b"PAGEDUMP");
        put32(&mut b, 0x08, 0xF);
        put32(&mut b, 0x0C, self.build);
        put32(&mut b, 0x20, 0x14c);
        put32(&mut b, 0x24, 2);
        put32(&mut b, 0x28, self.code);
        for (i, p) in self.params.iter().enumerate() {
            put32(&mut b, 0x2C + i * 4, *p as u32);
        }
        put32(&mut b, 0xF88, 4);
        put64(&mut b, 0xFC0, self.filetime);
        put32(&mut b, 0xF94, 1);

        let t = 0x1000usize;
        put_bytes(&mut b, t, &[0u8; 0x68]);
        let ctx = 0x1100usize;
        let drv = ctx + 0x2D0;
        let pool = drv + self.drivers.len() * 0x4C;
        let mut pool_cur = pool;
        let mut name_offsets = Vec::new();
        for d in &self.drivers {
            name_offsets.push(pool_cur);
            let units: Vec<u16> = d.name.encode_utf16().collect();
            put32(&mut b, pool_cur, units.len() as u32);
            for (k, u) in units.iter().enumerate() {
                put16(&mut b, pool_cur + 4 + k * 2, *u);
            }
            pool_cur += 4 + (units.len() + 1) * 2;
            pool_cur = (pool_cur + 3) & !3;
        }
        let stack_off = (pool_cur + 15) & !15;
        let stack_size = self.stack.len() * 4;
        let valid = stack_off + stack_size;
        put32(&mut b, t + 0x08, valid as u32);
        put32(&mut b, t + 0x0C, ctx as u32);
        put32(&mut b, t + 0x28, stack_off as u32);
        put32(&mut b, t + 0x2C, stack_size as u32);
        put32(&mut b, t + 0x30, drv as u32);
        put32(&mut b, t + 0x34, self.drivers.len() as u32);
        put32(&mut b, t + 0x48, self.stack_top as u32);
        put_bytes(&mut b, ctx, &[0u8; 0x2CC]);
        put32(&mut b, ctx + 0xB8, self.ip as u32);
        put32(&mut b, ctx + 0xC4, self.stack_top as u32);
        for (i, d) in self.drivers.iter().enumerate() {
            let o = drv + i * 0x4C;
            put32(&mut b, o, name_offsets[i] as u32);
            let e = o + 4;
            put32(&mut b, e + 0x18, d.base as u32);
            put32(&mut b, e + 0x20, d.size);
            put32(&mut b, e + 0x44, d.timestamp);
        }
        for (i, v) in self.stack.iter().enumerate() {
            put32(&mut b, stack_off + i * 4, *v as u32);
        }
        put_bytes(&mut b, valid, b"TRGD");
        b
    }
}

/// A typical 64-bit Windows 11 driver set used by samples and tests.
pub fn sample_drivers() -> Vec<SynthDriver> {
    vec![
        SynthDriver {
            name: "ntoskrnl.exe",
            base: 0xFFFFF800_10000000,
            size: 0x1046000,
            timestamp: 0x5F3E1A2B,
        },
        SynthDriver {
            name: "hal.dll",
            base: 0xFFFFF800_0F600000,
            size: 0x6000,
            timestamp: 0x5F3E1A2C,
        },
        SynthDriver {
            name: "Wdf01000.sys",
            base: 0xFFFFF800_13800000,
            size: 0xD9000,
            timestamp: 0x5F3E1A2D,
        },
        SynthDriver {
            name: "ndis.sys",
            base: 0xFFFFF800_14000000,
            size: 0x177000,
            timestamp: 0x5F3E1A2E,
        },
        SynthDriver {
            name: "nvlddmkm.sys",
            base: 0xFFFFF800_20000000,
            size: 0x2A00000,
            timestamp: 0x65A1B2C3,
        },
        SynthDriver {
            name: "Netwtw10.sys",
            base: 0xFFFFF800_24000000,
            size: 0x4C0000,
            timestamp: 0x6123ABCD,
        },
        SynthDriver {
            name: "dxgkrnl.sys",
            base: 0xFFFFF800_16000000,
            size: 0x480000,
            timestamp: 0x5F3E1A2F,
        },
        SynthDriver {
            name: "storport.sys",
            base: 0xFFFFF800_15000000,
            size: 0xB0000,
            timestamp: 0x5F3E1A30,
        },
        SynthDriver {
            name: "rtwlane.sys",
            base: 0xFFFFF800_26000000,
            size: 0x700000,
            timestamp: 0x60112233,
        },
    ]
}

/// Three sample crashes: a Wi-Fi driver DRIVER_IRQL_NOT_LESS_OR_EQUAL,
/// a graphics TDR and a WHEA hardware error.
pub fn sample_set() -> Vec<(String, Vec<u8>)> {
    let nt = 0xFFFFF800_10000000u64;
    let nv = 0xFFFFF800_20000000u64;
    let wifi = 0xFFFFF800_24000000u64;
    // Recent dates so the samples look like this month's crashes.
    let base_time = chrono::Utc::now().timestamp() - 12 * 86_400;
    let mut out = Vec::new();
    for (k, day) in [0i64, 2, 5].iter().enumerate() {
        let s = Synth {
            is64: true,
            machine: 0x8664,
            build: 22631,
            code: 0xD1,
            params: [0x10, 2, 0, wifi + 0x1A2F4],
            filetime: filetime(base_time + day * 86_400 + k as i64 * 3_600),
            drivers: sample_drivers(),
            unloaded: vec![(
                "dump_storport.sys",
                0xFFFFF800_30000000,
                0xFFFFF800_30020000,
            )],
            stack: vec![
                nt + 0x3F2A10,
                0,
                0xFFFF_9A00_1234_5678,
                wifi + 0x1A2F4,
                nt + 0x2100,
                0xFFFFF800_14000000 + 0x4410,
                wifi + 0x8812,
                0,
                nt + 0x51000,
            ],
            stack_top: 0xFFFF_F80A_3C2E_7000,
            ip: nt + 0x3F2A10,
            process: Some("System"),
        };
        out.push((
            dump_name(base_time + day * 86_400, 12340 + k as u32),
            s.build(),
        ));
    }
    let tdr = Synth {
        is64: true,
        machine: 0x8664,
        build: 22631,
        code: 0x116,
        params: [0xFFFF_C30A_1111_2222, nv + 0x8E5C10, 0xFFFFFFFF_C000009A, 4],
        filetime: filetime(base_time + 7 * 86_400),
        drivers: sample_drivers(),
        unloaded: vec![],
        stack: vec![
            nt + 0x3F2A10,
            0xFFFFF800_16000000 + 0x2A100,
            nv + 0x8E5C10,
            nv + 0x12000,
            nt + 0x1000,
        ],
        stack_top: 0xFFFF_F80A_3C2E_9000,
        ip: nt + 0x3F2A10,
        process: Some("dwm.exe"),
    };
    out.push((dump_name(base_time + 7 * 86_400, 7811), tdr.build()));
    let whea = Synth {
        is64: true,
        machine: 0x8664,
        build: 26100,
        code: 0x124,
        params: [0, 0xFFFF_B48C_AAAA_0028, 0xBE000000, 0x800400],
        filetime: filetime(base_time + 9 * 86_400),
        drivers: sample_drivers(),
        unloaded: vec![],
        stack: vec![nt + 0x3F2A10, 0xFFFFF800_0F600000 + 0x3010, nt + 0x5000],
        stack_top: 0xFFFF_F80A_3C2E_B000,
        ip: nt + 0x3F2A10,
        process: Some("steam.exe"),
    };
    out.push((dump_name(base_time + 9 * 86_400, 9031), whea.build()));
    out
}

/// Windows names minidumps MMDDYY-NNNN-01.dmp.
fn dump_name(unix: i64, n: u32) -> String {
    let t = chrono::DateTime::from_timestamp(unix, 0).unwrap_or_default();
    format!("{}-{n}-01.dmp", t.format("%m%d%y"))
}
