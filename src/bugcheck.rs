//! Plain-language notes on common Windows bug check (stop) codes.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Hash, PartialOrd, Ord)]
pub enum Category {
    Driver,
    Hardware,
    Memory,
    Storage,
    Graphics,
    Power,
    FileSystem,
    Corruption,
    System,
    Manual,
    Unknown,
}

impl Category {
    pub fn label(&self) -> &'static str {
        match self {
            Category::Driver => "Driver",
            Category::Hardware => "Hardware",
            Category::Memory => "Memory",
            Category::Storage => "Storage",
            Category::Graphics => "Graphics",
            Category::Power => "Power",
            Category::FileSystem => "File system",
            Category::Corruption => "Corruption",
            Category::System => "System",
            Category::Manual => "Manual",
            Category::Unknown => "Unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BugCheckInfo {
    pub code: u32,
    pub name: &'static str,
    pub category: Category,
    pub summary: &'static str,
    pub advice: &'static [&'static str],
    pub params: [&'static str; 4],
    /// Index (0-3) of the parameter that holds the address of the code that failed.
    pub code_param: Option<usize>,
    /// The crash usually points at hardware rather than a driver.
    pub hardware_first: bool,
}

macro_rules! bc {
    ($code:expr, $name:expr, $cat:ident, $sum:expr, [$($adv:expr),* $(,)?], [$p1:expr, $p2:expr, $p3:expr, $p4:expr], $cp:expr, $hw:expr) => {
        BugCheckInfo {
            code: $code,
            name: $name,
            category: Category::$cat,
            summary: $sum,
            advice: &[$($adv),*],
            params: [$p1, $p2, $p3, $p4],
            code_param: $cp,
            hardware_first: $hw,
        }
    };
}

const UPDATE_DRIVER: &str = "Update or roll back the driver named as the likely cause, using the device maker's site rather than Windows Update when you can.";
const TEST_RAM: &str = "Test the RAM (Windows Memory Diagnostic or MemTest86), and remove any memory overclock or XMP/EXPO profile while testing.";
const CHECK_DISK: &str = "Check the drive's health (SMART data in the maker's tool) and run chkdsk; reseat or replace the cable on desktops.";
const SFC: &str =
    "Run 'sfc /scannow' and 'DISM /Online /Cleanup-Image /RestoreHealth' to repair Windows files.";
const UNINSTALL_RECENT: &str = "If it started after installing new software (antivirus, VPN, RGB/fan tools, anti-cheat), uninstall it and see whether the crashes stop.";
const GPU: &str = "Do a clean install of the graphics driver (for example with DDU), and undo any GPU overclock or undervolt.";
const BIOS: &str = "Update the BIOS/UEFI and chipset drivers from the motherboard or laptop maker.";
const OC: &str = "Return CPU, RAM and GPU to stock settings (no overclock, undervolt or XMP) and check temperatures.";
const VERIFIER: &str = "If you can't find the driver, Driver Verifier (verifier.exe) can make the faulty driver crash earlier and name itself. Use it carefully and turn it off afterwards.";
const POWER: &str = "Update the driver for the device that failed to change power state, and try turning off Fast Startup and PCI Express Link State Power Management.";

static TABLE: &[BugCheckInfo] = &[
    bc!(
        0x0A,
        "IRQL_NOT_LESS_OR_EQUAL",
        Driver,
        "A driver or Windows component touched memory it wasn't allowed to at that moment. Usually a faulty driver; sometimes bad RAM.",
        [UPDATE_DRIVER, TEST_RAM, UNINSTALL_RECENT],
        [
            "Memory address referenced",
            "IRQL at the time",
            "Operation (0 read, 1 write, 8 execute)",
            "Address of the code that made the access"
        ],
        Some(3),
        false
    ),
    bc!(
        0x12,
        "TRAP_CAUSE_UNKNOWN",
        Hardware,
        "The processor raised an error Windows could not identify. Often hardware.",
        [OC, BIOS, TEST_RAM],
        ["", "", "", ""],
        None,
        true
    ),
    bc!(
        0x18,
        "REFERENCE_BY_POINTER",
        Driver,
        "An object's reference count went wrong, usually because of a driver bug.",
        [UPDATE_DRIVER, UNINSTALL_RECENT],
        ["Object type", "Object", "Reason", ""],
        None,
        false
    ),
    bc!(
        0x19,
        "BAD_POOL_HEADER",
        Corruption,
        "Kernel memory (pool) bookkeeping was damaged, usually by a driver writing past its buffer.",
        [UPDATE_DRIVER, VERIFIER, TEST_RAM],
        ["Type of violation", "", "", ""],
        None,
        false
    ),
    bc!(
        0x1A,
        "MEMORY_MANAGEMENT",
        Memory,
        "Windows' memory manager found its own data damaged. Bad RAM is the most common cause, then drivers.",
        [TEST_RAM, UPDATE_DRIVER, SFC],
        ["Type of violation", "", "", ""],
        None,
        true
    ),
    bc!(
        0x1E,
        "KMODE_EXCEPTION_NOT_HANDLED",
        Driver,
        "Kernel code hit an error (such as an invalid memory access) that nothing handled.",
        [UPDATE_DRIVER, TEST_RAM, UNINSTALL_RECENT],
        [
            "Exception code",
            "Address where it happened",
            "Exception parameter 0",
            "Exception parameter 1"
        ],
        Some(1),
        false
    ),
    bc!(
        0x24,
        "NTFS_FILE_SYSTEM",
        FileSystem,
        "The NTFS file system driver hit a problem, often from disk errors or a filter driver (antivirus, backup).",
        [CHECK_DISK, UNINSTALL_RECENT],
        [
            "Source file and line",
            "Exception record",
            "Context record",
            ""
        ],
        None,
        false
    ),
    bc!(
        0x27,
        "RDR_FILE_SYSTEM",
        FileSystem,
        "The network file system (SMB) client failed.",
        [UNINSTALL_RECENT, UPDATE_DRIVER],
        ["", "", "", ""],
        None,
        false
    ),
    bc!(
        0x2E,
        "DATA_BUS_ERROR",
        Hardware,
        "A parity or bus error, usually failing RAM or another hardware fault.",
        [TEST_RAM, OC, BIOS],
        [
            "Virtual address",
            "Physical address",
            "Processor status",
            "Faulting instruction"
        ],
        None,
        true
    ),
    bc!(
        0x34,
        "CACHE_MANAGER",
        FileSystem,
        "The file cache manager failed, sometimes because memory ran low.",
        [CHECK_DISK, TEST_RAM],
        ["", "", "", ""],
        None,
        false
    ),
    bc!(
        0x35,
        "NO_MORE_IRP_STACK_LOCATIONS",
        Driver,
        "A driver passed a request down the device stack wrongly. Usually a filter driver.",
        [UPDATE_DRIVER, UNINSTALL_RECENT],
        ["IRP", "", "", ""],
        None,
        false
    ),
    bc!(
        0x3B,
        "SYSTEM_SERVICE_EXCEPTION",
        Driver,
        "Code running for a system call crashed. Commonly a graphics, antivirus or anti-cheat driver.",
        [UPDATE_DRIVER, GPU, UNINSTALL_RECENT, SFC],
        [
            "Exception code",
            "Address where it happened",
            "Context record",
            ""
        ],
        Some(1),
        false
    ),
    bc!(
        0x3D,
        "INTERRUPT_EXCEPTION_NOT_HANDLED",
        Driver,
        "An error happened while handling a hardware interrupt.",
        [UPDATE_DRIVER, BIOS],
        ["", "", "", ""],
        None,
        false
    ),
    bc!(
        0x3F,
        "NO_MORE_SYSTEM_PTES",
        Driver,
        "Windows ran out of a kind of kernel memory mapping, usually because a driver leaked it.",
        [UPDATE_DRIVER],
        ["", "", "", ""],
        None,
        false
    ),
    bc!(
        0x44,
        "MULTIPLE_IRP_COMPLETE_REQUESTS",
        Driver,
        "A driver finished the same I/O request twice.",
        [UPDATE_DRIVER, VERIFIER],
        ["IRP", "", "", ""],
        None,
        false
    ),
    bc!(
        0x4A,
        "IRQL_GT_ZERO_AT_SYSTEM_SERVICE",
        Driver,
        "A driver returned to an application while still in a raised interrupt level.",
        [UPDATE_DRIVER],
        ["", "", "", ""],
        None,
        false
    ),
    bc!(
        0x4E,
        "PFN_LIST_CORRUPT",
        Memory,
        "The list Windows uses to track physical memory pages was damaged. Bad RAM or a driver.",
        [TEST_RAM, UPDATE_DRIVER],
        ["Type of violation", "", "", ""],
        None,
        true
    ),
    bc!(
        0x50,
        "PAGE_FAULT_IN_NONPAGED_AREA",
        Driver,
        "Code read or wrote memory that doesn't exist. A faulty driver, antivirus, or bad RAM.",
        [UPDATE_DRIVER, TEST_RAM, UNINSTALL_RECENT, SFC],
        [
            "Memory address referenced",
            "Operation (0 read, 2 write, 10 execute)",
            "Address of the code that made the access",
            "Fault type"
        ],
        Some(2),
        false
    ),
    bc!(
        0x51,
        "REGISTRY_ERROR",
        System,
        "The registry couldn't be read or written, often because of disk problems.",
        [CHECK_DISK, SFC],
        ["", "", "", ""],
        None,
        false
    ),
    bc!(
        0x5C,
        "HAL_INITIALIZATION_FAILED",
        System,
        "Windows' hardware layer failed during startup.",
        [BIOS],
        ["", "", "", ""],
        None,
        true
    ),
    bc!(
        0x74,
        "BAD_SYSTEM_CONFIG_INFO",
        System,
        "The registry's system settings are damaged.",
        [SFC, "Try System Restore or Startup Repair."],
        ["", "", "", ""],
        None,
        false
    ),
    bc!(
        0x77,
        "KERNEL_STACK_INPAGE_ERROR",
        Storage,
        "Windows couldn't read part of a thread's memory back from the page file. Disk, cable or RAM problems.",
        [CHECK_DISK, TEST_RAM],
        ["", "Error status", "", ""],
        None,
        true
    ),
    bc!(
        0x7A,
        "KERNEL_DATA_INPAGE_ERROR",
        Storage,
        "Windows couldn't read kernel data back from the disk. Usually a failing drive, loose cable, or bad RAM.",
        [CHECK_DISK, TEST_RAM, BIOS],
        [
            "Lock type / PTE",
            "Error status (I/O status code)",
            "PTE contents",
            "Address"
        ],
        None,
        true
    ),
    bc!(
        0x7B,
        "INACCESSIBLE_BOOT_DEVICE",
        Storage,
        "Windows lost access to the drive it boots from, often after a storage controller or BIOS mode (AHCI/RAID) change.",
        [BIOS, CHECK_DISK],
        ["", "", "", ""],
        None,
        true
    ),
    bc!(
        0x7C,
        "BUGCODE_NDIS_DRIVER",
        Driver,
        "A network driver failed.",
        [
            "Update the network adapter, VPN and firewall drivers.",
            UNINSTALL_RECENT
        ],
        ["", "", "", ""],
        None,
        false
    ),
    bc!(
        0x7E,
        "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED",
        Driver,
        "A system thread crashed with an error nothing handled. The named driver is very often the cause.",
        [UPDATE_DRIVER, GPU, UNINSTALL_RECENT],
        [
            "Exception code",
            "Address where it happened",
            "Exception record",
            "Context record"
        ],
        Some(1),
        false
    ),
    bc!(
        0x7F,
        "UNEXPECTED_KERNEL_MODE_TRAP",
        Hardware,
        "The processor hit a trap the kernel can't recover from (e.g. a double fault). Hardware, overclocking or a driver stack overflow.",
        [OC, TEST_RAM, UPDATE_DRIVER],
        ["Trap number (8 = double fault)", "", "", ""],
        None,
        true
    ),
    bc!(
        0x80,
        "NMI_HARDWARE_FAILURE",
        Hardware,
        "A non-maskable interrupt signalled a hardware fault.",
        [TEST_RAM, BIOS],
        ["", "", "", ""],
        None,
        true
    ),
    bc!(
        0x8E,
        "KERNEL_MODE_EXCEPTION_NOT_HANDLED",
        Driver,
        "Kernel code hit an error that nothing handled.",
        [UPDATE_DRIVER, TEST_RAM],
        [
            "Exception code",
            "Address where it happened",
            "Trap frame",
            ""
        ],
        Some(1),
        false
    ),
    bc!(
        0x9C,
        "MACHINE_CHECK_EXCEPTION",
        Hardware,
        "The CPU reported a fatal hardware error.",
        [OC, BIOS, "Check CPU temperatures and power supply."],
        ["", "", "", ""],
        None,
        true
    ),
    bc!(
        0x9E,
        "USER_MODE_HEALTH_MONITOR",
        System,
        "A watched system process stopped responding (common on clusters).",
        ["Check the event log for the process that hung."],
        ["", "", "", ""],
        None,
        false
    ),
    bc!(
        0x9F,
        "DRIVER_POWER_STATE_FAILURE",
        Power,
        "A device driver didn't finish going to sleep, waking up, or shutting down in time.",
        [POWER, UPDATE_DRIVER, BIOS],
        [
            "Subtype (3 = device didn't finish a power request)",
            "Device object",
            "",
            "Blocked request (IRP)"
        ],
        None,
        false
    ),
    bc!(
        0xA0,
        "INTERNAL_POWER_ERROR",
        Power,
        "Windows' power manager hit a fatal error, often during sleep or hibernate.",
        [POWER, BIOS],
        ["", "", "", ""],
        None,
        false
    ),
    bc!(
        0xA5,
        "ACPI_BIOS_ERROR",
        Hardware,
        "The firmware's power tables (ACPI) aren't compatible with Windows.",
        [BIOS],
        ["", "", "", ""],
        None,
        true
    ),
    bc!(
        0xBE,
        "ATTEMPTED_WRITE_TO_READONLY_MEMORY",
        Driver,
        "A driver tried to write to read-only memory.",
        [UPDATE_DRIVER, VERIFIER],
        ["Address written to", "Page table entry", "", ""],
        None,
        false
    ),
    bc!(
        0xC1,
        "SPECIAL_POOL_DETECTED_MEMORY_CORRUPTION",
        Corruption,
        "Driver Verifier caught a driver writing outside its memory.",
        [UPDATE_DRIVER],
        ["", "", "", ""],
        None,
        false
    ),
    bc!(
        0xC2,
        "BAD_POOL_CALLER",
        Driver,
        "A driver asked for or freed kernel memory incorrectly.",
        [UPDATE_DRIVER, VERIFIER],
        ["Type of violation", "", "", ""],
        None,
        false
    ),
    bc!(
        0xC4,
        "DRIVER_VERIFIER_DETECTED_VIOLATION",
        Driver,
        "Driver Verifier caught a driver breaking the rules. The named driver is almost certainly the cause.",
        [
            UPDATE_DRIVER,
            "Turn Driver Verifier off afterwards with 'verifier /reset'."
        ],
        ["Type of violation", "", "", ""],
        None,
        false
    ),
    bc!(
        0xC5,
        "DRIVER_CORRUPTED_EXPOOL",
        Corruption,
        "A driver damaged kernel memory, which was noticed later.",
        [UPDATE_DRIVER, VERIFIER, TEST_RAM],
        [
            "Memory referenced",
            "IRQL",
            "Operation",
            "Address of the code that made the access"
        ],
        Some(3),
        false
    ),
    bc!(
        0xC7,
        "TIMER_OR_DPC_INVALID",
        Driver,
        "A driver was unloaded or freed memory while it still had a timer pending.",
        [UPDATE_DRIVER],
        ["", "", "", ""],
        None,
        false
    ),
    bc!(
        0xC9,
        "DRIVER_VERIFIER_IOMANAGER_VIOLATION",
        Driver,
        "Driver Verifier caught a driver misusing I/O requests.",
        [UPDATE_DRIVER],
        ["", "", "", ""],
        None,
        false
    ),
    bc!(
        0xCA,
        "PNP_DETECTED_FATAL_ERROR",
        Driver,
        "Plug and Play found a serious problem, usually a bad device driver.",
        [
            UPDATE_DRIVER,
            "Unplug recently added USB or PCIe devices and test again."
        ],
        ["Type of violation", "Device object", "", ""],
        None,
        false
    ),
    bc!(
        0xCE,
        "DRIVER_UNLOADED_WITHOUT_CANCELLING_PENDING_OPERATIONS",
        Driver,
        "A driver was removed from memory but left work behind. Look at the unloaded-drivers list.",
        [UPDATE_DRIVER, UNINSTALL_RECENT],
        [
            "Memory referenced (in the unloaded driver)",
            "Operation",
            "Address of the code",
            ""
        ],
        None,
        false
    ),
    bc!(
        0xD1,
        "DRIVER_IRQL_NOT_LESS_OR_EQUAL",
        Driver,
        "A driver touched memory it wasn't allowed to at that moment. Network, Wi-Fi, USB and antivirus drivers are common causes.",
        [UPDATE_DRIVER, UNINSTALL_RECENT, TEST_RAM],
        [
            "Memory address referenced",
            "IRQL at the time",
            "Operation (0 read, 1 write, 8 execute)",
            "Address of the code that made the access"
        ],
        Some(3),
        false
    ),
    bc!(
        0xD3,
        "DRIVER_PORTION_MUST_BE_NONPAGED",
        Driver,
        "A driver marked code as pageable when it must stay in memory.",
        [UPDATE_DRIVER],
        ["", "", "", ""],
        None,
        false
    ),
    bc!(
        0xD5,
        "DRIVER_PAGE_FAULT_IN_FREED_SPECIAL_POOL",
        Driver,
        "A driver used memory after freeing it (caught by Driver Verifier).",
        [UPDATE_DRIVER],
        [
            "Memory referenced",
            "Operation",
            "Address of the code that made the access",
            ""
        ],
        Some(2),
        false
    ),
    bc!(
        0xD6,
        "DRIVER_PAGE_FAULT_BEYOND_END_OF_ALLOCATION",
        Driver,
        "A driver read or wrote past the end of its memory block (caught by Driver Verifier).",
        [UPDATE_DRIVER],
        [
            "Memory referenced",
            "Operation",
            "Address of the code that made the access",
            ""
        ],
        Some(2),
        false
    ),
    bc!(
        0xE2,
        "MANUALLY_INITIATED_CRASH",
        Manual,
        "Someone forced this crash on purpose (keyboard shortcut or debugger). Not a fault.",
        ["Nothing to fix unless you didn't trigger it."],
        ["", "", "", ""],
        None,
        false
    ),
    bc!(
        0xE6,
        "DRIVER_VERIFIER_DMA_VIOLATION",
        Driver,
        "A driver misused direct memory access (DMA).",
        [UPDATE_DRIVER, BIOS],
        ["Type of violation", "", "", ""],
        None,
        false
    ),
    bc!(
        0xEA,
        "THREAD_STUCK_IN_DEVICE_DRIVER",
        Graphics,
        "A device driver, almost always the graphics driver, got stuck in an endless loop.",
        [GPU, OC],
        ["Thread", "", "", ""],
        None,
        false
    ),
    bc!(
        0xEF,
        "CRITICAL_PROCESS_DIED",
        System,
        "A process Windows can't run without stopped unexpectedly. Damaged system files, disk problems or security software.",
        [SFC, CHECK_DISK, UNINSTALL_RECENT],
        ["Process object", "", "", ""],
        None,
        false
    ),
    bc!(
        0xF4,
        "CRITICAL_OBJECT_TERMINATION",
        System,
        "A process or thread Windows needs ended unexpectedly, often because a disk read failed.",
        [CHECK_DISK, SFC],
        ["Object type", "Object", "Image name", "Message"],
        None,
        false
    ),
    bc!(
        0xF7,
        "DRIVER_OVERRAN_STACK_BUFFER",
        Driver,
        "A driver overwrote a buffer on its stack.",
        [UPDATE_DRIVER],
        ["", "", "", ""],
        None,
        false
    ),
    bc!(
        0xFC,
        "ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY",
        Driver,
        "Code tried to run from memory marked as data only. A buggy driver or memory corruption.",
        [UPDATE_DRIVER, TEST_RAM],
        ["Address executed", "Page table entry", "", ""],
        None,
        false
    ),
    bc!(
        0xFE,
        "BUGCODE_USB_DRIVER",
        Driver,
        "A USB driver failed.",
        [
            "Unplug USB hubs and devices one by one, and update chipset and USB drivers.",
            BIOS
        ],
        ["Type of violation", "", "", ""],
        None,
        false
    ),
    bc!(
        0x101,
        "CLOCK_WATCHDOG_TIMEOUT",
        Hardware,
        "One CPU core stopped responding. Very often overclocking, undervolting, overheating or a BIOS issue.",
        [OC, BIOS],
        ["Timeout", "", "Processor number", ""],
        None,
        true
    ),
    bc!(
        0x109,
        "CRITICAL_STRUCTURE_CORRUPTION",
        Corruption,
        "Windows found its own core code or data changed. Often security, anti-cheat or virtualization software; sometimes bad RAM.",
        [UNINSTALL_RECENT, TEST_RAM],
        ["", "", "", "Type of structure"],
        None,
        false
    ),
    bc!(
        0x10D,
        "WDF_VIOLATION",
        Driver,
        "A driver built on Microsoft's driver framework broke its rules.",
        [UPDATE_DRIVER],
        ["Type of violation", "", "", ""],
        None,
        false
    ),
    bc!(
        0x10E,
        "VIDEO_MEMORY_MANAGEMENT_INTERNAL",
        Graphics,
        "The graphics memory manager failed.",
        [GPU],
        ["", "", "", ""],
        None,
        false
    ),
    bc!(
        0x113,
        "VIDEO_DXGKRNL_FATAL_ERROR",
        Graphics,
        "The DirectX graphics kernel hit a fatal error.",
        [GPU],
        ["", "", "", ""],
        None,
        false
    ),
    bc!(
        0x116,
        "VIDEO_TDR_FAILURE",
        Graphics,
        "The graphics card stopped responding and Windows couldn't reset it.",
        [
            GPU,
            "Check GPU temperatures and power cables; test with another driver version."
        ],
        [
            "Recovery context",
            "Address inside the graphics driver",
            "Error code",
            "Reason"
        ],
        Some(1),
        false
    ),
    bc!(
        0x117,
        "VIDEO_TDR_TIMEOUT_DETECTED",
        Graphics,
        "The graphics card took too long to respond.",
        [GPU],
        [
            "Recovery context",
            "Address inside the graphics driver",
            "",
            ""
        ],
        Some(1),
        false
    ),
    bc!(
        0x119,
        "VIDEO_SCHEDULER_INTERNAL_ERROR",
        Graphics,
        "The graphics scheduler found a fatal problem.",
        [GPU],
        ["", "", "", ""],
        None,
        false
    ),
    bc!(
        0x124,
        "WHEA_UNCORRECTABLE_ERROR",
        Hardware,
        "The hardware itself reported a fatal error (CPU, RAM, PCIe or power). Drivers are rarely the cause.",
        [
            OC,
            BIOS,
            TEST_RAM,
            "Check temperatures and the power supply; Event Viewer's WHEA-Logger entries name the component."
        ],
        [
            "Error source (0 = machine check)",
            "WHEA error record",
            "",
            ""
        ],
        None,
        true
    ),
    bc!(
        0x127,
        "PAGE_NOT_ZERO",
        Memory,
        "A memory page that should have been blank wasn't. Usually bad RAM.",
        [TEST_RAM],
        ["", "", "", ""],
        None,
        true
    ),
    bc!(
        0x12B,
        "FAULTY_HARDWARE_CORRUPTED_PAGE",
        Hardware,
        "Windows found memory changed by faulty hardware.",
        [TEST_RAM, OC],
        ["", "", "", ""],
        None,
        true
    ),
    bc!(
        0x133,
        "DPC_WATCHDOG_VIOLATION",
        Driver,
        "A driver held the CPU too long without letting go. Storage (SSD firmware/controller) and network drivers are common causes.",
        [
            UPDATE_DRIVER,
            "Update SSD firmware and the storage controller driver.",
            BIOS
        ],
        [
            "0 = one DPC ran too long, 1 = the system was stuck too long",
            "Time count",
            "Time limit",
            ""
        ],
        None,
        false
    ),
    bc!(
        0x139,
        "KERNEL_SECURITY_CHECK_FAILURE",
        Corruption,
        "A safety check found damaged kernel data, often from a driver bug or bad RAM.",
        [UPDATE_DRIVER, TEST_RAM, SFC],
        [
            "Type of corruption (3 = list entry damaged)",
            "Trap frame",
            "Exception record",
            ""
        ],
        None,
        false
    ),
    bc!(
        0x13A,
        "KERNEL_MODE_HEAP_CORRUPTION",
        Corruption,
        "Kernel heap memory was damaged, usually by a driver.",
        [UPDATE_DRIVER, VERIFIER, TEST_RAM],
        ["Type of corruption", "", "", ""],
        None,
        false
    ),
    bc!(
        0x144,
        "BUGCODE_USB3_DRIVER",
        Driver,
        "A USB 3 driver failed.",
        [
            "Unplug USB devices one by one and update chipset/USB drivers.",
            BIOS
        ],
        ["Type", "", "", ""],
        None,
        false
    ),
    bc!(
        0x14F,
        "PDC_WATCHDOG_TIMEOUT",
        Power,
        "A component didn't respond in time while entering or leaving sleep.",
        [POWER, BIOS],
        ["", "", "", ""],
        None,
        false
    ),
    bc!(
        0x154,
        "UNEXPECTED_STORE_EXCEPTION",
        Storage,
        "The memory compression store hit an error, often a failing drive or bad RAM.",
        [CHECK_DISK, TEST_RAM],
        ["", "", "", ""],
        None,
        true
    ),
    bc!(
        0x15F,
        "CONNECTED_STANDBY_WATCHDOG_TIMEOUT_LIVEDUMP",
        Power,
        "A device took too long during modern standby. Windows recorded this without crashing.",
        [POWER],
        ["", "", "", ""],
        None,
        false
    ),
    bc!(
        0x161,
        "LIVE_SYSTEM_DUMP",
        Manual,
        "A diagnostic snapshot taken while Windows kept running. Not a crash.",
        ["Usually nothing to fix."],
        ["", "", "", ""],
        None,
        false
    ),
    bc!(
        0x164,
        "WIN32K_CRITICAL_FAILURE",
        Graphics,
        "The Windows graphics subsystem (win32k) failed.",
        [GPU, SFC],
        ["", "", "", ""],
        None,
        false
    ),
    bc!(
        0x18B,
        "SECURE_KERNEL_ERROR",
        System,
        "The virtualization-based security kernel hit an error.",
        [BIOS, UNINSTALL_RECENT],
        ["", "", "", ""],
        None,
        false
    ),
    bc!(
        0x1C8,
        "MANUALLY_INITIATED_POWER_BUTTON_HOLD",
        Manual,
        "The power button was held to force a crash dump. Not a fault.",
        ["Nothing to fix unless you didn't trigger it."],
        ["", "", "", ""],
        None,
        false
    ),
    bc!(
        0xC000021A,
        "STATUS_SYSTEM_PROCESS_TERMINATED",
        System,
        "A key user-mode system process (like winlogon or csrss) failed.",
        [SFC, "Try System Restore if it started after an update."],
        ["Message", "Status code", "", ""],
        None,
        false
    ),
    bc!(
        0xDEADDEAD,
        "MANUALLY_INITIATED_CRASH1",
        Manual,
        "A crash triggered on purpose. Not a fault.",
        ["Nothing to fix unless you didn't trigger it."],
        ["", "", "", ""],
        None,
        false
    ),
];

static UNKNOWN: BugCheckInfo = BugCheckInfo {
    code: 0,
    name: "UNKNOWN_BUGCHECK",
    category: Category::Unknown,
    summary: "This stop code isn't in CrashLens's list yet. Search Microsoft's 'Bug check code reference' for it.",
    advice: &[UPDATE_DRIVER, SFC],
    params: ["", "", "", ""],
    code_param: None,
    hardware_first: false,
};

/// Look up a bug check code. The `0x1000xxxx` variants Windows sometimes
/// writes (e.g. 0x1000007E) are the same stop with extra parameters.
pub fn lookup(code: u32) -> &'static BugCheckInfo {
    let base = if code & 0xF000_0000 == 0x1000_0000 {
        code & 0x0FFF_FFFF
    } else {
        code
    };
    TABLE.iter().find(|b| b.code == base).unwrap_or(&UNKNOWN)
}

pub fn is_known(code: u32) -> bool {
    lookup(code).code != 0
}

pub fn display_name(code: u32) -> String {
    let info = lookup(code);
    if info.code == 0 {
        format!("0x{code:08X}")
    } else {
        info.name.to_string()
    }
}

/// Names of common NTSTATUS exception codes seen in bug check parameters.
pub fn exception_name(code: u32) -> Option<&'static str> {
    Some(match code {
        0xC0000005 => "Access violation (invalid memory access)",
        0xC0000006 => "In-page error (couldn't read from disk)",
        0xC000001D => "Illegal instruction",
        0xC0000094 => "Integer divide by zero",
        0xC0000096 => "Privileged instruction",
        0xC00000FD => "Stack overflow",
        0xC0000409 => "Stack buffer overrun (security check)",
        0xC0000420 => "Assertion failure",
        0x80000002 => "Datatype misalignment",
        0x80000003 => "Breakpoint",
        0x80000004 => "Single step",
        0xC000009C => "Device data error (bad sector)",
        0xC000009D => "Device not connected",
        0xC000000E => "No such device",
        0xC0000185 => "I/O device error",
        0xC000016A => "Disk operation failed",
        0xC0000102 => "File corrupt",
        _ => return None,
    })
}

pub fn all() -> &'static [BugCheckInfo] {
    TABLE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variants_map_to_base() {
        assert_eq!(
            lookup(0x1000007E).name,
            "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED"
        );
        assert_eq!(lookup(0xD1).name, "DRIVER_IRQL_NOT_LESS_OR_EQUAL");
        assert_eq!(lookup(0x12345).code, 0);
        assert_eq!(lookup(0xC000021A).name, "STATUS_SYSTEM_PROCESS_TERMINATED");
    }

    #[test]
    fn codes_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for b in TABLE {
            assert!(seen.insert(b.code), "duplicate 0x{:X}", b.code);
        }
    }
}
