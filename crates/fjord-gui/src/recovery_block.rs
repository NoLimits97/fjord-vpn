//! Short-lived outbound filters owned by one TUN recovery, never by the core.
//! The guard lives across replacement processes and is dropped on cancellation.

use std::path::{Path, PathBuf};

pub(crate) struct RecoveryBlock {
    core: PathBuf,
    enabled: bool,
    recovering: bool,
    filters: Option<platform::Filters>,
}

impl RecoveryBlock {
    pub fn new(core: &Path, enabled: bool) -> Self {
        Self {
            core: core.to_owned(),
            enabled,
            recovering: false,
            filters: None,
        }
    }

    pub fn set_enabled(&mut self, enabled: bool) -> Result<(), String> {
        self.enabled = enabled;
        self.set_recovering(self.recovering)
    }

    pub fn active(&self) -> bool {
        self.filters.is_some()
    }

    pub fn set_recovering(&mut self, recovering: bool) -> Result<(), String> {
        self.recovering = recovering;
        if self.enabled && recovering {
            if self.filters.is_none() {
                self.filters = Some(platform::Filters::install(&self.core).map_err(|detail| {
                    format!(
                        "Прямой трафик не заблокирован. Восстановление TUN остановлено. {detail}"
                    )
                })?);
            }
        } else if let Some(filters) = self.filters.as_mut() {
            filters.close()?;
            self.filters = None;
        }
        Ok(())
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod platform {
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::{
        Foundation::HANDLE,
        NetworkManagement::WindowsFilteringPlatform::*,
        System::{Com::CoCreateGuid, Rpc::RPC_C_AUTHN_WINNT},
    };

    pub(super) struct Filters(HANDLE);

    fn check(code: u32, operation: &str) -> Result<(), String> {
        if code == 0 {
            Ok(())
        } else {
            Err(format!("Windows WFP · {operation} (0x{code:08X})"))
        }
    }

    impl Filters {
        pub(super) fn install(core: &Path) -> Result<Self, String> {
            if !core.is_absolute() {
                return Err("Для ядра VPN нужен абсолютный путь".into());
            }
            let path: Vec<u16> = core.as_os_str().encode_wide().chain([0]).collect();
            // SAFETY: zero initializes optional FFI fields. WFP copies the input
            // values during each call. The name and application ID outlive all adds.
            unsafe {
                let mut name: Vec<u16> = "Fjord VPN - TUN recovery"
                    .encode_utf16()
                    .chain([0])
                    .collect();
                let mut session: FWPM_SESSION0 = std::mem::zeroed();
                session.flags = FWPM_SESSION_FLAG_DYNAMIC;
                session.txnWaitTimeoutInMSec = 1500;
                session.displayData.name = name.as_mut_ptr();
                let mut engine = 0;
                check(
                    FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut engine),
                    "FwpmEngineOpen",
                )?;
                let guard = Self(engine);

                let mut layer: FWPM_SUBLAYER0 = std::mem::zeroed();
                check(CoCreateGuid(&mut layer.subLayerKey) as u32, "CoCreateGuid")?;
                layer.displayData.name = name.as_mut_ptr();
                layer.weight = u16::MAX;

                let mut app_id = null_mut();
                check(
                    FwpmGetAppIdFromFileName0(path.as_ptr(), &mut app_id),
                    "FwpmGetAppIdFromFileName",
                )?;
                let result = (|| {
                    // One transaction for both families. Closing the dynamic
                    // session also aborts any uncommitted transaction.
                    check(FwpmTransactionBegin0(engine, 0), "FwpmTransactionBegin")?;
                    check(
                        FwpmSubLayerAdd0(engine, &layer, null_mut()),
                        "FwpmSubLayerAdd",
                    )?;
                    for key in [
                        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    ] {
                        let mut filter: FWPM_FILTER0 = std::mem::zeroed();
                        filter.layerKey = key;
                        filter.subLayerKey = layer.subLayerKey;
                        filter.displayData.name = name.as_mut_ptr();
                        filter.weight.r#type = FWP_UINT8;
                        filter.numFilterConditions = 1;

                        // Soft permit in our private sublayer only. Other
                        // firewall policies can still deny the VPN executable.
                        let mut core_match = FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_ALE_APP_ID,
                            matchType: FWP_MATCH_EQUAL,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_BYTE_BLOB_TYPE,
                                Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id },
                            },
                        };
                        filter.filterCondition = &mut core_match;
                        filter.weight.Anonymous.uint8 = 15;
                        filter.action.r#type = FWP_ACTION_PERMIT;
                        check(
                            FwpmFilterAdd0(engine, &filter, null_mut(), null_mut()),
                            "VPN core",
                        )?;

                        // Leave loopback alone, including the local controller.
                        let mut external = FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_FLAGS,
                            matchType: FWP_MATCH_FLAGS_NONE_SET,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_UINT32,
                                Anonymous: FWP_CONDITION_VALUE0_0 {
                                    uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                                },
                            },
                        };
                        filter.filterCondition = &mut external;
                        filter.weight.Anonymous.uint8 = 1;
                        filter.action.r#type = FWP_ACTION_BLOCK;
                        check(
                            FwpmFilterAdd0(engine, &filter, null_mut(), null_mut()),
                            "Block outbound",
                        )?;
                    }
                    check(FwpmTransactionCommit0(engine), "FwpmTransactionCommit")
                })();
                FwpmFreeMemory0(std::ptr::addr_of_mut!(app_id).cast());
                result?;
                Ok(guard)
            }
        }

        pub(super) fn close(&mut self) -> Result<(), String> {
            if self.0 != 0 {
                // SAFETY: this is the unique owner of the dynamic session.
                let code = unsafe { FwpmEngineClose0(self.0) };
                if code != 0 {
                    return Err(format!("Не удалось снять блокировку TUN (WFP 0x{code:08X}). Закройте Fjord полностью."));
                }
                self.0 = 0;
            }
            Ok(())
        }
    }

    impl Drop for Filters {
        fn drop(&mut self) {
            let _ = self.close();
        }
    }
}

#[cfg(not(windows))]
mod platform {
    pub(super) struct Filters;
    impl Filters {
        pub(super) fn install(_: &std::path::Path) -> Result<Self, String> {
            Err("Блокировка поддерживается только в Windows".into())
        }
        pub(super) fn close(&mut self) -> Result<(), String> {
            Ok(())
        }
    }
}
