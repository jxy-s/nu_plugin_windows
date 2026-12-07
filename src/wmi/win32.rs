use std::ffi::c_void;
use std::sync::Once;
use std::thread;

use chrono::{FixedOffset, NaiveDate, NaiveDateTime, NaiveTime, TimeZone};
use nu_protocol::{Record, Signals, Span, Value};
use windows::Win32::Foundation::VARIANT_BOOL;
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
    CoInitializeSecurity, CoSetProxyBlanket, CoUninitialize, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL,
    RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, SAFEARRAY,
};
use windows::Win32::System::Ole::{
    SafeArrayGetElement, SafeArrayGetLBound, SafeArrayGetUBound, SafeArrayGetVartype,
};
use windows::Win32::System::Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE};
use windows::Win32::System::Variant::{
    VARENUM, VARIANT, VT_ARRAY, VT_BOOL, VT_BSTR, VT_EMPTY, VT_I1, VT_I2, VT_I4, VT_I8, VT_INT,
    VT_NULL, VT_R4, VT_R8, VT_UI1, VT_UI2, VT_UI4, VT_UI8, VT_UINT, VT_UNKNOWN,
};
use windows::Win32::System::Wmi::{
    CIM_DATETIME, CIM_SINT64, CIM_UINT8, CIM_UINT16, CIM_UINT32, CIM_UINT64, IWbemClassObject,
    IWbemLocator, IWbemServices, WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_NONSYSTEM_ONLY,
    WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_S_TIMEDOUT, WbemLocator,
};
use windows::core::{BSTR, Error, HRESULT, IUnknown, Interface, Result};

struct ComGuard;

impl ComGuard {
    fn init_mta() -> Result<Self> {
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok()?;
        }
        static SECURITY_INIT: Once = Once::new();
        SECURITY_INIT.call_once(|| unsafe {
            // Process-wide; RPC_E_TOO_LATE is expected if already initialized.
            let _ = CoInitializeSecurity(
                None,
                -1,
                None,
                None,
                RPC_C_AUTHN_LEVEL_DEFAULT,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                None,
                EOAC_NONE,
                None,
            );
        });
        Ok(Self)
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        unsafe {
            CoUninitialize();
        }
    }
}

fn connect_wmi(namespace: &str) -> Result<IWbemServices> {
    let locator: IWbemLocator =
        unsafe { CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)? };

    let ns = BSTR::from(namespace);
    let services = unsafe {
        locator.ConnectServer(
            &ns,
            &BSTR::new(),
            &BSTR::new(),
            &BSTR::new(),
            0,
            &BSTR::new(),
            None,
        )?
    };

    unsafe {
        CoSetProxyBlanket(
            &services,
            RPC_C_AUTHN_WINNT,
            RPC_C_AUTHZ_NONE,
            None,
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )?;
    }

    Ok(services)
}

/// Run a WMI closure on a dedicated MTA thread so COM apartment state never leaks onto plugin threads.
fn run_in_mta<T, F>(f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    let handle = thread::spawn(move || {
        let _com = ComGuard::init_mta()?;
        f()
    });
    match handle.join() {
        Ok(res) => res,
        Err(_) => Err(Error::from_hresult(windows::core::HRESULT(-2147467259))), // E_FAIL
    }
}

pub fn exec_wql(
    namespace: String,
    wql: String,
    include_system: bool,
    span: Span,
    signals: Option<Signals>,
) -> Result<Vec<Value>> {
    run_in_mta(move || {
        let services = connect_wmi(&namespace)?;
        let enumerator = unsafe {
            services.ExecQuery(
                &BSTR::from("WQL"),
                &BSTR::from(wql),
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                None,
            )?
        };

        let mut rows = Vec::new();
        loop {
            if signals.as_ref().is_some_and(|s| s.interrupted()) {
                break;
            }
            let mut objs: [Option<IWbemClassObject>; 16] = Default::default();
            let mut returned = 0u32;
            let hr = unsafe { enumerator.Next(500, &mut objs, &mut returned) };
            if hr.is_err() {
                return Err(Error::from_hresult(hr));
            }
            for obj in objs.into_iter().take(returned as usize).flatten() {
                rows.push(wbem_object_to_value_depth(&obj, include_system, span, 0)?);
            }
            if hr == HRESULT(WBEM_S_TIMEDOUT.0) {
                continue;
            }
            if returned == 0 {
                break;
            }
        }

        Ok(rows)
    })
}

pub fn list_classes(
    namespace: String,
    filter: Option<String>,
    signals: Option<Signals>,
) -> Result<Vec<String>> {
    run_in_mta(move || {
        let services = connect_wmi(&namespace)?;
        let enumerator = unsafe {
            services.CreateClassEnum(
                &BSTR::new(),
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                None,
            )?
        };

        let needle = filter.map(|s| s.to_lowercase());
        let mut names = Vec::new();

        loop {
            if signals.as_ref().is_some_and(|s| s.interrupted()) {
                break;
            }
            let mut objs: [Option<IWbemClassObject>; 64] = [const { None }; 64];
            let mut returned = 0u32;
            let hr = unsafe { enumerator.Next(500, &mut objs, &mut returned) };
            if hr.is_err() {
                return Err(Error::from_hresult(hr));
            }
            for obj in objs.into_iter().take(returned as usize).flatten() {
                let mut val = VARIANT::default();
                let mut cim_type = 0i32;
                let mut flavor = 0i32;
                let res = unsafe {
                    obj.Get(
                        windows::core::w!("__CLASS"),
                        0,
                        &mut val,
                        Some(&mut cim_type),
                        Some(&mut flavor),
                    )
                };
                if res.is_ok()
                    && let Value::String { val: name, .. } =
                        variant_to_nu_value(&val, cim_type, Span::unknown(), 0)
                {
                    let matches = match &needle {
                        Some(n) => name.to_lowercase().contains(n),
                        None => true,
                    };
                    if matches {
                        names.push(name);
                    }
                }
            }
            if hr == HRESULT(WBEM_S_TIMEDOUT.0) {
                continue;
            }
            if returned == 0 {
                break;
            }
        }

        names.sort_unstable();
        Ok(names)
    })
}

fn wbem_object_to_value_depth(
    obj: &IWbemClassObject,
    include_system: bool,
    span: Span,
    depth: usize,
) -> Result<Value> {
    if depth > 8 {
        return Ok(Value::nothing(span));
    }
    let enum_flags = if include_system {
        0
    } else {
        WBEM_FLAG_NONSYSTEM_ONLY.0
    };
    unsafe {
        obj.BeginEnumeration(enum_flags)?;
    }

    let mut rec = Record::new();
    loop {
        let mut name = BSTR::new();
        let mut val = VARIANT::default();
        let mut cim_type = 0i32;
        let mut flavor = 0i32;

        let res = unsafe { obj.Next(0, &mut name, &mut val, &mut cim_type, &mut flavor) };
        if let Err(err) = res {
            let _ = unsafe { obj.EndEnumeration() };
            return Err(err);
        }
        // `obj.Next` returns `WBEM_S_NO_MORE_DATA` (mapped to `Ok(())`) with an empty BSTR.
        if name.is_empty() {
            break;
        }

        let prop_name = name.to_string();
        let nu_val = variant_to_nu_value(&val, cim_type, span, depth);
        rec.push(prop_name, nu_val);
    }

    let _ = unsafe { obj.EndEnumeration() };
    Ok(Value::record(rec, span))
}

fn variant_to_nu_value(var: &VARIANT, cim_type: i32, span: Span, depth: usize) -> Value {
    let vt = var.vt();

    if vt == VT_NULL || vt == VT_EMPTY {
        return Value::nothing(span);
    }

    if (vt.0 & VT_ARRAY.0) != 0 {
        let psa = unsafe { var.Anonymous.Anonymous.Anonymous.parray };
        return safearray_to_nu_value(psa, cim_type, span, depth);
    }

    unsafe {
        let base_cim = cim_type & 0x0FFF;
        let inner = &var.Anonymous.Anonymous.Anonymous;
        match vt {
            VT_BOOL => Value::bool(inner.boolVal.as_bool(), span),
            VT_I1 => {
                if base_cim == CIM_UINT8.0 {
                    Value::int((inner.cVal as u8) as i64, span)
                } else {
                    Value::int(inner.cVal as i64, span)
                }
            }
            VT_UI1 => Value::int(inner.bVal as i64, span),
            VT_I2 => {
                if base_cim == CIM_UINT16.0 {
                    Value::int((inner.iVal as u16) as i64, span)
                } else {
                    Value::int(inner.iVal as i64, span)
                }
            }
            VT_UI2 => Value::int(inner.uiVal as i64, span),
            VT_I4 => {
                // WMI encodes CIM_UINT32 (e.g. AdapterRAM) inside VT_I4 VARIANTs.
                if base_cim == CIM_UINT32.0 {
                    Value::int((inner.lVal as u32) as i64, span)
                } else {
                    Value::int(inner.lVal as i64, span)
                }
            }
            VT_UI4 => Value::int(inner.ulVal as i64, span),
            VT_I8 => Value::int(inner.llVal, span),
            VT_UI8 => Value::int(inner.ullVal as i64, span),
            VT_INT => Value::int(inner.intVal as i64, span),
            VT_UINT => Value::int(inner.uintVal as i64, span),
            VT_R4 => Value::float(inner.fltVal as f64, span),
            VT_R8 => Value::float(inner.dblVal, span),
            VT_BSTR => {
                let s = inner.bstrVal.to_string();
                decode_cim_string(&s, cim_type, span)
            }
            VT_UNKNOWN => {
                if let Some(unk) = inner.punkVal.as_ref()
                    && let Ok(embedded) = unk.cast::<IWbemClassObject>()
                    && let Ok(val) = wbem_object_to_value_depth(&embedded, false, span, depth + 1)
                {
                    return val;
                }
                Value::nothing(span)
            }
            _ => Value::string(format!("VARIANT(vt={})", vt.0), span),
        }
    }
}

fn decode_cim_string(s: &str, cim_type: i32, span: Span) -> Value {
    let base_cim = cim_type & 0x0FFF;
    if base_cim == CIM_DATETIME.0 {
        if let Some(dt) = parse_dmtf_datetime(s) {
            return Value::date(dt, span);
        }
    } else if base_cim == CIM_UINT64.0 {
        if let Ok(v) = s.parse::<u64>() {
            return Value::int(v as i64, span);
        }
    } else if base_cim == CIM_SINT64.0
        && let Ok(v) = s.parse::<i64>()
    {
        return Value::int(v, span);
    }
    Value::string(s.to_string(), span)
}

fn safearray_to_nu_value(psa: *mut SAFEARRAY, cim_type: i32, span: Span, depth: usize) -> Value {
    if psa.is_null() {
        return Value::list(Vec::new(), span);
    }

    let Ok(lbound) = (unsafe { SafeArrayGetLBound(psa, 1) }) else {
        return Value::list(Vec::new(), span);
    };
    let Ok(ubound) = (unsafe { SafeArrayGetUBound(psa, 1) }) else {
        return Value::list(Vec::new(), span);
    };
    let Ok(elem_vt) = (unsafe { SafeArrayGetVartype(psa) }) else {
        return Value::list(Vec::new(), span);
    };

    let mut items = Vec::new();
    for idx in lbound..=ubound {
        let val = read_safearray_element(psa, idx, elem_vt, cim_type, span, depth);
        items.push(val);
    }
    Value::list(items, span)
}

fn read_safearray_element(
    psa: *mut SAFEARRAY,
    idx: i32,
    vt: VARENUM,
    cim_type: i32,
    span: Span,
    depth: usize,
) -> Value {
    let base_cim = cim_type & 0x0FFF;
    unsafe {
        match vt {
            VT_BSTR => {
                let mut bstr = BSTR::new();
                if SafeArrayGetElement(psa, &idx, (&mut bstr as *mut BSTR).cast::<c_void>()).is_ok()
                {
                    let s = bstr.to_string();
                    return decode_cim_string(&s, cim_type, span);
                }
            }
            VT_BOOL => {
                let mut v = VARIANT_BOOL(0);
                if SafeArrayGetElement(psa, &idx, (&mut v as *mut VARIANT_BOOL).cast::<c_void>())
                    .is_ok()
                {
                    return Value::bool(v.as_bool(), span);
                }
            }
            VT_I1 => {
                let mut v = 0i8;
                if SafeArrayGetElement(psa, &idx, (&mut v as *mut i8).cast::<c_void>()).is_ok() {
                    let n = if base_cim == CIM_UINT8.0 {
                        (v as u8) as i64
                    } else {
                        v as i64
                    };
                    return Value::int(n, span);
                }
            }
            VT_UI1 => {
                let mut v = 0u8;
                if SafeArrayGetElement(psa, &idx, (&mut v as *mut u8).cast::<c_void>()).is_ok() {
                    return Value::int(v as i64, span);
                }
            }
            VT_I2 => {
                let mut v = 0i16;
                if SafeArrayGetElement(psa, &idx, (&mut v as *mut i16).cast::<c_void>()).is_ok() {
                    let n = if base_cim == CIM_UINT16.0 {
                        (v as u16) as i64
                    } else {
                        v as i64
                    };
                    return Value::int(n, span);
                }
            }
            VT_UI2 => {
                let mut v = 0u16;
                if SafeArrayGetElement(psa, &idx, (&mut v as *mut u16).cast::<c_void>()).is_ok() {
                    return Value::int(v as i64, span);
                }
            }
            VT_I4 | VT_INT => {
                let mut v = 0i32;
                if SafeArrayGetElement(psa, &idx, (&mut v as *mut i32).cast::<c_void>()).is_ok() {
                    let n = if base_cim == CIM_UINT32.0 {
                        (v as u32) as i64
                    } else {
                        v as i64
                    };
                    return Value::int(n, span);
                }
            }
            VT_UI4 | VT_UINT => {
                let mut v = 0u32;
                if SafeArrayGetElement(psa, &idx, (&mut v as *mut u32).cast::<c_void>()).is_ok() {
                    return Value::int(v as i64, span);
                }
            }
            VT_I8 => {
                let mut v = 0i64;
                if SafeArrayGetElement(psa, &idx, (&mut v as *mut i64).cast::<c_void>()).is_ok() {
                    return Value::int(v, span);
                }
            }
            VT_UI8 => {
                let mut v = 0u64;
                if SafeArrayGetElement(psa, &idx, (&mut v as *mut u64).cast::<c_void>()).is_ok() {
                    return Value::int(v as i64, span);
                }
            }
            VT_R4 => {
                let mut v = 0f32;
                if SafeArrayGetElement(psa, &idx, (&mut v as *mut f32).cast::<c_void>()).is_ok() {
                    return Value::float(v as f64, span);
                }
            }
            VT_R8 => {
                let mut v = 0f64;
                if SafeArrayGetElement(psa, &idx, (&mut v as *mut f64).cast::<c_void>()).is_ok() {
                    return Value::float(v, span);
                }
            }
            VT_UNKNOWN => {
                let mut unk: Option<IUnknown> = None;
                if SafeArrayGetElement(
                    psa,
                    &idx,
                    (&mut unk as *mut Option<IUnknown>).cast::<c_void>(),
                )
                .is_ok()
                {
                    if let Some(u) = unk
                        && let Ok(embedded) = u.cast::<IWbemClassObject>()
                        && let Ok(val) =
                            wbem_object_to_value_depth(&embedded, false, span, depth + 1)
                    {
                        return val;
                    }
                    return Value::nothing(span);
                }
            }
            _ => {}
        }
    }
    Value::nothing(span)
}

/// Parse WMI DMTF datetime (`yyyymmddHHMMSS.mmmmmm±UUU`) into a `DateTime<FixedOffset>`.
pub fn parse_dmtf_datetime(s: &str) -> Option<chrono::DateTime<FixedOffset>> {
    if s.len() != 25 || s.contains('*') {
        return None;
    }
    let year: i32 = s[0..4].parse().ok()?;
    let month: u32 = s[4..6].parse().ok()?;
    let day: u32 = s[6..8].parse().ok()?;
    let hour: u32 = s[8..10].parse().ok()?;
    let min: u32 = s[10..12].parse().ok()?;
    let sec: u32 = s[12..14].parse().ok()?;
    if &s[14..15] != "." {
        return None;
    }
    let micro: u32 = s[15..21].parse().ok()?;
    let sign = match &s[21..22] {
        "+" => 1i32,
        "-" => -1i32,
        _ => return None,
    };
    let offset_mins: i32 = s[22..25].parse().ok()?;

    let date = NaiveDate::from_ymd_opt(year, month, day)?;
    let time = NaiveTime::from_hms_micro_opt(hour, min, sec, micro)?;
    let naive = NaiveDateTime::new(date, time);
    let tz = FixedOffset::east_opt(sign * offset_mins * 60)?;
    tz.from_local_datetime(&naive).single()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dmtf_datetime() {
        let dt = parse_dmtf_datetime("20261206142834.123456-420").unwrap();
        assert_eq!(dt.offset().local_minus_utc(), -420 * 60);
        assert!(parse_dmtf_datetime("20261206142834.******+000").is_none());
    }

    #[test]
    fn unsigned_int_safearray_respects_cim_type() {
        use windows::Win32::System::Ole::{
            SafeArrayCreateVector, SafeArrayDestroy, SafeArrayPutElement,
        };
        unsafe {
            let psa = SafeArrayCreateVector(VT_I4, 0, 1);
            assert!(!psa.is_null());
            let mut val: i32 = -1_048_576; // 0xFFF0_0000 as u32 = 4293918720
            let idx = 0i32;
            SafeArrayPutElement(psa, &idx, (&mut val as *mut i32).cast::<c_void>()).unwrap();
            let span = Span::test_data();

            let unsigned = safearray_to_nu_value(psa, CIM_UINT32.0 | 0x2000, span, 0);
            assert_eq!(
                unsigned.as_list().unwrap()[0].as_int().unwrap(),
                4_293_918_720
            );

            let signed = safearray_to_nu_value(psa, 0x2000, span, 0);
            assert_eq!(signed.as_list().unwrap()[0].as_int().unwrap(), -1_048_576);

            let _ = SafeArrayDestroy(psa);
        }
    }
}
