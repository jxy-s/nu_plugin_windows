use std::ffi::c_void;

use chrono::Utc;
use nu_protocol::{Span, Value, record};
use windows::Win32::Foundation::{FILETIME, WIN32_ERROR};
use windows::Win32::Security::Cryptography::{
    CERT_CONTEXT, CERT_FRIENDLY_NAME_PROP_ID, CERT_KEY_PROV_INFO_PROP_ID, CERT_NAME_RDN_TYPE,
    CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_STR_REVERSE_FLAG, CERT_NCRYPT_KEY_HANDLE_PROP_ID,
    CERT_OPEN_STORE_FLAGS, CERT_SHA1_HASH_PROP_ID, CERT_SHA256_HASH_PROP_ID,
    CERT_STORE_OPEN_EXISTING_FLAG, CERT_STORE_PROV_SYSTEM_W, CERT_STORE_READONLY_FLAG,
    CERT_SYSTEM_STORE_CURRENT_USER_ID, CERT_SYSTEM_STORE_FLAGS, CERT_SYSTEM_STORE_LOCAL_MACHINE_ID,
    CERT_SYSTEM_STORE_LOCATION_SHIFT, CERT_X500_NAME_STR, CertCloseStore,
    CertEnumCertificatesInStore, CertEnumSystemStore, CertGetCertificateContextProperty,
    CertGetNameStringW, CertOpenStore, HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
};
use windows::core::{BOOL, PCWSTR};

use crate::win_util::{filetime_to_value, from_wide_slice, last_win32_error, to_wide};

#[derive(Debug, Clone, Copy)]
pub enum StoreLocation {
    CurrentUser,
    LocalMachine,
}

impl StoreLocation {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "cu" | "user" | "current_user" | "currentuser" => Ok(Self::CurrentUser),
            "lm" | "machine" | "local_machine" | "localmachine" => Ok(Self::LocalMachine),
            other => Err(format!(
                "invalid --location '{other}'; expected 'current_user' (cu) or 'local_machine' (lm)"
            )),
        }
    }

    fn flag(self) -> u32 {
        match self {
            Self::CurrentUser => {
                CERT_SYSTEM_STORE_CURRENT_USER_ID << CERT_SYSTEM_STORE_LOCATION_SHIFT
            }
            Self::LocalMachine => {
                CERT_SYSTEM_STORE_LOCAL_MACHINE_ID << CERT_SYSTEM_STORE_LOCATION_SHIFT
            }
        }
    }
}

struct CertStoreGuard(HCERTSTORE);

impl Drop for CertStoreGuard {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            unsafe {
                let _ = CertCloseStore(Some(self.0), 0);
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct CertInfo {
    pub subject: String,
    pub subject_dn: String,
    pub issuer: String,
    pub issuer_dn: String,
    pub thumbprint: String,
    pub thumbprint_sha256: Option<String>,
    pub friendly_name: Option<String>,
    pub serial: String,
    pub not_before: FILETIME,
    pub not_after: FILETIME,
    pub has_private_key: bool,
    pub version: u32,
    pub signature_algorithm: Option<String>,
    pub der: Option<Vec<u8>>,
}

fn open_system_store(store: &str, location: StoreLocation) -> Result<CertStoreGuard, WIN32_ERROR> {
    let wide = to_wide(store);
    let flags = CERT_OPEN_STORE_FLAGS(location.flag())
        | CERT_STORE_READONLY_FLAG
        | CERT_STORE_OPEN_EXISTING_FLAG;
    let handle = unsafe {
        CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            None,
            flags,
            Some(wide.as_ptr().cast::<c_void>()),
        )
    };
    match handle {
        Ok(h) if !h.0.is_null() => Ok(CertStoreGuard(h)),
        _ => Err(last_win32_error()),
    }
}

fn get_name_string(
    cert: *const CERT_CONTEXT,
    name_type: u32,
    flags: u32,
    type_para: Option<*const c_void>,
) -> String {
    let needed = unsafe { CertGetNameStringW(cert, name_type, flags, type_para, None) };
    if needed <= 1 {
        return String::new();
    }
    let mut buf = vec![0u16; needed as usize];
    let len = unsafe { CertGetNameStringW(cert, name_type, flags, type_para, Some(&mut buf)) };
    if len <= 1 {
        return String::new();
    }
    from_wide_slice(&buf[..(len as usize - 1)])
}

fn get_prop_bytes(cert: *const CERT_CONTEXT, prop_id: u32) -> Option<Vec<u8>> {
    let mut len = 0u32;
    unsafe {
        CertGetCertificateContextProperty(cert, prop_id, None, &mut len).ok()?;
    }
    if len == 0 {
        return None;
    }
    let mut buf = vec![0u8; len as usize];
    unsafe {
        CertGetCertificateContextProperty(
            cert,
            prop_id,
            Some(buf.as_mut_ptr().cast::<c_void>()),
            &mut len,
        )
        .ok()?;
    }
    buf.truncate(len as usize);
    Some(buf)
}

fn has_prop(cert: *const CERT_CONTEXT, prop_id: u32) -> bool {
    let mut len = 0u32;
    unsafe { CertGetCertificateContextProperty(cert, prop_id, None, &mut len).is_ok() }
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn extract_cert(cert: *const CERT_CONTEXT, include_der: bool) -> CertInfo {
    let dn_flags: u32 = CERT_X500_NAME_STR.0 | CERT_NAME_STR_REVERSE_FLAG;
    let dn_para = Some((&dn_flags as *const u32).cast::<c_void>());
    let subject = get_name_string(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None);
    let subject_dn = get_name_string(cert, CERT_NAME_RDN_TYPE, 0, dn_para);
    let issuer = get_name_string(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 1, None);
    let issuer_dn = get_name_string(cert, CERT_NAME_RDN_TYPE, 1, dn_para);

    let thumbprint = get_prop_bytes(cert, CERT_SHA1_HASH_PROP_ID)
        .map(|b| bytes_to_hex(&b))
        .unwrap_or_default();
    let thumbprint_sha256 =
        get_prop_bytes(cert, CERT_SHA256_HASH_PROP_ID).map(|b| bytes_to_hex(&b));

    let friendly_name = get_prop_bytes(cert, CERT_FRIENDLY_NAME_PROP_ID).and_then(|bytes| {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let s = from_wide_slice(&units);
        if s.is_empty() { None } else { Some(s) }
    });

    let has_private_key = has_prop(cert, CERT_KEY_PROV_INFO_PROP_ID)
        || has_prop(cert, CERT_NCRYPT_KEY_HANDLE_PROP_ID);

    let (serial, not_before, not_after, version, signature_algorithm) = unsafe {
        let info = (*cert).pCertInfo;
        if info.is_null() {
            (
                String::new(),
                FILETIME::default(),
                FILETIME::default(),
                0,
                None,
            )
        } else {
            let ser_blob = &(*info).SerialNumber;
            let ser_bytes = if !ser_blob.pbData.is_null() && ser_blob.cbData > 0 {
                std::slice::from_raw_parts(ser_blob.pbData, ser_blob.cbData as usize)
            } else {
                &[]
            };
            // X.509 serial numbers in CryptoAPI are stored little-endian.
            let serial: String = ser_bytes.iter().rev().map(|b| format!("{b:02X}")).collect();
            let alg = if !(*info).SignatureAlgorithm.pszObjId.is_null() {
                (*info).SignatureAlgorithm.pszObjId.to_string().ok()
            } else {
                None
            };
            (
                serial,
                (*info).NotBefore,
                (*info).NotAfter,
                (*info).dwVersion + 1,
                alg,
            )
        }
    };

    let der = if include_der {
        unsafe {
            let ptr = (*cert).pbCertEncoded;
            let len = (*cert).cbCertEncoded as usize;
            if !ptr.is_null() && len > 0 {
                Some(std::slice::from_raw_parts(ptr, len).to_vec())
            } else {
                None
            }
        }
    } else {
        None
    };

    CertInfo {
        subject,
        subject_dn,
        issuer,
        issuer_dn,
        thumbprint,
        thumbprint_sha256,
        friendly_name,
        serial,
        not_before,
        not_after,
        has_private_key,
        version,
        signature_algorithm,
        der,
    }
}

pub fn list_certs(
    store: &str,
    location: StoreLocation,
    include_der: bool,
) -> Result<Vec<CertInfo>, WIN32_ERROR> {
    let guard = open_system_store(store, location)?;
    let mut certs = Vec::new();
    let mut prev: *const CERT_CONTEXT = std::ptr::null();

    loop {
        let next = unsafe { CertEnumCertificatesInStore(guard.0, Some(prev)) };
        if next.is_null() {
            break;
        }
        certs.push(extract_cert(next, include_der));
        prev = next;
    }

    Ok(certs)
}

pub fn list_system_stores(location: StoreLocation) -> Result<Vec<String>, WIN32_ERROR> {
    unsafe extern "system" fn callback(
        pv_system_store: *const c_void,
        _dw_flags: CERT_SYSTEM_STORE_FLAGS,
        _p_store_info: *const windows::Win32::Security::Cryptography::CERT_SYSTEM_STORE_INFO,
        _pv_reserved: *const c_void,
        pv_arg: *mut c_void,
    ) -> BOOL {
        if !pv_system_store.is_null() && !pv_arg.is_null() {
            let name = unsafe {
                PCWSTR(pv_system_store.cast::<u16>())
                    .to_string()
                    .unwrap_or_default()
            };
            if !name.is_empty() {
                let vec = unsafe { &mut *pv_arg.cast::<Vec<String>>() };
                vec.push(name);
            }
        }
        BOOL(1)
    }

    let mut stores: Vec<String> = Vec::new();
    let res = unsafe {
        CertEnumSystemStore(
            location.flag(),
            None,
            Some((&mut stores as *mut Vec<String>).cast::<c_void>()),
            Some(callback),
        )
    };
    if !res.as_bool() {
        return Err(last_win32_error());
    }
    stores.sort_unstable();
    Ok(stores)
}

fn is_expired(ft: FILETIME) -> bool {
    let val = filetime_to_value(ft, Span::unknown());
    match val.as_date() {
        Ok(dt) => Utc::now() > dt,
        Err(_) => false,
    }
}

impl CertInfo {
    pub fn summary_to_value(&self, span: Span) -> Value {
        let friendly_val = match &self.friendly_name {
            Some(s) => Value::string(s.clone(), span),
            None => Value::nothing(span),
        };
        Value::record(
            record! {
                "subject" => Value::string(self.subject.clone(), span),
                "issuer" => Value::string(self.issuer.clone(), span),
                "thumbprint" => Value::string(self.thumbprint.clone(), span),
                "friendly_name" => friendly_val,
                "not_before" => filetime_to_value(self.not_before, span),
                "not_after" => filetime_to_value(self.not_after, span),
                "expired" => Value::bool(is_expired(self.not_after), span),
                "has_private_key" => Value::bool(self.has_private_key, span),
                "serial" => Value::string(self.serial.clone(), span),
            },
            span,
        )
    }

    pub fn detail_to_value(&self, span: Span) -> Value {
        let friendly_val = match &self.friendly_name {
            Some(s) => Value::string(s.clone(), span),
            None => Value::nothing(span),
        };
        let sha256_val = match &self.thumbprint_sha256 {
            Some(s) => Value::string(s.clone(), span),
            None => Value::nothing(span),
        };
        let alg_val = match &self.signature_algorithm {
            Some(s) => Value::string(s.clone(), span),
            None => Value::nothing(span),
        };

        let mut rec = record! {
            "subject" => Value::string(self.subject.clone(), span),
            "subject_dn" => Value::string(self.subject_dn.clone(), span),
            "issuer" => Value::string(self.issuer.clone(), span),
            "issuer_dn" => Value::string(self.issuer_dn.clone(), span),
            "thumbprint" => Value::string(self.thumbprint.clone(), span),
            "thumbprint_sha256" => sha256_val,
            "friendly_name" => friendly_val,
            "serial" => Value::string(self.serial.clone(), span),
            "version" => Value::int(self.version as i64, span),
            "signature_algorithm" => alg_val,
            "not_before" => filetime_to_value(self.not_before, span),
            "not_after" => filetime_to_value(self.not_after, span),
            "expired" => Value::bool(is_expired(self.not_after), span),
            "has_private_key" => Value::bool(self.has_private_key, span),
        };

        if let Some(der) = &self.der {
            rec.push("der", Value::binary(der.clone(), span));
        }

        Value::record(rec, span)
    }
}
